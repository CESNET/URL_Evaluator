#Author: Lukáš Šimoník, xsimonl00@stud.fit.vutbr.cz

"""
Helpers for deduplicated content storage and per-download observation logging.

Raw payloads downloaded from URLs are written to the filesystem exactly once
per unique SHA-256 digest (deduplication). The database keeps only metadata:

  * ``content``               – one row per unique payload (hash -> file path)
  * ``download_observations`` – one row per HTTP fetch of a URL, with the
                                connection metadata (timestamp, source IP,
                                response headers, status code) and a foreign
                                key to the content row that was returned.

Grouping consecutive observations that returned the same content yields the
"versions" shown in the GUI Content tab (identical responses are grouped, only
distinct versions are displayed).
"""

import os
import json
import hashlib
import logging
import tempfile
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

import requests

from common import file_classifier

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Filesystem helpers
# ---------------------------------------------------------------------------

def ensure_content_dir(content_dir: str) -> None:
    """Create the content storage directory if it does not exist yet."""
    try:
        os.makedirs(content_dir, exist_ok=True)
    except OSError as e:
        logger.error(f"Could not create content directory {content_dir}: {e}")
        raise


def content_file_path(content_dir: str, sha256: str) -> str:
    """
    Deterministic on-disk location for a payload with the given SHA-256.

    Files are sharded into two-level subdirectories (first 2 / next 2 hex
    chars) so a single directory never holds an excessive number of files.
    """
    return os.path.join(content_dir, sha256[:2], sha256[2:4], sha256)


def write_content_file(content_dir: str, sha256: str, data: bytes) -> str:
    """
    Persist `data` to disk under its SHA-256 name (deduplicated).

    Returns the absolute file path. If the file already exists (identical
    content was captured before), it is left untouched and the existing path
    is returned.

    Raises OSError (with a detailed warning already logged) when the payload
    cannot be written to disk.
    """
    path = content_file_path(content_dir, sha256)
    if os.path.exists(path):
        logger.debug(f"Content {sha256[:12]}… already stored at {path}")
        return path
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
    except OSError as e:
        logger.warning(
            f"Could not create subdirectory for content {sha256} "
            f"(target dir {os.path.dirname(path)}, size {len(data)} bytes): {e}"
        )
        raise
    # Write to a temp file then rename to avoid partial files on crash. The
    # temp name is unique: evaluator and activity_scanner may store the same
    # payload at the same time.
    tmp_path = None
    try:
        fd, tmp_path = tempfile.mkstemp(dir=os.path.dirname(path), prefix=f".{sha256}.", suffix=".tmp")
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
    except OSError as e:
        logger.warning(
            f"Could not write content file {tmp_path} (sha256={sha256}, "
            f"size {len(data)} bytes) – check free disk space and permissions: {e}"
        )
        _remove_temp_file(tmp_path)
        raise
    try:
        os.replace(tmp_path, path)
    except OSError as e:
        logger.warning(
            f"Could not move temp file {tmp_path} to final location {path} "
            f"(sha256={sha256}): {e}"
        )
        _remove_temp_file(tmp_path)
        raise
    logger.info(f"Stored new content sample {sha256[:12]}… ({len(data)} bytes) at {path}")
    return path


def _remove_temp_file(tmp_path: Optional[str]) -> None:
    """Best-effort cleanup of a partial temp file left by a failed write."""
    try:
        if tmp_path and os.path.exists(tmp_path):
            os.remove(tmp_path)
    except OSError:
        pass


def remove_content_file(file_path):
    """
    Best-effort removal of a stored payload from disk.

    Returns True when the file is gone (deleted now or already missing),
    False when the unlink failed (a warning is logged in that case).
    Never raises -- a filesystem problem must not break DB cleanup.
    """
    if not file_path:
        return False
    try:
        if os.path.exists(file_path):
            os.remove(file_path)
            logger.info(f"Removed content file {file_path}")
        else:
            logger.debug(f"Content file {file_path} already missing on disk")
        return True
    except OSError as e:
        logger.warning(f"Could not remove content file {file_path}: {e}")
        return False


# Values bound in one IN (?, ?, ...) clause: SQLite limits the number of
# parameters of a statement (999 on older builds).
IN_BATCH_SIZE = 500


def _batches(values):
    values = list(values)
    for i in range(0, len(values), IN_BATCH_SIZE):
        yield values[i:i + IN_BATCH_SIZE]


def _delete_ids_generic(db, table, column, ids):
    """
    Internal helper: delete rows from `table` where `column` matches one of
    `ids`, using parameterised IN clauses (never string-formatted values) of
    at most IN_BATCH_SIZE values, all in one transaction. Returns rows affected.
    """
    deleted = 0
    with db.transaction():
        for batch in _batches(ids):
            placeholders = ",".join("?" for _ in batch)
            deleted += db.execute(
                f"DELETE FROM {table} WHERE {column} IN ({placeholders})", batch
            ).rowcount
    return deleted


def delete_urls(db: Any, urls: list[str]) -> int:  # noqa: ANN401
    """
    Delete one or more URLs (and, thanks to ON DELETE CASCADE, every record
    bound to them: observations, classification_history, url_session,
    url_source, discovered_urls, download_observations).

    The given URL table rows are removed in a parameterised query. With
    foreign-key enforcement enabled (SQLiteWrapper sets PRAGMA
    foreign_keys=ON), the associated rows are cascaded in the same statement.

    Returns the number of URL rows deleted.
    """
    return _delete_ids_generic(db, "urls", "url", urls)


def content_ids_for_urls(db: Any, urls: list[str]) -> set[tuple[int, str]]:  # noqa: ANN401
    """
    Return a set of (content_id, file_path) pairs referenced by download
    observations of the given URLs -- used to decide (after the URLs are
    deleted) which payloads have become unreferenced and can be purged.
    """
    pairs = set()
    for batch in _batches(urls):
        placeholders = ",".join("?" for _ in batch)
        rows = db.execute(
            f"""
            SELECT DISTINCT d.content_id, c.file_path
            FROM download_observations AS d
            JOIN content AS c ON c.id = d.content_id
            WHERE d.url IN ({placeholders}) AND d.content_id IS NOT NULL
            """,
            batch,
        ).fetchall()
        pairs |= {(row[0], row[1]) for row in rows if row[0] is not None}
    return pairs


# A content row younger than this is not an orphan yet for the full scan of
# cleanup_orphan_content(): its download observation may still be on the way.
ORPHAN_GRACE_HOURS = 1


def cleanup_orphan_content(db: Any, candidates: Any = None,  # noqa: ANN401
                           remove_files: bool = True) -> dict[str, Any]:
    """
    Conditional disk/DB cleanup of deduplicated content (F7).

    A content row is only ever removed when *no* `download_observations` row
    in the whole database references it anymore (i.e. its payload is not
    shared with any other, still-known URL). This guarantees the property
    "delete the malware sample file from disk only when it is no longer used
    by any URL".

    `candidates` may restrict the check to an iterable of content ids (e.g.
    the ids that were referenced by the just-deleted URLs) for efficiency;
    when None, every unreferenced content row stored more than
    ORPHAN_GRACE_HOURS ago is found by one query.

    For each unreferenced content row the check and the DB writes run in one
    BEGIN IMMEDIATE transaction (another process cannot reference the content
    between the check and the delete); `sandbox_submissions` rows are kept by
    design -- they carry the denormalised sha256 and remain meaningful after
    the sample is purged -- only their content_id is NULLed so the
    non-cascading FK to content is satisfied. The payload file is unlinked
    only after the transaction committed (best-effort via
    remove_content_file), so a failed DB delete never leaves a row pointing
    at a missing file; a file whose unlink failed stays on disk without a
    row and is counted in "file_errors".

    Returns a summary dict {"removed": n, "skipped_shared": m, "file_errors": k}.
    """
    removed = 0
    skipped_shared = 0
    file_errors = 0

    if candidates is not None:
        rows = []
        for batch in _batches(int(c) for c in candidates if c is not None):
            placeholders = ",".join("?" for _ in batch)
            rows += db.execute(
                f"SELECT id, file_path FROM content WHERE id IN ({placeholders})",
                batch,
            ).fetchall()
    else:
        # A just stored payload has no observation yet (evaluator records it
        # after the Hybrid Analysis lookup) -- only older rows are orphans.
        stored_before = (datetime.now(timezone.utc) - timedelta(hours=ORPHAN_GRACE_HOURS)).isoformat(timespec="seconds")
        rows = db.execute(
            "SELECT c.id, c.file_path FROM content AS c WHERE c.first_seen < ? AND NOT EXISTS "
            "(SELECT 1 FROM download_observations AS d WHERE d.content_id = c.id)",
            (stored_before,),
        ).fetchall()

    for content_id, file_path in rows:
        with db.transaction(immediate=True):
            # Shared-content guard (F5): is the payload still referenced by any
            # (other) download observation in the DB?
            in_use = db.execute(
                "SELECT 1 FROM download_observations WHERE content_id = ? LIMIT 1",
                (content_id,),
            ).fetchone()
            if not in_use:
                db.execute(
                    "UPDATE sandbox_submissions SET content_id = NULL WHERE content_id = ?",
                    (content_id,),
                )
                db.execute("DELETE FROM content WHERE id = ?", (content_id,))
        if in_use:
            skipped_shared += 1
            logger.debug(f"Content {content_id} is still shared by other URLs -- kept")
            continue
        removed += 1
        if remove_files and file_path and not remove_content_file(file_path):
            file_errors += 1

    summary = {"removed": removed, "skipped_shared": skipped_shared, "file_errors": file_errors}
    logger.info(f"Content cleanup: {summary}")
    return summary


# ---------------------------------------------------------------------------
# Database helpers
# ---------------------------------------------------------------------------

def classification_available(db: Any) -> bool:  # noqa: ANN401 (SQLiteWrapper)
    """True when the content-type columns exist (migration 008 applied)."""
    columns = {row[1] for row in db.execute("PRAGMA table_info(content)").fetchall()}
    return "file_category" in columns


def fetch_error_available(db: Any) -> bool:  # noqa: ANN401 (SQLiteWrapper)
    """True when download_observations.fetch_error exists (migration 009 applied)."""
    columns = {row[1] for row in db.execute("PRAGMA table_info(download_observations)").fetchall()}
    return "fetch_error" in columns


# Why a download observation has no content (download_observations.fetch_error)
# -> text shown on the Content tab.
FETCH_ERRORS = {
    "timeout": "Connection or download timed out",
    "connection_error": "Connection failed (refused, reset, DNS or TLS error)",
    "too_many_redirects": "Too many redirects",
    "request_error": "Request could not be sent (invalid URL or client error)",
    "http_error": "Server returned an error status",
    "oversized": "Payload larger than the configured max_file_size, not downloaded",
    "blocked_destination": "URL points to a private / special-purpose address, not downloaded",
    "empty_body": "Server returned an empty body",
    "body_unreadable": "Response body could not be read",
    "storage_disabled": "Content storage is disabled (content_dir not configured)",
    "storage_failed": "Payload was downloaded but could not be stored on disk",
}


def fetch_error_from_exception(exc: BaseException) -> str:
    """Map a requests exception raised by the fetch to a FETCH_ERRORS key."""
    if isinstance(exc, requests.exceptions.Timeout):
        return "timeout"
    if isinstance(exc, requests.exceptions.TooManyRedirects):
        return "too_many_redirects"
    if isinstance(exc, requests.exceptions.ConnectionError):
        return "connection_error"
    return "request_error"


def describe_fetch_failure(fetch_error: Optional[str], status_code: Optional[int]) -> str:
    """
    Human readable reason why a fetch produced no content. Rows recorded
    before migration 009 have no fetch_error; the reason is then inferred
    from the status code.
    """
    if fetch_error == "http_error" and status_code:
        return f"Server returned HTTP {status_code}"
    if fetch_error in FETCH_ERRORS:
        return FETCH_ERRORS[fetch_error]
    if status_code is None:
        return "No HTTP response (connection failed or timed out)"
    if not 200 <= status_code < 300:
        return f"Server returned HTTP {status_code}"
    return "Response received but no content stored (empty, too large or storage failure)"


def needs_classification(db, content_id):
    """True when the content row has no content-type classification yet."""
    if not classification_available(db):
        return False
    row = db.execute("SELECT file_category FROM content WHERE id = ?", (content_id,)).fetchone()
    return bool(row) and row[0] is None


def classify_content(db, content_id, data=None, file_path=None):
    """
    Detect the content type of a stored payload with Magika and save it on
    its content row. The payload is classified from `data` when given,
    otherwise read from `file_path` -- it is never executed.

    Returns the file_classifier result dict, or None when the classification
    is unavailable (migration not applied, Magika missing, unreadable file).
    Never raises -- classification must not break content storage.
    """
    try:
        if not classification_available(db):
            return None
        if data is not None:
            result = file_classifier.classify_bytes(data)
        elif file_path and os.path.isfile(file_path):
            result = file_classifier.classify_path(file_path)
        else:
            logger.warning(f"Content {content_id}: sample file {file_path} is missing, not classified")
            return None
        if result is None:
            return None
        db.execute(
            """
            UPDATE content SET file_category = ?, magika_label = ?, magika_group = ?,
                               magika_mime = ?, magika_description = ?, magika_score = ?,
                               magika_model = ?, classified_at = ?
            WHERE id = ?
            """,
            (result["category"], result["label"], result["group"], result["mime_type"],
             result["description"], result["score"], result["model"],
             datetime.now(timezone.utc).isoformat(timespec="seconds"), content_id),
        )
        logger.debug(f"Content {content_id} classified as {result['label']} ({result['category']})")
        return result
    except Exception as e:
        logger.warning(f"Could not classify content {content_id}: {e}")
        return None


def get_or_create_content(db: Any, content_dir: str, data: bytes,  # noqa: ANN401
                          mime_type: Optional[str] = None, url: Optional[str] = None) -> Optional[dict[str, Any]]:
    """
    Insert a content row for `data` (deduplicated by SHA-256) and store the
    payload on disk if it is new.

    Returns a dict: {id, sha256, file_path, file_size, mime_type, created},
    or None when the payload could not be written to disk (a detailed warning
    is logged in that case).
    """
    sha256 = hashlib.sha256(data).hexdigest()
    row = db.execute(
        "SELECT id, file_path, mime_type FROM content WHERE sha256 = ?",
        (sha256,)
    ).fetchone()
    if row:
        # Payload captured before content-type classification existed.
        if needs_classification(db, row[0]):
            classify_content(db, row[0], data=data)
        return {
            "id": row[0],
            "sha256": sha256,
            "file_path": row[1],
            "file_size": len(data),
            "mime_type": row[2],
            "created": False,
        }

    try:
        file_path = write_content_file(content_dir, sha256, data)
    except OSError as e:
        logger.warning(
            f"Failed to store content {sha256} (size {len(data)} bytes"
            f"{', url ' + url if url else ''}) to disk – content record "
            f"will not be created: {e}"
        )
        return None
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    db.execute(
        """
        INSERT INTO content (sha256, file_path, file_size, mime_type, first_seen)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(sha256) DO NOTHING
        """,
        (sha256, file_path, len(data), mime_type, now),
    )
    row = db.execute("SELECT id FROM content WHERE sha256 = ?", (sha256,)).fetchone()
    if row:
        classify_content(db, row[0], data=data)
    return {
        "id": row[0] if row else None,
        "sha256": sha256,
        "file_path": file_path,
        "file_size": len(data),
        "mime_type": mime_type,
        "created": True,
    }


def latest_content_id(db, url):
    """Return the content_id of the most recent successful fetch of `url`."""
    row = db.execute(
        """
        SELECT content_id FROM download_observations
        WHERE url = ? AND content_id IS NOT NULL
        ORDER BY fetched_at DESC, id DESC
        LIMIT 1
        """,
        (url,),
    ).fetchone()
    return row[0] if row else None


def record_download_observation(  # noqa: PLR0913
    db: Any,  # noqa: ANN401
    url: str,
    content_id: Optional[int] = None,
    fetched_at: Optional[str] = None,
    source_ip: Optional[str] = None,
    status_code: Optional[int] = None,
    response_headers: Any = None,  # noqa: ANN401
    change_type: Optional[str] = None,
    fetch_error: Optional[str] = None,
) -> Optional[int]:
    """
    Append one row to ``download_observations``.

    `fetch_error` (a FETCH_ERRORS key) records why the fetch produced no
    content; it is ignored when content_id is set or migration 009 is missing.

    When `change_type` is not supplied it is derived automatically:
      * 'content_changed' if the previous successful fetch returned a
        different content_id
      * 'confirmed'       if it returned the same content_id
      * 'initial'         for the first successful fetch of the URL
      * 'unavailable'     when content_id is None
    """
    if fetched_at is None:
        fetched_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    if isinstance(response_headers, (dict, list)):
        response_headers = json.dumps(dict(response_headers))

    if change_type is None:
        if content_id is None:
            change_type = "unavailable"
        else:
            prev = latest_content_id(db, url)
            if prev is None:
                change_type = "initial"
            elif prev == content_id:
                change_type = "confirmed"
            else:
                change_type = "content_changed"

    columns = ["url", "content_id", "fetched_at", "source_ip", "status_code", "response_headers", "change_type"]
    values = [url, content_id, fetched_at, source_ip, status_code, response_headers, change_type]
    if content_id is None and fetch_error and fetch_error_available(db):
        columns.append("fetch_error")
        values.append(fetch_error)
    db.execute(
        f"INSERT INTO download_observations ({', '.join(columns)}) VALUES ({', '.join('?' * len(values))})",
        values,
    )
    return db.cursor.lastrowid


# ---------------------------------------------------------------------------
# Version grouping for the Content tab
# ---------------------------------------------------------------------------

def get_content_versions(db: Any, url: str) -> list[dict[str, Any]]:  # noqa: ANN401 (SQLiteWrapper)
    """
    Group a URL's download observations into consecutive "versions" of
    identical content (per the Figma mockup: identical responses are grouped,
    only distinct versions are shown).

    Returns a list of dicts, oldest version first, e.g.::

        [
          {
            "version": 1,
            "content_id": 12,
            "sha256": "ffee…",
            "file_size": 44851,
            "mime_type": "application/octet-stream",
            "content_type": {"category": "executable", "label": "elf",
                             "description": "ELF executable", ...},  # None = not classified
            "first_fetched": "2025-08-15T06:00:11+00:00",
            "last_fetched":  "2025-09-30T06:00:22+00:00",
            "fetch_count": 4,
            "source_ip": "162.215.218.82",
            "status_code": 200,
            "response_headers": {...},
            "changed": False,
            "failure": None,   # why no content was stored, e.g. "Connection timed out"
          },
          ...
        ]
    """
    # Content-type columns exist only after migration 008.
    type_columns = (
        "c.file_category, c.magika_label, c.magika_mime, c.magika_description, c.magika_score"
        if classification_available(db) else "NULL, NULL, NULL, NULL, NULL"
    )
    # fetch_error exists only after migration 009.
    fetch_error_column = "d.fetch_error" if fetch_error_available(db) else "NULL"
    rows = db.execute(
        f"""
        SELECT d.content_id, d.fetched_at, d.source_ip, d.status_code,
               d.response_headers, d.change_type, {fetch_error_column},
               c.sha256, c.file_size, c.mime_type, c.file_path, {type_columns}
        FROM download_observations AS d
        LEFT JOIN content AS c ON c.id = d.content_id
        WHERE d.url = ?
        ORDER BY d.fetched_at ASC, d.id ASC
        """,
        (url,),
    ).fetchall()

    versions: list[dict[str, Any]] = []
    for r in rows:
        (content_id, fetched_at, source_ip, status_code, headers_json,
         change_type, fetch_error, sha256, file_size, mime_type, file_path,
         file_category, magika_label, magika_mime, magika_description, magika_score) = r
        # Stored content groups by content_id; failed fetches group only with
        # consecutive failures of the same kind (same status and reason).
        failure = None if content_id is not None else describe_fetch_failure(fetch_error, status_code)
        if versions and versions[-1]["content_id"] == content_id and versions[-1]["failure"] == failure:
            v = versions[-1]
            v["last_fetched"] = fetched_at
            v["fetch_count"] += 1
            # keep freshest metadata
            if source_ip:
                v["source_ip"] = source_ip
            if status_code:
                v["status_code"] = status_code
            if headers_json:
                v["response_headers"] = _parse_headers(headers_json)
        else:
            try:
                headers = _parse_headers(headers_json)
            except Exception:
                headers = {}
            versions.append({
                "version": len(versions) + 1,
                "content_id": content_id,
                "sha256": sha256,
                "file_size": file_size,
                "mime_type": mime_type,
                "file_path": file_path,
                "content_type": {
                    "category": file_category,
                    "category_label": file_classifier.category_info(file_category)["label"],
                    "severity": file_classifier.category_info(file_category)["severity"],
                    "label": magika_label,
                    "mime_type": magika_mime,
                    "description": magika_description,
                    "score": magika_score,
                } if file_category else None,
                "first_fetched": fetched_at,
                "last_fetched": fetched_at,
                "fetch_count": 1,
                "source_ip": source_ip,
                "status_code": status_code,
                "response_headers": headers,
                "changed": change_type == "content_changed",
                "failure": failure,
            })
    return versions


def _parse_headers(headers_json: Any) -> dict[str, Any]:  # noqa: ANN401 (JSON text or dict)
    """
    Normalise the DB `response_headers` value to a plain dict.

    Accepts the JSON string stored in download_observations.response_headers
    (or an already-deserialised dict) and always returns a dict: {} for
    NULL/empty, the dict unchanged, or json.loads() of the JSON text.

    Examples:
        _parse_headers(None)                                   -> {}
        _parse_headers("")                                     -> {}
        _parse_headers({"Server": "nginx"})                    -> {"Server": "nginx"}
        _parse_headers('{"Server": "nginx", "Content-Length": "123"}')
            -> {"Server": "nginx", "Content-Length": "123"}
    """
    if not headers_json:
        return {}
    if isinstance(headers_json, dict):
        return headers_json
    parsed: dict[str, Any] = json.loads(headers_json)
    return parsed
