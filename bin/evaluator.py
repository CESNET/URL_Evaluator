#!/usr/bin/env python3
"""Evaluate URLs stored in the database (pipeline described in bin/README.md)."""

import argparse
import hashlib
import json
import logging
import signal
import sys
import time
from base64 import urlsafe_b64encode
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from http import HTTPStatus
from pathlib import Path
from types import FrameType
from typing import Any, NamedTuple, Optional, Union, cast

import magic
import requests
import virustotal_python  # type: ignore[import-untyped]
from apscheduler.schedulers.background import (  # type: ignore[import-untyped]
    BackgroundScheduler,
)

# Add to path the "one directory above the current file location" to find modules from "common"
sys.path.insert(0, str(Path(__file__).absolute().parent.parent))
from common import content_store, ha_fetch_scheduler, http_fetch, hybrid_analysis
from common.config import Config
from common.db import SQLiteWrapper
from common.utils import (
    extract_commands,
    is_valid,
    mark_source_urls_malicious,
    process_new_session,
)

logger = logging.getLogger("evaluator.py")

# Classification result stored into the `urls` row (column name -> value)
Result = dict[str, str]

VT_LIMIT_REASON = "VT limit exceeded"
VT_MINUTE_WINDOW_SECONDS = 60
HA_QUOTA_PER_MINUTE = 200
SHELL_SCRIPT_MIME_TYPES = ("application/x-sh", "application/x-shellscript", "text/plain",
                           "text/x-shellscript", "text/x-sh")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class _EvaluatorState:
    """Module state, set by init() (called from main() and by tests)."""

    config: Any = None
    db: Any = None
    proxies: dict[str, str] = field(default_factory=dict)

    # VT rate limit checks
    vt_minute_quota: int = 0              # max VT requests allowed per minute (from config)
    vt_minute_quota_cnt: int = 0          # VT requests made in the current minute
    vt_minute_quota_timestamp: datetime = field(default_factory=_utc_now)  # start of the minute
    vt_daily_quota_exceeded: bool = False  # True once the VT daily quota is hit (skip VT)
    vt_daily_quota_timestamp: datetime = field(default_factory=_utc_now)   # when it was hit

    # URLhaus blacklist for evaluating URLs
    blacklist: list[str] = field(default_factory=list)
    bl_last_updated: Optional[datetime] = None

    # Hybrid Analysis usage statistics
    # (logged by _log_ha_usage_if_ha_stats_interval_minutes_reached)
    ha_url_stats: Counter[str] = field(default_factory=Counter)
    ha_stats_started: float = 0.0

    # Scheduled fetches (10, 20, 30 min) of the reports of evaluator's own
    # submissions; a found report classifies the unclassified URLs.
    fetch_job: Any = None

    running_flag: bool = False


_state = _EvaluatorState()


def init(cfg: Config, db_conn: Optional[SQLiteWrapper] = None) -> None:
    """Set the module state from `cfg` and open the DB connection (or use `db_conn`).

    Called by main() before the main loop and by tests.
    """
    _state.config = cfg
    _state.proxies = {"http": cfg.http_proxy, "https": cfg.http_proxy} if cfg.http_proxy else {}

    _state.vt_minute_quota = cfg.vt_minute_quota
    _state.vt_minute_quota_cnt = 0
    _state.vt_minute_quota_timestamp = _utc_now()
    _state.vt_daily_quota_exceeded = False
    _state.vt_daily_quota_timestamp = _utc_now()

    _state.blacklist = []
    _state.bl_last_updated = None

    _state.ha_url_stats = Counter()
    _state.ha_stats_started = time.monotonic()
    hybrid_analysis.reset_request_stats()
    _state.fetch_job = ha_fetch_scheduler.FetchJob(cfg, by_evaluator=True)

    _state.db = db_conn if db_conn is not None else SQLiteWrapper(cfg.db_path)


def vt_stats_analysis(stats: dict[str, int]) -> str:
    """Classify a URL or file by VT 'last_analysis_stats'."""
    if total := sum(stats.values()):
        if (stats.get("malicious", 0) / total) > _state.config.vt_threshold["malicious"]:
            return "malicious"
        if (stats.get("harmless", 0) / total) > _state.config.vt_threshold["harmless"]:
            return "harmless"
    return "unclassified"


def vt_daily_quota_still_exceeded() -> bool:
    """Return True while the VT daily quota is exceeded.

    Resets the flag once a new day (UTC) has started. Checked by next_url() too, so URLs
    postponed by the quota are picked again after the reset even when no new URL arrives.
    """
    is_new_day = _state.vt_daily_quota_timestamp.date() < _utc_now().date()
    if _state.vt_daily_quota_exceeded and is_new_day:
        _state.vt_daily_quota_exceeded = False
    return _state.vt_daily_quota_exceeded


def _wait_for_vt_minute_quota() -> None:
    """Sleep until the next minute window when the VT minute quota is used up."""
    if _state.vt_minute_quota_cnt >= _state.vt_minute_quota:
        elapsed = (_utc_now() - _state.vt_minute_quota_timestamp).total_seconds()
        if elapsed < VT_MINUTE_WINDOW_SECONDS:
            sleep_time = VT_MINUTE_WINDOW_SECONDS - elapsed
            logger.debug(f"VT minute quota exceeded, sleeping for {sleep_time:.1f} seconds...")
            time.sleep(sleep_time)
        _state.vt_minute_quota_cnt = 0
        _state.vt_minute_quota_timestamp = _utc_now()
    _state.vt_minute_quota_cnt += 1


def _classify_by_vt_attributes(resource_type: str, attrs: dict[str, Any]) -> Result:
    """Build the classification from the attributes of a VT URL or file report."""
    if not (last_stats := attrs.get("last_analysis_stats")):
        return {}
    cls = vt_stats_analysis(last_stats)
    reason = f"VT {resource_type} check"
    if cls == "unclassified":
        reason += " inconclusive"
    result = {"classification": cls, "classification_reason": reason,
              "vt_stats": json.dumps(last_stats)}
    if cls == "malicious" and (
            threat := attrs.get("popular_threat_classification", {}).get("suggested_threat_label")):
        result.update(threat_label=threat)
    return result


def vt_request(resource_type: str, resource_id: str) -> Result:
    """Perform a VirusTotal API request for files or URLs and check last analysis stats."""
    result = {"classification": "unclassified", "classification_reason": "No entry"}

    # Skip VT until the daily quota is reset
    if vt_daily_quota_still_exceeded():
        result.update(classification_reason=VT_LIMIT_REASON)
        return result

    _wait_for_vt_minute_quota()
    try:
        with virustotal_python.Virustotal(_state.config.vt_key) as vt:
            response = vt.request(f"{resource_type.lower()}s/{resource_id}")
            result.update(_classify_by_vt_attributes(resource_type,
                                                     response.data.get("attributes", {})))
    except virustotal_python.VirustotalError as e:
        status_code = e.args[0].status_code
        if status_code == HTTPStatus.NOT_FOUND:
            logger.debug("Not found")
        elif status_code == HTTPStatus.TOO_MANY_REQUESTS:
            logger.warning("VT daily quota exceeded")
            _state.vt_daily_quota_exceeded = True
            _state.vt_daily_quota_timestamp = _utc_now()
            result.update(classification_reason=VT_LIMIT_REASON)
        else:
            logger.warning(f"Unexpected response from VirusTotal: {status_code}")
    return result


def search_for_nested_urls(content: bytes, src_url: str) -> None:
    """Extract new URLs from a downloaded shell script and add them to the DB."""
    try:
        decoded_content = content.decode("utf-8")
    except UnicodeDecodeError:
        return
    if session := extract_commands(decoded_content):
        new_urls = process_new_session(_state.db, _state.config, session, None,
                                       _utc_now().isoformat(), "URL content", src_url, None)
        if new_urls:
            logger.info(f"{len(new_urls)} new URLs found in a shell script downloaded from "
                        f"{src_url}: {new_urls}")


def _record_fetch(url: str, fetched_at: str, fetched: Optional[http_fetch.FetchResult],
                  content_id: Optional[int] = None, fetch_error: Optional[str] = None) -> None:
    """Persist one row of connection metadata of a download (`fetched` is None on a network error).

    Best-effort: any failure is logged and swallowed so content storage can
    never break the core evaluation pipeline.
    """
    if _state.db is None:
        return
    response = fetched.response if fetched else None
    try:
        content_store.record_download_observation(
            _state.db,
            url,
            content_id=content_id,
            fetched_at=fetched_at,
            source_ip=fetched.source_ip if fetched else None,
            status_code=getattr(response, "status_code", None),
            response_headers=dict(getattr(response, "headers", {}) or {}),
            fetch_error=fetch_error,
        )
    except Exception as e:
        logger.debug(f"Could not record download observation for {url}: {e}")


def _log_ha_lookup_failure(url: Optional[str], result: Any, outcome: str) -> None:  # noqa: ANN401
    """Log a Hybrid Analysis lookup that failed or was skipped (rate limit, HTTP error)."""
    result = result or {}
    last_status = result.get("last_error", {}).get("http_status") or result.get("http_status")
    resume = hybrid_analysis.paused_until()
    if outcome == "failed" and last_status == HTTPStatus.TOO_MANY_REQUESTS:
        _state.ha_url_stats["rate_limited"] += 1
        logger.warning(
            f"Hybrid Analysis rate limit hit (HTTP 429) while checking content of {url}; "
            f"lookups paused until {resume.isoformat(timespec='seconds') if resume else 'n/a'}"
        )
    elif outcome == "skipped" and resume:
        _state.ha_url_stats["rate_limited"] += 1
        logger.warning(
            f"Hybrid Analysis lookup for {url} skipped: rate limit pause after HTTP 429 "
            f"until {resume.isoformat(timespec='seconds')}"
        )
    elif outcome == "failed":
        logger.warning(f"Hybrid Analysis lookup for content of {url} failed (HTTP {last_status})")


def _check_hybrid_analysis(db_conn: Any, content_id: Optional[int], sha256: Optional[str],  # noqa: ANN401
                           url: Optional[str] = None) -> None:
    """Look up the stored payload's SHA-256 on Hybrid Analysis and save the answer.

    The answer (was it already detonated there?) goes into content.sandbox_info.
    Best-effort: never breaks the evaluation.
    """
    result, outcome = hybrid_analysis.check_content_outcome(db_conn, _state.config, content_id,
                                                            sha256)
    _state.ha_url_stats[outcome] += 1
    if outcome not in ("checked", "cached"):
        _log_ha_lookup_failure(url, result, outcome)
        return

    tested = bool(result and result.get("tested"))
    if tested:
        _state.ha_url_stats["tested"] += 1
    status = (f"already analysed ({len(result.get('reports') or [])} report(s))" if tested
              else "not analysed yet")
    stored = " [stored result]" if outcome == "cached" else ""
    logger.info(f"Hybrid Analysis: content {(sha256 or '')[:12]}... of {url} {status}{stored}")


def _find_stored_auto_submit_content(url: str, body: bytes) -> Optional[tuple[Any, ...]]:
    """Return the stored `content` row of `body` when it may be submitted to Hybrid Analysis.

    Only executables and scripts (AUTO_SUBMIT_CATEGORIES) qualify; returns
    (id, file_path, file_category, sandbox_info, sha256) or None.
    """
    sha256 = hashlib.sha256(body).hexdigest()
    try:
        row = _state.db.execute(
            "SELECT id, file_path, file_category, sandbox_info FROM content WHERE sha256 = ?",
            (sha256,)).fetchone()
    except Exception as e:
        logger.warning(f"Could not read stored content of {url}: {e}")
        return None
    if not row:
        logger.debug(f"Content of {url} is not stored, not submitted to Hybrid Analysis")
        return None
    if row[2] not in hybrid_analysis.AUTO_SUBMIT_CATEGORIES:
        logger.debug(f"Content of {url} is {row[2]}, not submitted to Hybrid Analysis")
        return None
    return (*row, sha256)


def ha_file_check(url: str, body: Optional[bytes]) -> Optional[Result]:
    """Classify an unclassified URL by Hybrid Analysis, or submit its content there.

    When the stored content is an executable or a script, classify the URL by
    the Hybrid Analysis report of the content, or submit the content when it
    has never been analysed. The report of a submission is fetched 10, 20 and
    30 min later (fetch_job) and then classifies the URL.
    Returns a classification dict when a report already decides, else None.
    Best-effort: never breaks the evaluation.
    """
    if not body or not hybrid_analysis.is_enabled(_state.config):
        return None
    if not (row := _find_stored_auto_submit_content(url, body)):
        return None
    content_id, file_path, category, sandbox_info, sha256 = row

    # The lookup made when the content was stored may already have the report.
    lookup = hybrid_analysis.get_lookup(sandbox_info)
    if lookup and lookup.get("tested"):
        # A report whose verdict does not decide (e.g. 'suspicious') gives None, nothing to submit.
        return hybrid_analysis.classification_from_lookup(lookup)
    environment_id = (getattr(_state.config, "ha_environment_id", None)
                      or hybrid_analysis.DEFAULT_ENVIRONMENT_ID)
    _, outcome = hybrid_analysis.submit_content(_state.db, _state.config, content_id, file_path,
                                                sha256, hybrid_analysis.EVALUATOR_SUBMITTER,
                                                environment_id)
    _state.ha_url_stats[f"submit_{outcome}"] += 1
    logger.info(f"Hybrid Analysis submission of unclassified {category} content {sha256[:12]}... "
                f"of {url}: {outcome}")
    if outcome not in ("already_analysed", "already_submitted"):
        return None
    row = _state.db.execute("SELECT sandbox_info FROM content WHERE id = ?",
                            (content_id,)).fetchone()
    return hybrid_analysis.classification_from_lookup(
        hybrid_analysis.get_lookup(row[0] if row else None))


def _format_ha_usage(elapsed: float, ha: dict[str, Any]) -> str:
    """Format the Hybrid Analysis usage of the last stats window into one log message."""
    stats = _state.ha_url_stats
    minutes = max(elapsed / 60, 1 / 60)
    return (
        f"Hybrid Analysis (last {elapsed / 60:.1f} min): "
        f"{stats['checked'] + stats['cached']} URLs with hash successfully checked "
        f"({stats['checked']} queried now, {stats['cached']} from stored result), "
        f"{stats['tested']} already analysed by HA, {stats['failed']} failed, "
        f"{stats['skipped']} skipped, {stats['submit_submitted']} unclassified samples submitted; "
        f"API: {ha['requests']} requests, "
        f"avg {ha['requests'] / minutes:.1f}/min, peak {ha['peak_per_minute']} in any 60 s window "
        f"(quota 200/min), HTTP statuses {ha['by_status']}, last Api-Limits {ha['api_limits']}"
    )


def _log_ha_usage_if_ha_stats_interval_minutes_reached(force: bool = False) -> None:
    """Log the Hybrid Analysis usage once the stats window has elapsed.

    Safe to call on every loop iteration: returns immediately unless the
    current stats window (`ha_stats_interval_minutes`, default 10) has elapsed.
    When it has, log how many URLs had their content hash checked on Hybrid
    Analysis and the API request rate, then start a new window.
    `force` logs immediately regardless of the window (on shutdown).
    """
    elapsed = time.monotonic() - _state.ha_stats_started
    if not force and elapsed < 60 * getattr(_state.config, "ha_stats_interval_minutes", 10):
        return
    ha = hybrid_analysis.request_stats()
    if ha["requests"] or any(_state.ha_url_stats.values()):
        logger.info(_format_ha_usage(elapsed, ha))
        if ha["by_status"].get(HTTPStatus.TOO_MANY_REQUESTS):
            logger.warning(f"Hybrid Analysis: HTTP 429 (rate limit) received "
                           f"{ha['by_status'][HTTPStatus.TOO_MANY_REQUESTS]}x "
                           f"in the last {elapsed / 60:.1f} min")
        elif ha["peak_per_minute"] >= HA_QUOTA_PER_MINUTE:
            logger.warning("Hybrid Analysis: peak request rate reached the 200/min quota")
    hybrid_analysis.reset_request_stats()
    _state.ha_url_stats.clear()
    _state.ha_stats_started = time.monotonic()


def _store_downloaded_content(url: str, body: bytes, mime_type: str,
                              fetched_at: str) -> tuple[Optional[int], Optional[str]]:
    """Deduplicate & persist a downloaded payload to disk.

    Returns (content_id, fetch_error): content_id is None when nothing was
    stored and fetch_error (a content_store.FETCH_ERRORS key) says why.
    """
    if _state.db is None:
        return None, "storage_disabled"
    if not body:
        return None, "empty_body"
    content_dir = getattr(_state.config, "content_dir", None)
    if not content_dir:
        return None, "storage_disabled"
    try:
        content_store.ensure_content_dir(content_dir)
        info = content_store.get_or_create_content(
            _state.db, content_dir, body, mime_type=mime_type or None, url=url
        )
        if info is None:
            logger.warning(
                f"Content for {url} ({len(body)} bytes) could not be written to "
                f"disk - skipping content record, observation will reference no payload"
            )
            return None, "storage_failed"
        _check_hybrid_analysis(_state.db, info.get("id"), info.get("sha256"), url)
    except Exception as e:
        logger.warning(f"Could not store content for {url}: {e}")
        return None, "storage_failed"
    return info.get("id"), None


class Content(NamedTuple):
    """Content of a URL downloaded by _fetch_and_store_content().

    sha1 and body are None when no usable body was downloaded (HTTP error,
    empty body, larger than max_file_size).
    """

    sha1: Optional[str]
    body: Optional[bytes]
    size: Optional[str]  # Content-Length header; for a too large body the bytes read before the cap
    mime: Optional[str]  # Content-Type header, or detected by libmagic


NO_CONTENT = Content(None, None, None, None)


def _detect_file_type(response: Optional[requests.Response], body: bytes) -> str:
    """Return the MIME type from the Content-Type header, or detected by libmagic."""
    if response is not None and "content-type" in response.headers:
        return str(response.headers["content-type"].split(";")[0])
    try:
        return str(magic.from_buffer(body, mime=True))
    except Exception as e:
        logger.debug(f"Couldn't determine file type: {e}")
        return ""


def _fetch_and_store_content(url: str) -> Content:
    """Download `url` once, store the payload and log the fetch.

    The download is bounded (common.http_fetch: max_file_size cap, deadline
    for the whole download, public destinations only).

    Side effects (all best-effort, never breaking classification):
      - records a download_observation row (timestamp, source IP, status code,
        response headers) via _record_fetch - both on failure (content_id=None
        plus a fetch_error reason, also for network errors) and on success
      - stores a usable payload deduplicated on disk (keyed by SHA-256) via
        _store_downloaded_content, linking it through content_id
      - when the body is a shell script, extracts nested URLs from it
        (search_for_nested_urls) and links them as derived-from `url`

    Returns a Content. Raises only on network-level errors.
    """
    fetched_at = _utc_now().isoformat(timespec="seconds")
    try:
        fetched = http_fetch.fetch(url, _state.config, _state.proxies)
    except requests.exceptions.RequestException as e:
        # No response at all -- still log the attempt so the Content tab can say why.
        _record_fetch(url, fetched_at, None,
                      fetch_error=content_store.fetch_error_from_exception(e))
        raise
    if fetched.body is None:
        _record_fetch(url, fetched_at, fetched, fetch_error=fetched.error)
        if fetched.error == "oversized":
            return Content(None, None, str(fetched.size), None)
        return NO_CONTENT
    body = fetched.body
    file_type = _detect_file_type(fetched.response, body)

    # Search the downloaded content for new URLs
    if file_type in SHELL_SCRIPT_MIME_TYPES:
        search_for_nested_urls(body, url)

    # Persist the raw payload (deduplicated) and log the fetch metadata
    content_id, fetch_error = _store_downloaded_content(url, body, file_type, fetched_at)
    _record_fetch(url, fetched_at, fetched, content_id=content_id, fetch_error=fetch_error)

    content_size = fetched.response.headers.get("Content-Length") if fetched.response else None
    return Content(hashlib.sha1(body).hexdigest(), body,
                   content_size if content_size and content_size.isdigit() else None, file_type)


# Reasons that classify a URL by its content alone; only these are inherited
# by other URLs serving the same content (get_same_content_classification).
CONTENT_REASONS = ("MB file check", "VT file check", "Hybrid Analysis check", "Same content")


def is_same_content(url: str, body: Optional[bytes]) -> bool:
    """Return True when another URL with the same content is classified by its content alone."""
    return get_same_content_classification(url, body) is not None


def get_same_content_classification(url: str, body: Optional[bytes]) -> Optional[Result]:
    """Return the classification of another URL that served the same content.

    The other URL must be evaluated, serve the same content (same SHA-256) and
    be classified `malicious` / `harmless` by the content alone
    (CONTENT_REASONS), else None. URL-level decisions (blacklist, VT URL check,
    manual edits) are not inherited. When such URLs disagree (both malicious
    and harmless), nothing is inherited.
    """
    if not body or _state.db is None:
        return None
    sha256 = hashlib.sha256(body).hexdigest()
    rows = _state.db.execute(
        "SELECT u.url, u.classification, u.threat_label, u.vt_stats FROM content c "
        "JOIN download_observations d ON d.content_id = c.id JOIN urls u ON u.url = d.url "
        "WHERE c.sha256 = ? AND u.url != ? AND u.evaluated = 'yes' "
        "AND u.classification IN ('malicious', 'harmless') "
        f"AND u.classification_reason IN ({', '.join('?' * len(CONTENT_REASONS))}) "
        "ORDER BY d.fetched_at DESC",
        (sha256, url, *CONTENT_REASONS),
    ).fetchall()
    if not rows:
        return None
    if len({row[1] for row in rows}) > 1:
        logger.debug(f"URLs with the same content as {url} are classified differently, "
                     f"not inherited")
        return None
    src_url, classification, threat_label, vt_stats = rows[0]
    logger.debug(f"URL {url} has the same content as {src_url} ({classification})")
    result = {"classification": classification, "classification_reason": "Same content"}
    if threat_label:
        result.update(threat_label=threat_label)
    if vt_stats:
        result.update(vt_stats=vt_stats)
    return result


MB_ATTEMPTS = 3      # tries per lookup when MalwareBazaar is temporarily unavailable
MB_RETRY_DELAY = 2   # seconds before the first retry, doubled for each next one


def _is_mb_temporarily_unavailable(status_code: int) -> bool:
    return (status_code >= HTTPStatus.INTERNAL_SERVER_ERROR
            or status_code == HTTPStatus.TOO_MANY_REQUESTS)


def mb_file_check(sha1: str) -> Optional[Result]:
    """Return a MalwareBazaar classification dict when the SHA-1 is known, else None.

    Temporary failures (HTTP 5xx / 429 from the abuse.ch gateway, network errors)
    are retried; a warning is logged only when all attempts fail.
    """
    error: Optional[Union[Exception, str]] = None
    for attempt in range(MB_ATTEMPTS):
        if attempt:
            time.sleep(MB_RETRY_DELAY * 2 ** (attempt - 1))
        try:
            mb_resp = requests.post(_state.config.mb_url, data={"query": "get_info", "hash": sha1},
                                    headers={"Auth-Key": _state.config.mb_key}, timeout=30)
        except requests.exceptions.RequestException as e:
            error = e
            continue
        if _is_mb_temporarily_unavailable(mb_resp.status_code):
            error = f"HTTP {mb_resp.status_code}"
            logger.debug(f"MalwareBazaar temporarily unavailable ({error}), "
                         f"attempt {attempt + 1}/{MB_ATTEMPTS}")
            continue
        try:
            if mb_resp.json().get("query_status") == "ok":
                return {"classification": "malicious", "classification_reason": "MB file check"}
        except Exception:
            logger.warning(f"Unexpected response from MalwareBazaar: HTTP {mb_resp.status_code} "
                           f"{mb_resp.text[:200]!r}")
        return None
    logger.warning(f"MalwareBazaar lookup of {sha1} failed after {MB_ATTEMPTS} attempts: {error}")
    return None


def vt_url_lookup(url: str) -> Result:
    """Classify `url` by its VirusTotal URL report."""
    return vt_request("URL", urlsafe_b64encode(url.encode()).decode().strip("="))


def vt_file_check(content: Content) -> Result:
    """Classify the downloaded `content` by its SHA-1 hash on VirusTotal.

    `content` comes from _fetch_and_store_content; MalwareBazaar is checked
    before by evaluate_url.
    """
    try:
        if content.sha1 is None:
            # No usable body: over max_file_size (only then the size is known) or none at all.
            if content.size is not None:
                return {"classification": "unclassified", "classification_reason": "File too large",
                        "content_size": content.size}
            return {"classification": "unclassified", "classification_reason": "No content"}

        result = {"hash": content.sha1}
        if content.size is not None:
            result.update(content_size=content.size)
        if content.mime:
            result.update(file_mime_type=content.mime)

        result.update(**vt_request("file", content.sha1))
    except Exception as e:
        logger.warning(f"Failed to analyze URL content: {type(e)}: {e}")
        return {"classification": "unclassified", "classification_reason": "Internal error"}
    return result


def _is_blacklist_outdated() -> bool:
    if not _state.blacklist or _state.bl_last_updated is None:
        return True
    max_age = timedelta(minutes=_state.config.bl_update_time)
    return _state.bl_last_updated + max_age < _utc_now()


def _update_blacklist() -> bool:
    """Download the URLhaus blacklist; return False when the download failed."""
    logger.debug(f"Downloading blacklist from {_state.config.urlhaus_blacklist_url}")
    try:
        content = requests.get(_state.config.urlhaus_blacklist_url).content.decode("utf-8")
    except Exception as e:
        logger.error(f"Error while downloading blacklist: {e}")
        return False
    _state.blacklist = [line for line in content.splitlines() if not line.startswith("#")]
    _state.bl_last_updated = _utc_now()
    return True


def is_blacklisted(url: str) -> bool:
    """Check if the URL is blacklisted in URLhaus."""
    if _is_blacklist_outdated() and not _update_blacklist():
        return False
    return url in _state.blacklist


def _delete_flood_urls(urls_to_delete: list[str]) -> None:
    """Delete the flood URLs of one domain together with their orphaned content."""
    content_ids: set[int] = set()
    if urls_to_delete:
        try:
            content_ids = {cid for cid, _ in content_store.content_ids_for_urls(_state.db,
                                                                                urls_to_delete)}
        except Exception as e:
            logger.warning(f"Could not resolve content for domain-flood URLs: {e}")
    content_store.delete_urls(_state.db, urls_to_delete)
    if content_ids:
        try:
            content_store.cleanup_orphan_content(_state.db, candidates=content_ids)
        except Exception as e:
            logger.warning(f"Orphan content cleanup failed (domain flood): {e}")


def _url_domain(url: str) -> Optional[str]:
    """Return the domain stored with `url`, None when the URL is not in the DB."""
    row = _state.db.execute("SELECT domain FROM urls WHERE url=?", (url,)).fetchone()
    return row[0] if row else None


def is_above_domain_threshold(url: str) -> bool:
    """Return True when the domain of `url` has more URLs than same_domain_all_sessions.

    Such a domain is probably a DDoS target.
    """
    if not (domain := _url_domain(url)):
        return False
    urls_from_domain = _state.db.execute(
        "SELECT COUNT(*) FROM urls WHERE domain = ?", (domain,)
    ).fetchone()[0]
    return bool(urls_from_domain > _state.config.ddos_threshold["same_domain_all_sessions"])


def delete_domain_flood_urls(url: str) -> bool:
    """Delete all non-malicious URLs of the domain of `url` (with their orphaned content).

    Returns True when `url` itself was deleted.
    """
    domain = _url_domain(url)
    # Only non-malicious URLs are flood candidates; parameterised (no string
    # interpolation) and cascaded via ON DELETE CASCADE to dependent tables.
    urls_to_delete = [
        u[0] for u in _state.db.execute(
            "SELECT url FROM urls WHERE domain = ? AND classification != 'malicious'",
            (domain,),
        ).fetchall()
    ]
    _delete_flood_urls(urls_to_delete)
    logger.info(f"Deleted {len(urls_to_delete)} URLs from domain {domain} "
                f"(global threshold exceeded)")
    logger.debug(f"Deleted URLs: {tuple(urls_to_delete)}")
    # A malicious URL is kept and still has to be evaluated (else next_url() returns it forever).
    return url in urls_to_delete


def download_content(url: str) -> Optional[Content]:
    """Download and store the content of `url`; None only on a network error.

    Network-level errors only mark the URL unreachable later; they must not
    prevent the fast classification paths.
    """
    try:
        return _fetch_and_store_content(url)
    except requests.exceptions.RequestException:
        return None
    except Exception as e:
        # Not a network error: the URL may be reachable, evaluate it without content.
        logger.warning(f"Failed to download content of {url}: {type(e).__name__}: {e}")
        return NO_CONTENT


def has_content(content: Optional[Content]) -> bool:
    """Return True when a usable body was downloaded (its hashes are known)."""
    return content is not None and content.sha1 is not None


def _no_content_reason(content: Optional[Content]) -> Result:
    """Return why the URL has no content: no response, a too large or no usable body."""
    if content is None:
        return {"classification_reason": "Connection error"}
    if content.size is not None:
        return {"classification_reason": "File too large", "content_size": content.size}
    return {"classification_reason": "No content"}


def classify_without_content(url: str, content: Optional[Content], result: Result) -> Result:
    """Classify a URL without downloaded content by its VirusTotal URL report.

    Only the URL is classified; without a verdict it is unreachable (temporary
    until the AI pipeline classifies it).
    """
    logger.debug("Checking VirusTotal URL")
    result.update(**vt_url_lookup(url))
    if result.get("classification") in ("malicious", "harmless"):
        return result
    result.update(classification="unreachable", **_no_content_reason(content))
    return result


def _content_details(content: Content) -> Result:
    """Hash, size and MIME type of the downloaded content stored with the URL."""
    details = {"hash": cast(str, content.sha1)}
    if content.size is not None:
        details.update(content_size=content.size)
    if content.mime:
        details.update(file_mime_type=content.mime)
    return details


def classify_with_content(url: str, content: Content, result: Result) -> Result:
    """Classify a URL with downloaded content (the URL and its content).

    Same content as a classified URL, MalwareBazaar, VirusTotal file report and
    Hybrid Analysis; without a verdict the URL stays unclassified (until the AI
    pipeline classifies it).
    """
    logger.debug("Checking URLs with the same content")
    if is_same_content(url, content.body):
        same = cast(Result, get_same_content_classification(url, content.body))
        return {**result, **same, **_content_details(content)}

    if mb := mb_file_check(cast(str, content.sha1)):
        return {**result, **mb}

    logger.debug("Checking content hash on VirusTotal")
    result.update(**vt_file_check(content))
    if result.get("classification_reason") == VT_LIMIT_REASON:
        logger.debug(f"URL {url} will be re-evaluated after VirusTotal rate limit is reset")
        result.update(evaluated="no", eval_later="yes")
        return result
    if result.get("classification") != "unclassified":
        return result

    # Still unclassified: an executable or script content goes to Hybrid Analysis.
    if ha := ha_file_check(url, content.body):
        result.update(**ha)
    return result


def evaluate_url(url: str) -> Optional[Result]:
    """Evaluate one URL (pipeline in bin/README.md).

    1. URL format (is_valid) -> invalid
    2. Global same-domain threshold (is_above_domain_threshold) -> the flood URLs
       are deleted (delete_domain_flood_urls), before the download, so a flood
       costs no requests
    3. Download and store the content, always (download_content: SHA-1,
       SHA-256, Magika file type, Hybrid Analysis SHA-256 lookup of new content)
    4. URLhaus blacklist (is_blacklisted) -> malicious
    5. Without content (has_content): VirusTotal URL report (vt_url_lookup),
       without a verdict -> unreachable (classify_without_content)
    6. With content: same content as a classified URL (is_same_content),
       MalwareBazaar (mb_file_check), VirusTotal file report (vt_file_check),
       Hybrid Analysis (ha_file_check), without a verdict -> unclassified
       (classify_with_content)
    Returns a result dict, None when the URL was deleted by the domain
    threshold, or evaluated=no/eval_later=yes when the VT rate limit was hit
    in step 6.
    """
    result = {"evaluated": "yes", "eval_later": "no"}

    logger.debug("Checking validity")
    if not is_valid(url):
        return {**result, "classification": "invalid", "classification_reason": "Invalid format"}

    logger.debug("Checking domain threshold")
    if is_above_domain_threshold(url) and delete_domain_flood_urls(url):
        return None

    # Always download & analyze content for the newly processed URL (even when
    # the URL is already decided by the blacklist below), so the Content
    # tab has a sample + fetch history.
    content = download_content(url)

    logger.debug("Checking evaluation blacklist")
    if is_blacklisted(url):
        return {**result, "classification": "malicious", "classification_reason": "Blacklist check"}

    if not has_content(content):
        return classify_without_content(url, content, result)
    return classify_with_content(url, cast(Content, content), result)


def next_url() -> Optional[str]:
    """Return the next URL waiting for evaluation, or None.

    While the VT daily quota is exceeded, URLs postponed until the quota reset are skipped.
    """
    query = "SELECT url FROM urls WHERE evaluated = 'no'"
    if vt_daily_quota_still_exceeded():
        query += " AND eval_later = 'no'"
    row = _state.db.execute(query + " LIMIT 1;").fetchone()
    return row[0] if row else None


def process_url(url: str) -> Optional[Result]:
    """Evaluate one URL and store the result.

    Updates its `urls` row, records the decision in classification_history and,
    when it is malicious, marks the source URLs it was downloaded from as
    malicious too (back-propagation). Returns the evaluation result, or None
    when the URL was deleted by the domain threshold.
    """
    if not (result := evaluate_url(url)):
        logger.info(f"URL {url} was not classified, it was deleted by the domain threshold")
        return None
    logger.info(f"URL {url} was classified as {result['classification']}, "
                f"reason: {result['classification_reason']}")

    # Update DB record
    items = list(result.items())
    set_clause = ", ".join([f"{k} = ?" for k, _ in items])
    params = (*tuple(v for _, v in items), url)
    _state.db.execute(f"UPDATE urls SET {set_clause} WHERE url = ?", params)

    # Record the decision in the classification history (skip when the URL
    # could not be fully evaluated yet and will be retried later - there is
    # no new classification decision to log in that case).
    if result.get("evaluated") == "yes":
        _state.db.record_classification(
            url,
            result["classification"],
            reason=result.get("classification_reason"),
            actor="evaluator"
        )

    # If the URL was classified as malicious, mark all source URLs that led to it as malicious
    if result["classification"] == "malicious" and (
            src_urls := mark_source_urls_malicious(_state.db, url, "evaluator-backprop")):
        logger.info(f"URLs {src_urls} were classified as malicious because they downloaded "
                    f"content from a malicious URL ({url})")
    return result


def sigint_handler(signum: int, frame: Optional[FrameType]) -> None:
    """Stop the main loop after the current URL."""
    names: dict[int, str] = {signal.SIGINT: "SIGINT", signal.SIGTERM: "SIGTERM",
                             signal.SIGABRT: "SIGABRT"}
    logger.info(f"Signal {names.get(signum, signum)} received, going to stop")
    _state.running_flag = False


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Evaluates URLs stored in the database")
    parser.add_argument("--config", "-c", action="store", default="/etc/url_evaluator/config.yaml",
                        help="Path to evaluator config file")
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose mode")
    return parser.parse_args()


def _setup_logging(verbose: bool) -> None:
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)-15s %(name)s [%(levelname)s] %(message)s",
                        datefmt="%Y-%m-%dT%H:%M:%S")
    if verbose:
        logger.setLevel("DEBUG")
    # No APScheduler logs about the HA fetch job (job added, scheduler started / shut down)
    logging.getLogger("apscheduler").setLevel(logging.WARNING)


def _run_evaluation_loop() -> None:
    """Evaluate waiting URLs until a stop signal arrives."""
    _state.running_flag = True
    while _state.running_flag:
        _log_ha_usage_if_ha_stats_interval_minutes_reached()
        if not (url := next_url()):
            logger.debug("No URLs to check, sleeping for 10 seconds")
            time.sleep(10)
            continue

        try:
            logger.debug(f"Evaluating {url}")
            process_url(url)
        except Exception as e:
            logger.exception(f"Error while evaluating URL {url}: {type(e)}: {e}")


def main() -> None:
    """Run the evaluator: load the config and evaluate URLs until stopped."""
    args = _parse_args()
    _setup_logging(args.verbose)

    logger.debug(f"Loading config from {args.config}")
    try:
        cfg = Config(args.config)
    except Exception as e:
        logger.fatal(f"Error while loading configuration file: {e}")
        sys.exit(1)

    for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGABRT):
        signal.signal(signum, sigint_handler)

    # Set module state (proxy, VT quotas, blacklist, HA stats) and open DB connection
    init(cfg)

    # Reports of samples submitted by evaluator (10, 20, 30 min after submission)
    scheduler = BackgroundScheduler(timezone=cfg.scheduler["timezone"])
    _state.fetch_job.schedule(scheduler)
    scheduler.start()

    logger.info("Started")
    _run_evaluation_loop()

    scheduler.shutdown(wait=True)
    _log_ha_usage_if_ha_stats_interval_minutes_reached(force=True)
    _state.db.close()
    logger.info("Stopped")


if __name__ == "__main__":
    main()
