# Author: Lukáš Šimoník, xsimonl00@stud.fit.vutbr.cz

"""Context about a URL for the LLM suggestion, split into levels (all strings sanitized).

- L0: URL (always), L1: metadata, L2: honeypot sessions,
- L3: downloaded content, L4: VirusTotal / Hybrid Analysis facts.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from common import content_store, hybrid_analysis
from common.config import Config
from common.db import SQLiteWrapper
from common.llm import llm_sanitize

logger = logging.getLogger(__name__)

LEVELS = ("L0", "L1", "L2", "L3", "L4")
DEFAULT_MAX_SESSION_CHARS = 4000
DEFAULT_MAX_CONTENT_CHARS = 4000
MAX_RELATED_URLS = 10  # parent / child URLs listed in L1
MAX_LABEL_CHARS = 200  # short values from the database (source names, MIME types, ...)
# Content categories (common/file_classifier.CATEGORIES) whose text is excerpted in L3.
TEXT_CATEGORIES = ("script", "html", "text", "source_code", "json")
# Response headers included in L3.
HEADERS = ("Content-Type", "Content-Disposition", "Server")


def _sanitize_short_value(value: object) -> str | None:
    """Short database value as defanged plain text (None stays None)."""
    if value is None:
        return None
    return llm_sanitize.defang(llm_sanitize.clean_text(value, MAX_LABEL_CHARS))


def _parse_json_dict(raw: object) -> dict[str, Any] | None:
    """JSON object stored in the database as a dict (None when empty, invalid or not a dict)."""
    if not raw:
        return None
    try:
        value = json.loads(str(raw))
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def _build_metadata_section(db: SQLiteWrapper, url: str, row: tuple[Any, ...]) -> dict[str, Any]:
    """L1: first / last seen, occurrences, status, sources, honeynets and related URLs."""
    first_seen, last_seen, occurrences, status, last_active = row
    sources = [
        r[0]
        for r in db.execute(
            "SELECT source FROM url_source WHERE url = ? ORDER BY source", (url,)
        ).fetchall()
    ]
    honeynets = [
        r[0]
        for r in db.execute(
            "SELECT DISTINCT honeynet FROM observations WHERE url = ? AND honeynet IS NOT NULL "
            "ORDER BY honeynet",
            (url,),
        ).fetchall()
    ]
    observations = db.execute("SELECT COUNT(*) FROM observations WHERE url = ?", (url,)).fetchone()[
        0
    ]
    found_in = [
        r[0]
        for r in db.execute(
            "SELECT src_url FROM discovered_urls WHERE url = ? ORDER BY src_url LIMIT ?",
            (url, MAX_RELATED_URLS),
        ).fetchall()
    ]
    found = db.execute(
        "SELECT url FROM discovered_urls WHERE src_url = ? ORDER BY url", (url,)
    ).fetchall()
    return {
        "first_seen": _sanitize_short_value(first_seen),
        "last_seen": _sanitize_short_value(last_seen),
        "occurrences": occurrences,
        "status": _sanitize_short_value(status),
        "last_active": _sanitize_short_value(last_active),
        "sources": [_sanitize_short_value(s) for s in sources],
        "honeynets": [_sanitize_short_value(h) for h in honeynets],
        "observations": observations,
        "found_in_content_of": [llm_sanitize.escape_url(u) for u in found_in],
        "urls_found_in_its_content": len(found),
        "urls_found_in_its_content_sample": [
            llm_sanitize.escape_url(r[0]) for r in found[:MAX_RELATED_URLS]
        ],
    }


def _build_sessions_section(db: SQLiteWrapper, url: str, max_chars: int) -> dict[str, Any]:
    """L2: defanged, deduplicated honeypot sessions, all together at most `max_chars` long."""
    rows = db.execute(
        "SELECT s.session FROM url_session AS us JOIN sessions AS s ON s.session_hash = us.session "
        "WHERE us.url = ? ORDER BY us.id",
        (url,),
    ).fetchall()
    texts: list[str] = []
    seen: set[str] = set()
    total = omitted = 0
    for (raw,) in rows:
        text = llm_sanitize.defang(llm_sanitize.clean_text(raw))
        if not text or text in seen:
            continue
        seen.add(text)
        if total >= max_chars:
            omitted += 1
            continue
        text = llm_sanitize.truncate(text, max_chars - total)
        texts.append(text)
        total += len(text)
    return {"count": len(seen), "omitted": omitted, "sessions": texts}


def _read_content_excerpt(
    version: dict[str, Any], config: Config, max_chars: int
) -> tuple[str | None, str | None]:
    """Read the stored content of `version` and return (excerpt, note why there is none)."""
    path = version.get("file_path")
    if not path and version.get("sha256"):
        path = content_store.content_file_path(config.content_dir, version["sha256"])
    try:
        # bytes enough for max_chars characters of UTF-8 text
        with Path(path).open("rb") as f:  # type: ignore[arg-type]
            data = f.read(max_chars * 4 + 4)
    except (OSError, TypeError):
        return None, "stored content not available"
    excerpt = llm_sanitize.text_excerpt(data, max_chars)
    return excerpt, None if excerpt is not None else "content is not readable text"


def _build_content_section(
    db: SQLiteWrapper, config: Config, url: str, max_chars: int
) -> tuple[dict[str, Any], int | None]:
    """L3: download history and the latest content; also returns its id (None if not stored)."""
    versions = content_store.get_content_versions(db, url)
    if not versions:
        return {"downloaded": False}, None
    stored = [v for v in versions if v["content_id"] is not None]
    last = versions[-1]
    section: dict[str, Any] = {
        "downloaded": bool(stored),
        "versions": len(versions),
        "content_changed": sum(1 for v in versions if v["changed"]),
        "last_fetch": {
            "status_code": last["status_code"],
            "failure": _sanitize_short_value(last["failure"]),
            "fetched_at": _sanitize_short_value(last["last_fetched"]),
        },
    }
    if not stored:
        return section, None
    latest = stored[-1]
    content_type = latest["content_type"] or {}
    headers = latest["response_headers"] or {}
    section["latest_content"] = {
        "size": latest["file_size"],
        "mime_type": _sanitize_short_value(latest["mime_type"]),
        "category": _sanitize_short_value(content_type.get("category")),
        "type": _sanitize_short_value(content_type.get("label")),
        "description": _sanitize_short_value(content_type.get("description")),
        "status_code": latest["status_code"],
        "served_from_ip": _sanitize_short_value(latest["source_ip"]),
        "headers": {
            name: _sanitize_short_value(headers[name]) for name in HEADERS if headers.get(name)
        },
    }
    if content_type.get("category") in TEXT_CATEGORIES:
        excerpt, note = _read_content_excerpt(latest, config, max_chars)
        section["latest_content"]["excerpt"] = excerpt
        if note:
            section["latest_content"]["excerpt_note"] = note
    return section, latest["content_id"]


def _build_external_section(
    db: SQLiteWrapper, content_id: int | None, url_vt_stats: object, url_threat_label: object
) -> dict[str, Any]:
    """L4: VirusTotal stats and threat labels of the URL and its content, Hybrid Analysis."""
    section: dict[str, Any] = {
        "virustotal_url": _parse_json_dict(url_vt_stats),
        "threat_label": _sanitize_short_value(url_threat_label),
    }
    if content_id is None:
        return section
    row = db.execute(
        "SELECT vt_stats, threat_label, sandbox_info FROM content WHERE id = ?", (content_id,)
    ).fetchone()
    if row is None:
        return section
    vt_stats, threat_label, sandbox_info = row
    section["virustotal_content"] = _parse_json_dict(vt_stats)
    section["content_threat_label"] = _sanitize_short_value(threat_label)
    lookup = hybrid_analysis.get_lookup(sandbox_info)
    if isinstance(lookup, dict) and lookup.get("http_status") is not None:
        overview = lookup.get("overview") or {}
        tags = overview.get("tags") or []
        section["hybrid_analysis"] = {
            "analysed": bool(lookup.get("tested")),
            "verdict": _sanitize_short_value(overview.get("verdict")),
            "threat_score": overview.get("threat_score"),
            "family": _sanitize_short_value(overview.get("vx_family")),
            "tags": [_sanitize_short_value(t) for t in tags[:MAX_RELATED_URLS]],
        }
    return section


def build_context(
    db: SQLiteWrapper, config: Config, url: str, levels: list[str] | tuple[str, ...] | None = None
) -> dict[str, Any]:
    """Return the context of `url` for the selected `levels` (default llm_context_levels).

    Raises ValueError for an unknown level or a URL that is not in the database.
    """
    if levels is None:
        levels = getattr(config, "llm_context_levels", None) or LEVELS
    unknown = [level for level in levels if level not in LEVELS]
    if unknown:
        raise ValueError(f"Unknown context level(s): {', '.join(map(str, unknown))}")
    row = db.execute(
        "SELECT first_seen, last_seen, occurrences, status, last_active, vt_stats, threat_label "
        "FROM urls WHERE url = ?",
        (url,),
    ).fetchone()
    if row is None:
        raise ValueError("URL is not in the database")

    # L0 is always included, the other levels only when selected
    selected = ["L0", *(level for level in LEVELS[1:] if level in levels)]
    context: dict[str, Any] = {"levels": selected, "content_id": None}

    # L0: the URL itself
    context["url"] = llm_sanitize.escape_url(url)

    # L1: metadata (first / last seen, sources, honeynets, related URLs)
    if "L1" in selected:
        context["metadata"] = _build_metadata_section(db, url, row[:5])

    # L2: honeypot sessions
    if "L2" in selected:
        max_chars = getattr(config, "llm_max_session_chars", DEFAULT_MAX_SESSION_CHARS)
        context["sessions"] = _build_sessions_section(db, url, max_chars)

    # L3: downloaded content; its id is needed by L4 as well (VT / sandbox results of the content)
    if "L3" in selected or "L4" in selected:
        max_chars = getattr(config, "llm_max_content_chars", DEFAULT_MAX_CONTENT_CHARS)
        content_section, context["content_id"] = _build_content_section(db, config, url, max_chars)
        if "L3" in selected:
            context["content"] = content_section

    # L4: results of external services
    if "L4" in selected:
        context["external"] = _build_external_section(db, context["content_id"], row[5], row[6])

    return context
