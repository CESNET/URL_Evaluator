# Author: Lukáš Šimoník, xsimonl00@stud.fit.vutbr.cz

"""Context about a URL for the LLM suggestion (bin/llm_classifier.py, beta).

``build_context(db, config, url, levels)`` collects what the evaluator already
knows about the URL, split into levels that can be switched on and off (to
compare how much each of them helps):

* ``L0`` - the URL itself (always included),
* ``L1`` - metadata: first / last seen, occurrences, activity, sources,
  honeynets, URLs it was found in / that were found in its content,
* ``L2`` - honeypot sessions (attacker shell commands) mentioning the URL,
* ``L3`` - downloaded content: versions, HTTP status, Magika type and an
  excerpt of text content,
* ``L4`` - facts from external services: VirusTotal stats, Hybrid Analysis
  verdict (as facts only, the model is never asked about reputation).

Every string that comes from attackers or from the database passes through
``common.llm.llm_sanitize`` before it enters the context; the result contains
only plain, defanged text, numbers and lists (JSON serialisable).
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


def _label(value: object) -> str | None:
    """Short database value as defanged plain text (None stays None)."""
    if value is None:
        return None
    return llm_sanitize.defang(llm_sanitize.clean_text(value, MAX_LABEL_CHARS))


def _json(raw: object) -> dict[str, Any] | None:
    if not raw:
        return None
    try:
        value = json.loads(str(raw))
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def _metadata(db: SQLiteWrapper, url: str, row: tuple[Any, ...]) -> dict[str, Any]:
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
        "first_seen": _label(first_seen),
        "last_seen": _label(last_seen),
        "occurrences": occurrences,
        "status": _label(status),
        "last_active": _label(last_active),
        "sources": [_label(s) for s in sources],
        "honeynets": [_label(h) for h in honeynets],
        "observations": observations,
        "found_in_content_of": [llm_sanitize.escape_url(u) for u in found_in],
        "urls_found_in_its_content": len(found),
        "urls_found_in_its_content_sample": [
            llm_sanitize.escape_url(r[0]) for r in found[:MAX_RELATED_URLS]
        ],
    }


def _sessions(db: SQLiteWrapper, url: str, max_chars: int) -> dict[str, Any]:
    """Defanged, deduplicated sessions, all together at most `max_chars` long."""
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


def _read_excerpt(
    version: dict[str, Any], config: Config, max_chars: int
) -> tuple[str | None, str | None]:
    """Return (excerpt, note) of the stored content of `version`."""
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


def _content(
    db: SQLiteWrapper, config: Config, url: str, max_chars: int
) -> tuple[dict[str, Any], int | None]:
    """L3 section and the id of the latest stored content (None when nothing was downloaded)."""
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
            "failure": _label(last["failure"]),
            "fetched_at": _label(last["last_fetched"]),
        },
    }
    if not stored:
        return section, None
    latest = stored[-1]
    content_type = latest["content_type"] or {}
    headers = latest["response_headers"] or {}
    section["latest_content"] = {
        "size": latest["file_size"],
        "mime_type": _label(latest["mime_type"]),
        "category": _label(content_type.get("category")),
        "type": _label(content_type.get("label")),
        "description": _label(content_type.get("description")),
        "status_code": latest["status_code"],
        "served_from_ip": _label(latest["source_ip"]),
        "headers": {name: _label(headers[name]) for name in HEADERS if headers.get(name)},
    }
    if content_type.get("category") in TEXT_CATEGORIES:
        excerpt, note = _read_excerpt(latest, config, max_chars)
        section["latest_content"]["excerpt"] = excerpt
        if note:
            section["latest_content"]["excerpt_note"] = note
    return section, latest["content_id"]


def _external(
    db: SQLiteWrapper, content_id: int | None, url_vt_stats: object, url_threat_label: object
) -> dict[str, Any]:
    section: dict[str, Any] = {
        "virustotal_url": _json(url_vt_stats),
        "threat_label": _label(url_threat_label),
    }
    if content_id is None:
        return section
    row = db.execute(
        "SELECT vt_stats, threat_label, sandbox_info FROM content WHERE id = ?", (content_id,)
    ).fetchone()
    if row is None:
        return section
    vt_stats, threat_label, sandbox_info = row
    section["virustotal_content"] = _json(vt_stats)
    section["content_threat_label"] = _label(threat_label)
    lookup = hybrid_analysis.get_lookup(sandbox_info)
    if isinstance(lookup, dict) and lookup.get("http_status") is not None:
        overview = lookup.get("overview") or {}
        section["hybrid_analysis"] = {
            "analysed": bool(lookup.get("tested")),
            "verdict": _label(overview.get("verdict")),
            "threat_score": overview.get("threat_score"),
            "family": _label(overview.get("vx_family")),
            "tags": [_label(t) for t in (overview.get("tags") or [])][:MAX_RELATED_URLS],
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
        context["metadata"] = _metadata(db, url, row[:5])

    # L2: honeypot sessions
    if "L2" in selected:
        max_chars = getattr(config, "llm_max_session_chars", DEFAULT_MAX_SESSION_CHARS)
        context["sessions"] = _sessions(db, url, max_chars)

    # L3: downloaded content; its id is needed by L4 as well (VT / sandbox results of the content)
    if "L3" in selected or "L4" in selected:
        max_chars = getattr(config, "llm_max_content_chars", DEFAULT_MAX_CONTENT_CHARS)
        content_section, context["content_id"] = _content(db, config, url, max_chars)
        if "L3" in selected:
            context["content"] = content_section

    # L4: results of external services
    if "L4" in selected:
        context["external"] = _external(db, context["content_id"], row[5], row[6])

    return context
