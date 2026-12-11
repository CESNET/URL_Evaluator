import regex
import hashlib
import logging
from collections import Counter, defaultdict
from typing import Any, Optional
from urllib.parse import urlparse

try:
    from common import content_store
except Exception:  # pragma: no cover - optional dependency at import time
    content_store = None

LOGFORMAT = "%(asctime)-15s %(name)s [%(levelname)s] %(message)s"
LOGDATEFORMAT = "%Y-%m-%dT%H:%M:%S"
logging.basicConfig(level=logging.INFO, format=LOGFORMAT, datefmt=LOGDATEFORMAT)
logger = logging.getLogger(__name__)

# Regex used to capture URLs found in shell commands
url_capture_regex = regex.compile(r"""
    (?<!                                  # Negative lookbehind (skip URLs after these flags):
        (?:--referer|-e)                  #   --referer or -e option
        (?:\s|'\s|"|\s'|\s")              #   followed by space or quoted space
    )
    (                                     # Capturing group: the URL itself
        https?://                         #   http:// or https://
        .*?                               #   non-greedy match of everything after
    )
    (?=                                   # Positive lookahead: stop match at
        \s | ; | \| | \\\\ | " | ' | $    #   whitespace, semicolon, pipe, backslash, quote, or end of string
    )
""", regex.VERBOSE)


# Regex used to capture shell commands in downloaded content
command_capture_regex = regex.compile(r"""
    (.*                            # Capture the entire line or command
        \b(?:curl|wget)\b          # Match 'curl' or 'wget' as whole words
        .*                         # Any characters (greedy) in between
        https?://[^\s]+            # A URL starting with http or https, up to the next space
        .*
    )
""", regex.VERBOSE)


def extract_urls(command: str):
    """
    Extract URLs from shell commands
    """
    return [url.strip() for url in url_capture_regex.findall(command)]


def extract_commands(content: str) -> str:
    """
    Extract shell commands from downloaded content
    """
    return "\n".join([cmd.strip() for cmd in command_capture_regex.findall(content)])


def is_valid(url: str) -> bool:
    """
    Check whether a URL is valid
    """
    try:
        parsed = urlparse(url)
        return all([parsed.scheme, parsed.netloc])
    except Exception:
        return False


def get_domain(url: str):
    """
    Get URL netloc (domain/IP and port)
    """
    try:
        return urlparse(url).netloc or None
    except ValueError as e:
        logger.warning(f"Skipping malformed URL: {url}")
        return None


def split_url_lines(text):
    """
    Split a raw multi-line / multi-URL user input into individual URL candidates.

    Accepts newline, comma and whitespace separated lists (the bulk-add popup
    pastes one URL per line, but analysts often paste space/comma separated
    lists too). Empty entries are dropped, order and duplicates are preserved
    (deduplication happens against the DB, not the input).
    """
    if not text:
        return []
    # normalise separators to newlines, then split
    normalised = text.replace(",", "\n").replace("\r", "\n")
    candidates = []
    for line in normalised.split("\n"):
        for token in line.split():
            token = token.strip()
            if token:
                candidates.append(token)
    return candidates


def add_urls_bulk(db, urls, source="Manual", seen_date=None, username=None):
    """
    Insert a batch of URLs into the DB (used by the web UI bulk-add popup).

    Each URL is validated with is_valid(); invalid entries are skipped and
    reported. URLs already present in the `urls` table are only reported back,
    the DB is not changed for them (an analyst adding a known URL is not a
    new sighting).

    Parameters:
        db        – an open SQLiteWrapper
        urls      – iterable of URL strings (already split/trimmed)
        source    – value written to url_source for newly inserted URLs
        seen_date – optional 'YYYY-MM-DD' string; defaults to today (UTC)
        username  – analyst username recorded in the observations table as the
                    "honeynet"/actor for manual entries (shows up in the GUI
                    Sources tab)

    Returns a dict with three lists: {
        "added":   [urls that were newly inserted],
        "in_db":   [urls that already existed (left unchanged)],
        "invalid": [urls that failed validation and were skipped],
    }
    """
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc)
    date = seen_date or now.strftime('%Y-%m-%d')
    # Full ISO timestamp like the Warden / T-Pot observations
    observed_at = seen_date or now.isoformat(timespec="seconds")
    result = {"added": [], "in_db": [], "invalid": []}
    for url in urls:
        if not is_valid(url):
            result["invalid"].append(url)
            continue
        existing = db.execute("SELECT 1 FROM urls WHERE url = ? LIMIT 1", (url,)).fetchone()
        if existing:
            result["in_db"].append(url)
        else:
            db.execute(
                "INSERT INTO urls (url, first_seen, last_seen, domain) VALUES (?, ?, ?, ?)",
                (url, date, date, get_domain(url)),
            )
            db.execute("INSERT OR IGNORE INTO url_source (url, source) VALUES (?, ?)", (url, source))
            db.execute(
                """INSERT OR IGNORE INTO observations
                   (url, source, honeynet, session, observed_at)
                   VALUES (?, ?, ?, NULL, ?)""",
                (url, source, "Manual by " + username if username else source, observed_at),
            )
            result["added"].append(url)
    return result


def mark_source_urls_malicious(db: Any, url: str, actor: str) -> list[str]:  # noqa: ANN401
    """
    Back-propagation: mark the URLs that `url` was downloaded from
    (discovered_urls.src_url) malicious, whatever their classification is,
    unless they are malicious already. Used by evaluator and Hybrid Analysis
    alike. Returns the list of reclassified source URLs.
    """
    sources = [row[0] for row in db.execute(
        "SELECT urls.url FROM discovered_urls AS s JOIN urls ON urls.url = s.src_url "
        "WHERE s.url = ? AND urls.classification != 'malicious'", (url,)).fetchall()]
    for src_url in sources:
        db.execute("UPDATE urls SET classification = 'malicious', classification_reason = "
                   "'Downloading from malicious URL' WHERE url = ?", (src_url,))
        db.record_classification(src_url, "malicious", reason="Downloading from malicious URL", actor=actor)
    return sources


def process_new_session(db: Any, config: Any, session: str, idea_id: Optional[str],  # noqa: ANN401, PLR0913
                        detect_time: str, source: str, source_url: Optional[str],
                        honeynet: Optional[str] = None) -> list[str]:
    """
    Process a new session:
      1. Extract URLs from shell commands and store them into the DB
      2. Analyze the session and check for DDoS
         - check the number of occurrences of the same URL, if a threshold is exceeded the URL is classified as harmless
         - check the number of URLs from the same domain, if a threshold is exceeded all such URLs are deleted
    Returns a list of inserted URLs

    `source` identifies the ingest collector/pipeline (e.g. 'Warden', 'GEANT T-Pot'),
    while the optional `honeynet` identifies the physical honeynet node that captured
    the session (e.g. 'CESNET Hugo', 'CZ.NIC HaaS'). Each extracted URL is logged as
    an observation recording where (source/honeynet/session) and when it was seen.
    """

    inserted_urls = []
    session_hash = hashlib.md5(session.encode()).hexdigest()
    date = detect_time.split("T")[0]

    # Extract URLs from shell commands
    if not (extracted_urls := extract_urls(session)):
        return []
    url_domain = {url: get_domain(url) for url in extracted_urls}

    if honeynet == "Warden (unknown node)":
        logger.info(f"URL(s) found in an event from unknown Warden node (ID: '{idea_id}')")

    # Store the session and contained URLs in one transaction, so db_cleaner
    # never sees (and deletes) the session before its url_session links exist
    with db.transaction():
        db.execute(
            """
            INSERT INTO sessions (session_hash, session, idea_id) VALUES (?, ?, ?)
            ON CONFLICT(session_hash) DO UPDATE SET idea_id = excluded.idea_id;
            """, (session_hash, session, idea_id)
        )
        for url, occurrences in Counter(extracted_urls).items():
            # Insert the parent `urls` row FIRST: with PRAGMA foreign_keys=ON
            # the dependent tables (url_session, url_source,
            # observations, discovered_urls) reference urls.url, so inserting them
            # before the parent row exists raises "FOREIGN KEY constraint failed".
            # cursor.lastrowid can't tell: on conflict SQLite keeps the rowid of the previous insert
            known = db.execute("SELECT 1 FROM urls WHERE url = ?", (url,)).fetchone()
            db.execute(
                """
                INSERT INTO urls (url, first_seen, last_seen, domain) VALUES (?, ?, ?, ?)
                ON CONFLICT(url) DO UPDATE SET
                    occurrences = occurrences + 1,
                    last_seen = excluded.last_seen;
                """, (url, date, date, url_domain[url]))
            if not known:
                inserted_urls.append(url)

            # Now that the parent row exists, record its dependent relations.
            db.execute("INSERT OR IGNORE INTO url_session (url, session) VALUES (?, ?)", (url, session_hash))
            db.execute("INSERT OR IGNORE INTO url_source (url, source) VALUES (?, ?)", (url, source))
            db.execute(
                "INSERT OR IGNORE INTO observations (url, source, honeynet, session, observed_at) VALUES (?, ?, ?, ?, ?)",
                (url, source, honeynet, session_hash, detect_time)
            )
            if source_url:
                db.execute("INSERT OR IGNORE INTO discovered_urls (url, src_url) VALUES (?, ?)", (url, source_url))

            # Check the number of occurrences of the same URL
            if occurrences > config.ddos_threshold["same_url_single_session"]:
                # Only touch rows not already marked as a DDoS target, so repeated
                # flood sessions don't append duplicate classification_history entries.
                updated = db.execute(
                    """
                    UPDATE urls SET evaluated='yes', classification='harmless', classification_reason='DDoS target'
                    WHERE url=? AND NOT (classification IS 'harmless' AND classification_reason IS 'DDoS target');
                    """, (url,)).rowcount
                if updated:
                    logger.info(f"URL {url} was classified as harmless, reason: DDoS target")
                    db.record_classification(url, "harmless", reason="DDoS target", actor="session-ddos")

    # Check the number of URLs from the same domain
    domain_map = defaultdict(list)
    for url, domain in url_domain.items():
        domain_map[domain].append(url)
    for domain, urls in domain_map.items():
        if len(urls) > config.ddos_threshold["same_domain_single_session"]:
            content_ids = set()
            if content_store is not None:
                try:
                    content_ids = {
                        cid for cid, _ in content_store.content_ids_for_urls(db, urls)
                    }
                except Exception as e:
                    logger.warning(f"Could not resolve content for session-flood URLs: {e}")
            if content_store is not None:
                content_store.delete_urls(db, urls)
            else:
                # Fallback (content_store unavailable): parameterised delete.
                placeholders = ",".join("?" for _ in urls)
                db.execute(f"DELETE FROM urls WHERE url IN ({placeholders})", list(urls))
            if content_store is not None and content_ids:
                try:
                    content_store.cleanup_orphan_content(db, candidates=content_ids)
                except Exception as e:
                    logger.warning(f"Orphan content cleanup failed (session flood): {e}")
            logger.info(f"Deleted {len(urls)} URLs from domain {domain} (session threshold exceeded)")
            logger.debug(f"Deleted URLs: {urls}")

    # Return a list of URLs that were actually inserted
    return inserted_urls
