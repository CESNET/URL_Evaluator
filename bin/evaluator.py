#!/usr/bin/env python3

import os
import signal
import sys
import json
import time
import argparse
import hashlib
import magic
import requests
import logging
import virustotal_python
from apscheduler.schedulers.background import BackgroundScheduler
from collections import Counter
from base64 import urlsafe_b64encode
from datetime import datetime, timedelta, timezone
from typing import NamedTuple, Optional

# Add to path the "one directory above the current file location" to find modules from "common"
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')))
from common.config import Config
from common.db import SQLiteWrapper
from common.utils import is_valid, extract_commands, process_new_session, mark_source_urls_malicious
from common import http_fetch
try:
    from common import content_store
except Exception:
    content_store = None
try:
    from common import hybrid_analysis
    from common import ha_fetch_scheduler
except Exception:
    hybrid_analysis = None
    ha_fetch_scheduler = None

logger = logging.getLogger("evaluator.py")

# Module state, set by init() (called from __main__ and by tests)
config = None
db = None
proxies = {}

# Variables for VT rate limit checks
vt_minute_quota = 0
vt_minute_quota_cnt = 0
vt_minute_quota_timestamp = None
vt_daily_quota_exceeded = False
vt_daily_quota_timestamp = None

# Blacklist for evaluating URLs
blacklist = []
bl_last_updated = None

# Hybrid Analysis usage statistics (logged periodically by _log_ha_usage_if_ha_stats_interval_minutes_reached)
ha_url_stats = Counter()
ha_stats_started = 0.0

# Scheduled fetches (10, 20, 30 min) of the reports of evaluator's own
# submissions; a found report classifies the unclassified URLs (set by init()).
fetch_job = None

running_flag = False


def init(cfg, db_conn=None):
    """
    Set the module state from `cfg` and open the DB connection (or use the
    given `db_conn`). Called by __main__ before the main loop and by tests.
    """
    global config, db, proxies
    global vt_minute_quota, vt_minute_quota_cnt, vt_minute_quota_timestamp
    global vt_daily_quota_exceeded, vt_daily_quota_timestamp
    global blacklist, bl_last_updated, ha_url_stats, ha_stats_started, fetch_job

    config = cfg

    # Set HTTP proxy
    proxies = {}
    if config.http_proxy:
        proxies = {
            "http": config.http_proxy,
            "https": config.http_proxy
        }

    vt_minute_quota = config.vt_minute_quota
    vt_minute_quota_cnt = 0
    vt_minute_quota_timestamp = datetime.now(timezone.utc)
    vt_daily_quota_exceeded = False
    vt_daily_quota_timestamp = datetime.now(timezone.utc)

    blacklist = []
    bl_last_updated = None

    ha_url_stats = Counter()
    ha_stats_started = time.monotonic()
    if hybrid_analysis is not None:
        hybrid_analysis.reset_request_stats()
    if ha_fetch_scheduler is not None:
        fetch_job = ha_fetch_scheduler.FetchJob(config, by_evaluator=True)

    db = db_conn if db_conn is not None else SQLiteWrapper(config.db_path)


def vt_stats_analysis(stats):
    """
    Try to classify URL based on VT 'last_analysis_stats'
    """

    if (total := sum(stats.values())):
        if (stats.get('malicious', 0) / total) > config.vt_threshold['malicious']:
            return 'malicious'
        if (stats.get('harmless', 0) / total) > config.vt_threshold['harmless']:
            return 'harmless'
    return 'unclassified'


def vt_daily_quota_still_exceeded():
    """
    True while the VT daily quota is exceeded; resets the flag once a new day
    (UTC) has started. Checked by next_url() too, so URLs postponed by the quota
    are picked again after the reset even when no new URL arrives.
    """
    global vt_daily_quota_exceeded
    if vt_daily_quota_exceeded and vt_daily_quota_timestamp.date() < datetime.now(timezone.utc).date():
        vt_daily_quota_exceeded = False
    return vt_daily_quota_exceeded


def vt_request(resource_type, resource_id):
    """
    Perform a VirusTotal API request for files or urls and check last analysis stats
    """

    global vt_daily_quota_exceeded   # True once the VT daily request quota is hit (skip VT until next day)
    global vt_daily_quota_timestamp  # time when the daily quota was exceeded (used to detect the next-day reset)
    global vt_minute_quota           # max VT requests allowed per minute (from config)
    global vt_minute_quota_cnt       # how many VT requests were made in the current minute
    global vt_minute_quota_timestamp # start of the current minute window (used to reset the per-minute counter)

    result = dict(classification="unclassified", classification_reason="No entry")

    # Skip VT until the daily quota is reset
    if vt_daily_quota_still_exceeded():
        result.update(classification_reason="VT limit exceeded")
        return result

    # Wait for minute quota if exceeded
    if vt_minute_quota_cnt >= vt_minute_quota:
        if (elapsed := (datetime.now(timezone.utc) - vt_minute_quota_timestamp).total_seconds()) < 60:
            sleep_time = 60 - elapsed
            logger.debug(f"VT minute quota exceeded, sleeping for {sleep_time:.1f} seconds...")
            time.sleep(sleep_time)
        vt_minute_quota_cnt = 0
        vt_minute_quota_timestamp = datetime.now(timezone.utc)
    vt_minute_quota_cnt += 1

    try:
        with virustotal_python.Virustotal(config.vt_key) as vt:
            attrs = vt.request(f'{resource_type.lower()}s/{resource_id}').data.get('attributes', {})
            if last_stats := attrs.get('last_analysis_stats'):
                cls = vt_stats_analysis(last_stats)
                reason = f'VT {resource_type} check' if cls != 'unclassified' else f'VT {resource_type} check inconclusive'
                result.update(classification=cls, classification_reason=reason, vt_stats=json.dumps(last_stats))
                if cls == 'malicious' and (threat := attrs.get('popular_threat_classification', {}).get('suggested_threat_label')):
                    result.update(threat_label=threat)
    except virustotal_python.VirustotalError as e:
        if e.args[0].status_code == 404:
            logger.debug("Not found")
        elif e.args[0].status_code == 429:
            logger.warning("VT daily quota exceeded")
            vt_daily_quota_exceeded = True
            vt_daily_quota_timestamp = datetime.now(timezone.utc)
            result.update(classification_reason="VT limit exceeded")
        else:
            logger.warning(f"Unexpected response from VirusTotal: {e.args[0].status_code}")
    return result


def search_for_nested_urls(content, src_url):
    """
    Extract new URLs from downloaded shell script and add them to the DB
    """

    try:
        decoded_content = content.decode("utf-8")
        if session := extract_commands(decoded_content):
            if new_urls := process_new_session(db, config, session, None, datetime.now(timezone.utc).isoformat(), "URL content", src_url, None):
                logger.info(f"{len(new_urls)} new URLs found in a shell script downloaded from {src_url}: {new_urls}")
    except UnicodeDecodeError:
        return


def _record_fetch(url, response, content_id=None, fetched_at=None, fetch_error=None, source_ip=None):
    """
    Persist one row of connection metadata for the given HTTP response.

    Best-effort: any failure is logged and swallowed so content storage can
    never break the core evaluation pipeline.
    """
    db_conn = globals().get("db")
    if content_store is None or db_conn is None:
        return
    try:
        content_store.record_download_observation(
            db_conn,
            url,
            content_id=content_id,
            fetched_at=fetched_at,
            source_ip=source_ip,
            status_code=getattr(response, "status_code", None),
            response_headers=dict(getattr(response, "headers", {}) or {}),
            fetch_error=fetch_error,
        )
    except Exception as e:
        logger.debug(f"Could not record download observation for {url}: {e}")


def _check_hybrid_analysis(db_conn, content_id, sha256, url=None):
    """
    Look up the stored payload's SHA-256 on Hybrid Analysis (was it already
    detonated there?) and save the answer into content.sandbox_info.
    Best-effort: never breaks the evaluation.
    """
    if hybrid_analysis is None:
        return
    result, outcome = hybrid_analysis.check_content_outcome(db_conn, config, content_id, sha256)
    ha_url_stats[outcome] += 1
    tested = bool(result and result.get("tested") and outcome in ("checked", "cached"))
    if tested:
        ha_url_stats["tested"] += 1

    if outcome in ("checked", "cached"):
        logger.info(
            f"Hybrid Analysis: content {sha256[:12]}… of {url} "
            f"{'already analysed (' + str(len(result.get('reports') or [])) + ' report(s))' if tested else 'not analysed yet'}"
            f"{' [stored result]' if outcome == 'cached' else ''}"
        )
        return

    # Rate limit: either this request got HTTP 429 or lookups are still paused after one.
    last_status = (result or {}).get("last_error", {}).get("http_status") or (result or {}).get("http_status")
    resume = hybrid_analysis.paused_until()
    if outcome == "failed" and last_status == 429:
        ha_url_stats["rate_limited"] += 1
        logger.warning(
            f"Hybrid Analysis rate limit hit (HTTP 429) while checking content of {url}; "
            f"lookups paused until {resume.isoformat(timespec='seconds') if resume else 'n/a'}"
        )
    elif outcome == "skipped" and resume:
        ha_url_stats["rate_limited"] += 1
        logger.warning(
            f"Hybrid Analysis lookup for {url} skipped: rate limit pause after HTTP 429 "
            f"until {resume.isoformat(timespec='seconds')}"
        )
    elif outcome == "failed":
        logger.warning(f"Hybrid Analysis lookup for content of {url} failed (HTTP {last_status})")


def _submit_unclassified_content(url, body):
    """
    The URL stayed unclassified: when its stored content is an executable or
    a script, classify it by the Hybrid Analysis report of the content, or
    submit the content to Hybrid Analysis when it has never been analysed.
    The report of a submission is fetched 10, 20 and 30 min later
    (fetch_job) and then classifies the URL.
    Returns a classification dict when a report already decides, else None.
    Best-effort: never breaks the evaluation.
    """
    if hybrid_analysis is None or not body or not hybrid_analysis.is_enabled(config):
        return None
    sha256 = hashlib.sha256(body).hexdigest()
    try:
        row = db.execute("SELECT id, file_path, file_category, sandbox_info FROM content WHERE sha256 = ?",
                         (sha256,)).fetchone()
    except Exception as e:
        logger.warning(f"Could not read stored content of {url}: {e}")
        return None
    if not row:
        logger.debug(f"Content of {url} is not stored, not submitted to Hybrid Analysis")
        return None
    content_id, file_path, category, sandbox_info = row
    if category not in hybrid_analysis.AUTO_SUBMIT_CATEGORIES:
        logger.debug(f"Content of {url} is {category}, not submitted to Hybrid Analysis")
        return None

    # The lookup made when the content was stored may already have the report.
    lookup = hybrid_analysis.get_lookup(sandbox_info)
    if cls := hybrid_analysis.classification_from_lookup(lookup):
        return cls
    if lookup and lookup.get("tested"):
        # A report exists but its verdict does not decide (e.g. 'suspicious'), nothing to submit.
        return None
    environment_id = getattr(config, "ha_environment_id", None) or hybrid_analysis.DEFAULT_ENVIRONMENT_ID
    result, outcome = hybrid_analysis.submit_content(db, config, content_id, file_path, sha256,
                                                     hybrid_analysis.EVALUATOR_SUBMITTER, environment_id)
    ha_url_stats[f"submit_{outcome}"] += 1
    logger.info(f"Hybrid Analysis submission of unclassified {category} content {sha256[:12]}… of {url}: {outcome}")
    if outcome in ("already_analysed", "already_submitted"):
        row = db.execute("SELECT sandbox_info FROM content WHERE id = ?", (content_id,)).fetchone()
        return hybrid_analysis.classification_from_lookup(hybrid_analysis.get_lookup(row[0] if row else None))
    return None


def _log_ha_usage_if_ha_stats_interval_minutes_reached(force=False):
    """
    Safe to call on every loop iteration: returns immediately unless the
    current stats window (`ha_stats_interval_minutes`, default 10) has elapsed.
    When it has, log how many URLs had their content hash checked on Hybrid
    Analysis and the API request rate, then start a new window.
    `force` logs immediately regardless of the window (on shutdown).
    """
    global ha_stats_started
    if hybrid_analysis is None:
        return
    elapsed = time.monotonic() - ha_stats_started
    if not force and elapsed < 60 * getattr(config, "ha_stats_interval_minutes", 10):
        return
    ha = hybrid_analysis.request_stats()
    if ha["requests"] or any(ha_url_stats.values()):
        minutes = max(elapsed / 60, 1 / 60)
        logger.info(
            f"Hybrid Analysis (last {elapsed / 60:.1f} min): "
            f"{ha_url_stats['checked'] + ha_url_stats['cached']} URLs with hash successfully checked "
            f"({ha_url_stats['checked']} queried now, {ha_url_stats['cached']} from stored result), "
            f"{ha_url_stats['tested']} already analysed by HA, {ha_url_stats['failed']} failed, "
            f"{ha_url_stats['skipped']} skipped, {ha_url_stats['submit_submitted']} unclassified samples submitted; "
            f"API: {ha['requests']} requests, "
            f"avg {ha['requests'] / minutes:.1f}/min, peak {ha['peak_per_minute']} in any 60 s window "
            f"(quota 200/min), HTTP statuses {ha['by_status']}, last Api-Limits {ha['api_limits']}"
        )
        if ha["by_status"].get(429):
            logger.warning(f"Hybrid Analysis: HTTP 429 (rate limit) received {ha['by_status'][429]}x in the last {elapsed / 60:.1f} min")
        elif ha["peak_per_minute"] >= 200:
            logger.warning("Hybrid Analysis: peak request rate reached the 200/min quota")
    hybrid_analysis.reset_request_stats()
    ha_url_stats.clear()
    ha_stats_started = time.monotonic()


def _store_downloaded_content(url, body, mime_type, fetched_at):
    """
    Deduplicate & persist a downloaded payload to disk and link it to an
    observation row. Returns (content_id, fetch_error): content_id is None
    when nothing was stored and fetch_error (a content_store.FETCH_ERRORS key)
    says why.
    """
    db_conn = globals().get("db")
    if content_store is None or db_conn is None:
        return None, "storage_disabled"
    if not body:
        return None, "empty_body"
    content_dir = getattr(config, "content_dir", None)
    if not content_dir:
        return None, "storage_disabled"
    try:
        content_store.ensure_content_dir(content_dir)
        info = content_store.get_or_create_content(
            db_conn, content_dir, body, mime_type=mime_type or None, url=url
        )
        if info is None:
            logger.warning(
                f"Content for {url} ({len(body)} bytes) could not be written to "
                f"disk – skipping content record, observation will reference no payload"
            )
            return None, "storage_failed"
        _check_hybrid_analysis(db_conn, info.get("id"), info.get("sha256"), url)
        return info.get("id"), None
    except Exception as e:
        logger.warning(f"Could not store content for {url}: {e}")
        return None, "storage_failed"


class Content(NamedTuple):
    """
    Content of a URL downloaded by _fetch_and_store_content(). sha1 and body
    are None when no usable body was downloaded (HTTP error, empty body,
    larger than max_file_size).
    """
    sha1: Optional[str]
    body: Optional[bytes]
    size: Optional[str]  # Content-Length header; for a too large body also the bytes read before the cap
    mime: Optional[str]  # Content-Type header, or detected by libmagic


NO_CONTENT = Content(None, None, None, None)


def _fetch_and_store_content(url):
    """Download `url` once, store the payload and log the fetch.

    The download is bounded (common.http_fetch: max_file_size cap, deadline
    for the whole download, public destinations only).

    Side effects (all best-effort, never breaking classification):
      - records a download_observation row (timestamp, source IP, status code,
        response headers) via _record_fetch — both on failure (content_id=None
        plus a fetch_error reason, also for network errors) and on success
      - stores a usable payload deduplicated on disk (keyed by SHA-256) via
        _store_downloaded_content, linking it through content_id
      - when the body is a shell script, extracts nested URLs from it
        (search_for_nested_urls) and links them as derived-from `url`

    Returns a Content. Raises only on network-level errors.
    """
    fetched_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    try:
        fetched = http_fetch.fetch(url, config, proxies)
    except requests.exceptions.RequestException as e:
        # No response at all -- still log the attempt so the Content tab can say why.
        _record_fetch(url, None, content_id=None, fetched_at=fetched_at,
                      fetch_error=content_store.fetch_error_from_exception(e) if content_store else None)
        raise
    response = fetched.response
    if fetched.body is None:
        _record_fetch(url, response, content_id=None, fetched_at=fetched_at, fetch_error=fetched.error,
                      source_ip=fetched.source_ip)
        if fetched.error == "oversized":
            return Content(None, None, str(fetched.size), None)
        return NO_CONTENT
    body = fetched.body

    # Determine file type
    file_type = ""
    if "content-type" in response.headers:
        file_type = response.headers['content-type'].split(";")[0]
    else:
        try:
            file_type = magic.from_buffer(body, mime=True)
        except Exception as e:
            logger.debug(f"Couldn't determine file type: {e}")

    # Search the downloaded content for new URLs
    if file_type in ["application/x-sh", "application/x-shellscript", "text/plain", "text/x-shellscript", "text/x-sh"]:
        search_for_nested_urls(body, url)

    # Persist the raw payload (deduplicated) and log the fetch metadata
    content_id, fetch_error = _store_downloaded_content(url, body, file_type, fetched_at)
    _record_fetch(url, response, content_id=content_id, fetched_at=fetched_at, fetch_error=fetch_error,
                  source_ip=fetched.source_ip)

    content_size = response.headers.get('Content-Length')
    return Content(hashlib.sha1(body).hexdigest(), body, content_size if content_size and content_size.isdigit() else None,
                   file_type)


# Reasons that classify a URL by its content alone; only these are inherited
# by other URLs serving the same content (same_content_classification).
CONTENT_REASONS = ("MB file check", "VT file check", "Hybrid Analysis check", "Same content")


def same_content_classification(url, body):
    """
    Return the classification of another evaluated URL that served the same
    content (same SHA-256) and was classified `malicious` / `harmless` by the
    content alone (CONTENT_REASONS), else None. URL-level decisions (blacklist,
    VT URL check, manual edits) are not inherited. When such URLs disagree
    (both malicious and harmless), nothing is inherited.
    """
    if not body or db is None:
        return None
    sha256 = hashlib.sha256(body).hexdigest()
    rows = db.execute(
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
        logger.debug(f"URLs with the same content as {url} are classified differently, not inherited")
        return None
    src_url, classification, threat_label, vt_stats = rows[0]
    logger.debug(f"URL {url} has the same content as {src_url} ({classification})")
    result = dict(classification=classification, classification_reason="Same content")
    if threat_label:
        result.update(threat_label=threat_label)
    if vt_stats:
        result.update(vt_stats=vt_stats)
    return result


MB_ATTEMPTS = 3      # tries per lookup when MalwareBazaar is temporarily unavailable
MB_RETRY_DELAY = 2   # seconds before the first retry, doubled for each next one


def mb_file_check(sha1):
    """
    Return a MalwareBazaar classification dict when the SHA-1 is known, else None.

    Temporary failures (HTTP 5xx / 429 from the abuse.ch gateway, network errors)
    are retried; a warning is logged only when all attempts fail.
    """
    error = None
    for attempt in range(MB_ATTEMPTS):
        if attempt:
            time.sleep(MB_RETRY_DELAY * 2 ** (attempt - 1))
        try:
            mb_resp = requests.post(config.mb_url, data={'query': 'get_info', 'hash': sha1},
                                    headers={'Auth-Key': config.mb_key}, timeout=30)
        except requests.exceptions.RequestException as e:
            error = e
            continue
        if mb_resp.status_code >= 500 or mb_resp.status_code == 429:
            error = f"HTTP {mb_resp.status_code}"
            logger.debug(f"MalwareBazaar temporarily unavailable ({error}), attempt {attempt + 1}/{MB_ATTEMPTS}")
            continue
        try:
            if mb_resp.json().get('query_status') == 'ok':
                return dict(classification="malicious", classification_reason="MB file check")
        except Exception:
            logger.warning(f"Unexpected response from MalwareBazaar: HTTP {mb_resp.status_code} {mb_resp.text[:200]!r}")
        return None
    logger.warning(f"MalwareBazaar lookup of {sha1} failed after {MB_ATTEMPTS} attempts: {error}")
    return None


def analyze_content(content):
    """
    Classify the downloaded `content` (a Content from _fetch_and_store_content)
    by its SHA-1 hash on VirusTotal (MalwareBazaar is checked before by
    evaluate_url).
    """
    try:
        if content.sha1 is None:
            # No usable body: over max_file_size (only then the size is known) or none at all.
            if content.size is not None:
                return dict(classification="unclassified", classification_reason="File too large",
                            content_size=content.size)
            return dict(classification="unclassified", classification_reason="No content")

        result = dict(hash=content.sha1)
        if content.size is not None:
            result.update(content_size=content.size)
        if content.mime:
            result.update(file_mime_type=content.mime)

        result.update(**vt_request("file", content.sha1))
        return result

    except Exception as e:
        logger.warning(f"Failed to analyze URL content: {type(e)}: {e}")
        return dict(classification="unclassified", classification_reason="Internal error")


def is_blacklisted(url):
    """
    Check if the URL is blacklisted in URLhaus.
    """

    global blacklist
    global bl_last_updated

    if not blacklist or bl_last_updated + timedelta(minutes=config.bl_update_time) < datetime.now(timezone.utc):
        logger.debug(f"Downloading blacklist from {config.urlhaus_blacklist_url}")
        try:
            content = requests.get(config.urlhaus_blacklist_url).content.decode("utf-8")
            blacklist = [line for line in content.splitlines() if not line.startswith("#")]
            bl_last_updated = datetime.now(timezone.utc)
        except Exception as e:
            logger.error(f"Error while downloading blacklist: {e}")
            return False

    if url in blacklist:
        return True
    return False


def check_domain_threshold(url):
    """
    Check the total number of URLs from the same domain
    If a threshold is exceeded all non-malicious URLs from the domain will be deleted (probably a DDoS attack)
    """

    if not (row := db.execute("SELECT domain FROM urls WHERE url=?", (url,)).fetchone()):
        return False
    domain = row[0]
    # Only non-malicious URLs are flood candidates; parameterised (no string
    # interpolation) and cascaded via ON DELETE CASCADE to dependent tables.
    urls_to_delete = [
        u[0] for u in db.execute(
            "SELECT url FROM urls WHERE domain = ? AND classification != 'malicious'",
            (domain,),
        ).fetchall()
    ]
    urls_from_domain = db.execute(
        "SELECT COUNT(*) FROM urls WHERE domain = ?", (domain,)
    ).fetchone()[0]
    if urls_from_domain > config.ddos_threshold["same_domain_all_sessions"]:
        content_ids = set()
        if content_store is not None and urls_to_delete:
            try:
                content_ids = {
                    cid for cid, _ in content_store.content_ids_for_urls(db, urls_to_delete)
                }
            except Exception as e:
                logger.warning(f"Could not resolve content for domain-flood URLs: {e}")
        if content_store is not None:
            content_store.delete_urls(db, urls_to_delete)
        elif urls_to_delete:
            # Fallback (content_store unavailable): plain parameterised delete.
            placeholders = ",".join("?" for _ in urls_to_delete)
            db.execute(f"DELETE FROM urls WHERE url IN ({placeholders})", urls_to_delete)
        if content_store is not None and content_ids:
            try:
                content_store.cleanup_orphan_content(db, candidates=content_ids)
            except Exception as e:
                logger.warning(f"Orphan content cleanup failed (domain flood): {e}")
        logger.info(f"Deleted {len(urls_to_delete)} URLs from domain {domain} (global threshold exceeded)")
        logger.debug(f"Deleted URLs: {tuple(urls_to_delete)}")
        # A malicious URL is kept and still has to be evaluated (else next_url() returns it forever).
        return url in urls_to_delete
    return False


def evaluate_url(url):
    """
    Evaluation pipeline (bin/README.md):
    1. Validity check (is_valid)
    2. Global same-domain threshold (check_domain_threshold, deletes flood
       URLs -- before the download, so a flood costs no requests)
    3. Download and store the content, always (_fetch_and_store_content:
       Magika classification + Hybrid Analysis SHA-256 lookup of new content)
    4. URLhaus blacklist
    4a. Same content as an already classified URL (same_content_classification)
    5. MalwareBazaar lookup of the content's SHA-1
    6. VirusTotal URL lookup
    6a. Download failed on a network error and still unclassified ->
        unreachable (Connection error)
    7. VirusTotal file-hash lookup (analyze_content)
    8. Still unclassified executable / script content: Hybrid Analysis report,
       or submission of the content (_submit_unclassified_content)
    Returns a result dict, None when the URL was deleted by the domain
    threshold, or evaluated=no/eval_later=yes when VT rate limit was hit.
    """

    result = dict(evaluated="yes", eval_later="no")

    logger.debug("Checking validity")
    if not is_valid(url):
        result.update(classification="invalid", classification_reason="Invalid format")
        return result
    logger.debug("OK")

    logger.debug("Checking domain threshold")
    if check_domain_threshold(url):
        return None
    logger.debug("OK")

    # Always download & analyze content for the newly processed URL (even when
    # the URL is already decided by the blacklist / VT below), so the Content
    # tab has a sample + fetch history. Network-level errors only mark it
    # unreachable; they must not prevent the fast classification paths.
    content = None  # stays None only on a network error
    try:
        content = _fetch_and_store_content(url)
    except requests.exceptions.RequestException:
        pass
    except Exception as e:
        # Not a network error: the URL may be reachable, evaluate it without content.
        logger.warning(f"Failed to download content of {url}: {type(e).__name__}: {e}")
        content = NO_CONTENT

    logger.debug("Checking evaluation blacklist")
    if is_blacklisted(url):
        result.update(classification="malicious", classification_reason="Blacklist check")
        return result
    logger.debug("Not found")

    # Same content as an already classified URL: inherit its classification,
    # no MalwareBazaar / VirusTotal / Hybrid Analysis requests.
    if content and content.sha1:
        logger.debug("Checking URLs with the same content")
        if same := same_content_classification(url, content.body):
            result.update(**same, hash=content.sha1)
            if content.size is not None:
                result.update(content_size=content.size)
            if content.mime:
                result.update(file_mime_type=content.mime)
            return result
        logger.debug("Not found")

    # MalwareBazaar file-hash check (more specific than the VT URL check);
    # skipped when no usable body was downloaded.
    if content and content.sha1:
        mb = mb_file_check(content.sha1)
        if mb:
            result.update(**mb)
            return result

    logger.debug("Checking VirusTotal")
    result.update(**vt_request("URL", urlsafe_b64encode(url.encode()).decode().strip("=")))
    # VT limit hit: postpone the URL, unless it is unreachable (classified as such below, not postponed).
    if result.get("classification_reason") == "VT limit exceeded" and content is not None:
        logger.debug(f"URL {url} will be re-evaluated after VirusTotal rate limit is reset")
        result.update(evaluated="no", eval_later="yes")
        return result
    if result.get("classification") != "unclassified":
        return result

    # Download failed on a network error (unreachable) and still unclassified -> unreachable (Connection error)
    if content is None:
        result.update(classification="unreachable", classification_reason="Connection error",
                      evaluated="yes", eval_later="no")
        return result

    logger.debug("Checking content hash")
    cls = analyze_content(content)
    if cls.get("classification_reason") == "VT limit exceeded":
        logger.debug(f"URL {url} will be re-evaluated after VirusTotal rate limit is reset")
        result.update(evaluated="no", eval_later="yes")
    else:
        # Nothing found for the content: keep the VT URL result ('No entry' or
        # 'inconclusive'); 'No content' / 'File too large' only replace 'No entry'.
        if cls.get("classification_reason") == "No entry" or (
                cls.get("classification_reason") in ("No content", "File too large")
                and result.get("classification_reason") != "No entry"):
            cls.update(**result)
        result.update(**cls)

    # Still unclassified: an executable or script content goes to Hybrid Analysis.
    if result.get("evaluated") == "yes" and result.get("classification") == "unclassified":
        if ha := _submit_unclassified_content(url, content.body):
            result.update(**ha)
    return result


def next_url():
    """
    Return the next URL waiting for evaluation, or None. While the VT daily
    quota is exceeded, URLs postponed until the quota reset are skipped.
    """
    row = db.execute("SELECT url FROM urls WHERE evaluated = 'no'" + (" AND eval_later = 'no'" if vt_daily_quota_still_exceeded() else "") + " LIMIT 1;").fetchone()
    return row[0] if row else None


def process_url(url):
    """
    Evaluate one URL and store the result: update its `urls` row, record the
    decision in classification_history and, when it is malicious, mark the
    source URLs it was downloaded from as malicious too (back-propagation).
    Returns the evaluation result, or None when the URL was deleted by the
    domain threshold.
    """
    if not (result := evaluate_url(url)):
        logger.info(f"URL {url} was not classified, it was deleted by the domain threshold")
        return None
    logger.info(f"URL {url} was classified as {result['classification']}, reason: {result['classification_reason']}")

    # Update DB record
    items = list(result.items())
    set_clause = ", ".join([f"{k} = ?" for k, _ in items])
    params = tuple(v for _, v in items) + (url,)
    db.execute(f"UPDATE urls SET {set_clause} WHERE url = ?", params)

    # Record the decision in the classification history (skip when the URL
    # could not be fully evaluated yet and will be retried later – there is
    # no new classification decision to log in that case).
    if result.get("evaluated") == "yes":
        db.record_classification(
            url,
            result["classification"],
            reason=result.get("classification_reason"),
            actor="evaluator"
        )

    # If the URL was classified as malicious, mark all source URLs that led to it as malicious
    if result["classification"] == "malicious":
        if src_urls := mark_source_urls_malicious(db, url, "evaluator-backprop"):
            logger.info(f"URLs {src_urls} were classified as malicious because they downloaded content from a malicious URL ({url})")
    return result


def sigint_handler(signum, frame):
    global running_flag
    logger.info("Signal {} received, going to stop".format({signal.SIGINT: "SIGINT", signal.SIGTERM: "SIGTERM", signal.SIGABRT: "SIGABRT"}.get(signum, signum)))
    running_flag = False


if __name__ == "__main__":
    # Parse arguments
    parser = argparse.ArgumentParser(description="Evaluates URLs stored in the database")
    parser.add_argument('--config', '-c', action='store', default="/etc/url_evaluator/config.yaml", help='Path to evaluator config file')
    parser.add_argument('--verbose', '-v', action='store_true', help='Verbose mode')
    args = parser.parse_args()

    # Set logger
    LOGFORMAT = "%(asctime)-15s %(name)s [%(levelname)s] %(message)s"
    LOGDATEFORMAT = "%Y-%m-%dT%H:%M:%S"
    logging.basicConfig(level=logging.INFO, format=LOGFORMAT, datefmt=LOGDATEFORMAT)
    if args.verbose:
        logger.setLevel('DEBUG')
    # No APScheduler logs about the Hybrid Analysis fetch job (job added, scheduler started / shut down)
    logging.getLogger("apscheduler").setLevel(logging.WARNING)

    # Load config
    logger.debug(f"Loading config from {args.config}")
    try:
        cfg = Config(args.config)
    except Exception as e:
        logger.fatal(f"Error while loading configuration file: {e}")
        sys.exit(1)

    # Register signal handlers
    signal.signal(signal.SIGINT, sigint_handler)
    signal.signal(signal.SIGTERM, sigint_handler)
    signal.signal(signal.SIGABRT, sigint_handler)

    # Set module state (proxy, VT quotas, blacklist, HA stats) and open DB connection
    init(cfg)

    # Reports of samples submitted by evaluator (10, 20, 30 min after submission)
    scheduler = BackgroundScheduler(timezone=config.scheduler["timezone"])
    if fetch_job is not None:
        fetch_job.schedule(scheduler)
    scheduler.start()

    logger.info("Started")
    running_flag = True
    while running_flag:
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

    scheduler.shutdown(wait=True)
    _log_ha_usage_if_ha_stats_interval_minutes_reached(force=True)
    db.close()
    logger.info("Stopped")
