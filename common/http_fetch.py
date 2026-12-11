#Author: Lukáš Šimoník, xsimonl00@stud.fit.vutbr.cz

"""
Download of attacker-supplied URLs (evaluator, activity_scanner).

The URLs come from honeypot sessions, so the download is defensive:

  * the body is read in chunks with a hard size cap (``max_file_size``, MB)
    and a deadline for the whole download (``download_timeout``, seconds),
    also when the server sends no Content-Length (chunked / endless stream);
    the ``timeout`` of requests only limits a single socket read
  * only public destinations are fetched: the host of the URL and of every
    redirect must resolve to global IP addresses, and the peer the response
    came from must be a global address as well (SSRF -- otherwise an internal
    service would be stored and offered in the GUI / sent to a sandbox).
    ``allow_private_destinations: true`` disables the check (tests, labs)
  * the IP address the response really came from is returned (peer of the
    socket), not a second DNS answer; NULL behind an HTTP proxy
"""

import ipaddress
import logging
import socket
import time
from typing import Any, NamedTuple, Optional
from urllib.parse import urljoin, urlparse

import requests

logger = logging.getLogger(__name__)

CHUNK_SIZE = 64 * 1024
MAX_REDIRECTS = 10
DEFAULT_DOWNLOAD_TIMEOUT = 60  # seconds for the whole download (connect + body)
READ_TIMEOUT = 10              # seconds of inactivity of a single socket operation


class FetchResult(NamedTuple):
    """
    Outcome of fetch(). `response` is the last response (status, headers;
    its body is already consumed and closed) or None when no request was
    sent. `body` is the payload or None when no usable body was downloaded,
    `error` then says why (a content_store.FETCH_ERRORS key). `size` is the
    payload size in bytes -- for an oversized payload the Content-Length, or
    the number of bytes read before the cap was hit (a lower bound).
    """
    response: Optional[requests.Response]
    body: Optional[bytes]
    error: Optional[str]
    source_ip: Optional[str]
    size: Optional[int]


class BlockedDestination(Exception):
    """The URL (or a redirect) points to a private / special-purpose address."""


def _is_global(ip):
    try:
        return ipaddress.ip_address(ip.split("%", 1)[0]).is_global
    except ValueError:
        return False


def check_destination(url):
    """
    Raise BlockedDestination unless every address the host of `url` resolves
    to is a global (public) IP. DNS failures are left to the request itself.
    """
    host = urlparse(url).hostname
    if not host:
        raise BlockedDestination(f"no host in {url!r}")
    try:
        ipaddress.ip_address(host)
        addresses = {host}
    except ValueError:
        try:
            addresses = {info[4][0] for info in socket.getaddrinfo(host, None)}
        except socket.gaierror:
            return  # unresolvable -> the request fails with a connection error
    blocked = sorted(ip for ip in addresses if not _is_global(ip))
    if blocked:
        raise BlockedDestination(f"{host} resolves to non-public address(es) {', '.join(blocked)}")


def peer_ip(response):
    """
    Best-effort IP address of the server the (streamed, not yet consumed)
    `response` came from, read from its socket. None when unknown.
    """
    raw = getattr(response, "raw", None)
    # Keep-alive connection: its socket; a connection closing after the
    # response (HTTP/1.0, "Connection: close") has handed the socket over to
    # the http.client response reading the body.
    for get_sock in (lambda: raw._connection.sock, lambda: raw._fp.fp.raw._sock):
        try:
            if (sock := get_sock()) is not None:
                return sock.getpeername()[0]
        except Exception:
            continue
    return None


def _settings(config):
    limit = int(float(config.max_file_size) * 1024 ** 2)
    deadline = float(getattr(config, "download_timeout", None) or DEFAULT_DOWNLOAD_TIMEOUT)
    allow_private = bool(getattr(config, "allow_private_destinations", False))
    return limit, deadline, allow_private


def fetch(url: str, config: Any, proxies: Optional[dict[str, str]] = None) -> FetchResult:  # noqa: ANN401
    """
    GET `url` (following up to MAX_REDIRECTS redirects) and read its body
    within the limits described in the module docstring. Returns a
    FetchResult; raises requests.RequestException on network errors
    (connection refused, DNS / TLS error, socket timeout, too many redirects).
    """
    limit, download_timeout, allow_private = _settings(config)
    deadline = time.monotonic() + download_timeout
    response = None
    for _ in range(MAX_REDIRECTS + 1):
        if not allow_private:
            try:
                check_destination(url)
            except BlockedDestination as e:
                logger.info(f"Not downloading {url}: {e}")
                return FetchResult(response, None, "blocked_destination", None, None)
        response = requests.get(url, stream=True, allow_redirects=False, proxies=proxies,
                                timeout=(READ_TIMEOUT, READ_TIMEOUT))
        if not response.is_redirect:
            break
        response.close()
        url = urljoin(response.url or url, response.headers["location"])
    else:
        raise requests.exceptions.TooManyRedirects(f"Exceeded {MAX_REDIRECTS} redirects", response=response)

    with response:
        # Behind a proxy the peer is the proxy -- rather no address than a wrong one.
        source_ip = None if proxies else peer_ip(response)
        if not allow_private and source_ip and not _is_global(source_ip):
            # DNS answered differently for the request than for the check above (rebinding).
            logger.info(f"Not downloading {url}: response came from non-public address {source_ip}")
            return FetchResult(response, None, "blocked_destination", source_ip, None)
        if not response.ok:
            return FetchResult(response, None, "http_error", source_ip, None)

        length = response.headers.get("Content-Length")
        if length is not None and length.isdigit() and int(length) > limit:
            return FetchResult(response, None, "oversized", source_ip, int(length))

        chunks, size = [], 0
        try:
            for chunk in response.iter_content(CHUNK_SIZE):
                size += len(chunk)
                if size > limit:
                    return FetchResult(response, None, "oversized", source_ip, size)
                if time.monotonic() > deadline:
                    logger.info(f"Download of {url} exceeded {download_timeout:g} s, aborted after {size} bytes")
                    return FetchResult(response, None, "timeout", source_ip, None)
                chunks.append(chunk)
        except requests.exceptions.RequestException as e:
            # Headers arrived, the body did not (reset, broken chunked / gzip encoding, read timeout).
            logger.debug(f"Could not read the body of {url}: {type(e).__name__}: {e}")
            return FetchResult(response, None, "body_unreadable", source_ip, None)
        body = b"".join(chunks)
    if not body:
        return FetchResult(response, None, "empty_body", source_ip, 0)
    return FetchResult(response, body, None, source_ip, len(body))
