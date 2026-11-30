import http.server
import io
import socket
import threading
import time

import pytest
import requests

from common import http_fetch


@pytest.fixture
def fake_peer_ip():
    """The real peer_ip() here (overrides the autouse fixture of tests/conftest.py)."""


class Config:
    def __init__(self, **values):
        self.max_file_size = 1  # MB
        self.download_timeout = 5
        self.allow_private_destinations = True
        self.__dict__.update(values)


@pytest.fixture
def server():
    """
    Local HTTP server; `server.handler` (path -> callable(request_handler))
    decides the answer. Yields the base URL.
    """
    routes = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            try:
                routes[self.path](self)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def log_message(self, *args):
            pass

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_port}"
    base_routes = type("Server", (), {"url": base, "routes": routes})
    yield base_routes
    httpd.shutdown()
    httpd.server_close()


def _endless(chunk_delay=0.0):
    def handler(h):
        h.send_response(200)
        h.send_header("Transfer-Encoding", "chunked")
        h.end_headers()
        while True:
            h.wfile.write(b"10000\r\n" + b"a" * 0x10000 + b"\r\n")
            time.sleep(chunk_delay)
    return handler


def _body(data, status=200, **headers):
    def handler(h):
        h.send_response(status)
        for name, value in headers.items():
            h.send_header(name.replace("_", "-"), value)
        h.send_header("Content-Length", str(len(data)))
        h.end_headers()
        h.wfile.write(data)
    return handler


def test_payload_and_real_peer_address(server):
    server.routes["/a.sh"] = _body(b"#!/bin/sh\n")

    result = http_fetch.fetch(server.url + "/a.sh", Config())

    assert (result.body, result.error, result.source_ip, result.size) == (b"#!/bin/sh\n", None, "127.0.0.1", 10)
    assert result.response.status_code == 200


def test_endless_stream_without_content_length_is_capped(server):
    server.routes["/endless"] = _endless()

    result = http_fetch.fetch(server.url + "/endless", Config())

    assert (result.body, result.error) == (None, "oversized")
    assert 1024 ** 2 < result.size <= 1024 ** 2 + http_fetch.CHUNK_SIZE


def test_slow_stream_is_cut_off_by_the_download_deadline(server):
    server.routes["/slow"] = _endless(chunk_delay=0.3)  # every read is far below the socket timeout
    started = time.monotonic()

    result = http_fetch.fetch(server.url + "/slow", Config(max_file_size=1000, download_timeout=1))

    assert (result.body, result.error) == (None, "timeout")
    assert time.monotonic() - started < 3


def test_content_length_over_the_limit_is_not_read(server):
    server.routes["/big"] = lambda h: (h.send_response(200), h.send_header("Content-Length", str(5 * 1024 ** 2)),
                                       h.end_headers())

    result = http_fetch.fetch(server.url + "/big", Config())

    assert (result.body, result.error, result.size) == (None, "oversized", 5 * 1024 ** 2)


@pytest.mark.parametrize("handler, error", [
    (_body(b"", status=200), "empty_body"),
    (_body(b"not found", status=404), "http_error"),
])
def test_no_usable_body(server, handler, error):
    server.routes["/x"] = handler

    assert http_fetch.fetch(server.url + "/x", Config()).error == error


# --- SSRF ---

def test_private_destination_is_not_requested(server):
    requested = []
    server.routes["/internal"] = lambda h: (requested.append(h.path), _body(b"secret")(h))

    result = http_fetch.fetch(server.url + "/internal", Config(allow_private_destinations=False))

    assert (result.body, result.error, result.response) == (None, "blocked_destination", None)
    assert requested == []


def test_redirect_to_private_destination_is_not_followed(server, monkeypatch):
    # public.test "resolves" to a public address and redirects to the cloud metadata service
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, port, *a, **k: (
        [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8" if host == "public.test" else host, 0))]))
    redirect = requests.Response()
    redirect.status_code, redirect.url = 302, "http://public.test/a.sh"
    redirect.headers["Location"] = "http://169.254.169.254/latest/meta-data/"
    redirect.raw = io.BytesIO(b"")
    calls = []
    monkeypatch.setattr(requests, "get", lambda url, **kwargs: calls.append(url) or redirect)

    result = http_fetch.fetch("http://public.test/a.sh", Config(allow_private_destinations=False))

    assert result.error == "blocked_destination" and result.response.status_code == 302
    assert calls == ["http://public.test/a.sh"]


def test_response_from_private_peer_is_dropped(server, monkeypatch):
    # DNS rebinding: the check saw a public address, the connection went to 127.0.0.1
    monkeypatch.setattr(http_fetch, "check_destination", lambda url: None)
    server.routes["/a.sh"] = _body(b"secret")

    result = http_fetch.fetch(server.url + "/a.sh", Config(allow_private_destinations=False))

    assert (result.body, result.error, result.source_ip) == (None, "blocked_destination", "127.0.0.1")


@pytest.mark.parametrize("url", ["http://127.0.0.1/", "http://10.1.2.3/", "http://[::1]/", "http://169.254.169.254/"])
def test_check_destination_blocks_special_addresses(url):
    with pytest.raises(http_fetch.BlockedDestination):
        http_fetch.check_destination(url)


def test_check_destination_resolves_host_names(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, port, *a, **k: [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.0.10", 0))])

    with pytest.raises(http_fetch.BlockedDestination, match="192.168.0.10"):
        http_fetch.check_destination("http://mixed.test/a.sh")


def test_no_peer_address_behind_proxy(server):
    server.routes["http://evil.test/a.sh"] = _body(b"payload")  # a proxy gets the absolute URL
    proxied = {"http": server.url}  # the local server answers in the proxy's place

    result = http_fetch.fetch("http://evil.test/a.sh", Config(), proxies=proxied)

    assert result.source_ip is None
