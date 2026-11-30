import gzip
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import ClassVar
from urllib.parse import parse_qs, urlparse

import pytest

import app.url_guard as url_guard
from app import create_app

PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
PNG_BODY = PNG_MAGIC + b"\x00" * 2000
JPEG_BODY = b"\xff\xd8\xff\xe0" + b"\x00" * 500


class UpstreamHandler(BaseHTTPRequestHandler):
    """Fake upstream server exposing one scenario per path."""

    hits: ClassVar[dict] = {}

    def log_message(self, *args):
        pass

    def _send(self, status, content_type, body, extra_headers=None, length=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        if length is not False:
            self.send_header("Content-Length", str(len(body) if length is None else length))
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)
        path = parsed.path

        if path == "/png" or path == "/png-html-ext.html":
            self._send(200, "image/png", PNG_BODY)
        elif path == "/png-etag":
            self._send(200, "image/png", PNG_BODY, {"ETag": '"upstream-v1"'})
        elif path == "/counted":
            # Slow, counted endpoint used to test request deduplication.
            UpstreamHandler.hits[path] = UpstreamHandler.hits.get(path, 0) + 1
            time.sleep(0.3)
            self._send(200, "image/png", PNG_BODY)
        elif path == "/html-as-png":
            # Lies about its type: the body is HTML.
            self._send(200, "image/png", b"<html><script>alert(1)</script></html>")
        elif path == "/jpeg-as-png":
            self._send(200, "image/png", JPEG_BODY)
        elif path == "/apng":
            self._send(200, "image/apng", PNG_BODY)
        elif path.startswith("/cc/"):
            # /cc/<Cache-Control value>, e.g. /cc/max-age=60 or /cc/no-store
            self._send(200, "image/png", PNG_BODY, {"Cache-Control": path[len("/cc/") :]})
        elif path == "/expired":
            self._send(200, "image/png", PNG_BODY, {"Expires": "Thu, 01 Jan 1970 00:00:00 GMT"})
        elif path == "/counted-404":
            UpstreamHandler.hits[path] = UpstreamHandler.hits.get(path, 0) + 1
            time.sleep(0.2)
            self._send(404, "text/plain", b"gone")
        elif path == "/svg":
            self._send(200, "image/svg+xml", b"<svg><script>alert(1)</script></svg>")
        elif path == "/html":
            self._send(200, "text/html", b"<script>alert(1)</script>")
        elif path == "/404":
            self._send(404, "text/html", b"<h1>not found</h1>")
        elif path == "/redirect":
            self.send_response(302)
            self.send_header("Location", query["to"][0])
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif path == "/loop":
            self.send_response(302)
            self.send_header("Location", "/loop")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif path == "/gzip":
            # Misbehaving server: compresses even though we asked for identity.
            self._send(200, "image/png", gzip.compress(PNG_BODY), {"Content-Encoding": "gzip"})
        elif path == "/big-no-length":
            # No Content-Length: the size limit must be enforced while streaming.
            self._send(200, "image/png", PNG_MAGIC + b"\x00" * 50_000, length=False)
            self.close_connection = True
        elif path == "/slow":
            self.send_response(200)
            self.send_header("Content-Type", "image/png")
            self.end_headers()
            self.wfile.write(PNG_MAGIC)
            for _ in range(20):
                self.wfile.write(b"\x00" * 10)
                self.wfile.flush()
                time.sleep(0.1)
            self.close_connection = True
        elif path == "/truncated":
            # Announces 10 kB but only sends 100 bytes, then closes.
            self._send(200, "image/png", PNG_MAGIC + b"\x00" * 100, length=10_000)
            self.close_connection = True
        else:
            self._send(404, "text/plain", b"unknown")


@pytest.fixture(scope="session")
def upstream():
    server = ThreadingHTTPServer(("127.0.0.1", 0), UpstreamHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()


@pytest.fixture
def allow_loopback(monkeypatch):
    """Treat 127.0.0.1 as public so the fake upstream is reachable.

    Every other private address (10.x, 169.254.x, ::1, ...) stays blocked.
    """
    original = url_guard.is_public_address
    monkeypatch.setattr(
        url_guard, "is_public_address", lambda ip: ip == "127.0.0.1" or original(ip)
    )


@pytest.fixture
def make_client(monkeypatch, tmp_path):
    def factory(**env):
        # Start from a clean environment so local settings never leak in.
        for key in (
            "API_KEY",
            "SIGNING_KEY",
            "DNS_TIMEOUT",
            "NEGATIVE_CACHE_TTL",
            "ALLOWED_HOSTS",
            "MAX_IMAGE_BYTES",
            "DOWNLOAD_DEADLINE",
            "PROXY_TIMEOUT",
            "CACHE_TTL",
            "CACHE_MAX_BYTES",
            "TRUSTED_PROXIES",
            "FLASK_DEBUG",
        ):
            monkeypatch.delenv(key, raising=False)
        defaults = {"ENABLE_CACHE": "false", "CACHE_DIR": str(tmp_path / "cache")}
        for key, value in {**defaults, **env}.items():
            monkeypatch.setenv(key, str(value))
        return create_app().test_client()

    return factory
