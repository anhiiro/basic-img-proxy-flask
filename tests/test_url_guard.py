import socket
import time

import pytest

import app.url_guard as url_guard
from app.url_guard import UnsafeURLError, resolve_host, validate_url


def fake_getaddrinfo(answers, original=socket.getaddrinfo):
    """Build a getaddrinfo replacement returning queued answers per host."""

    def _fake(host, port, *args, **kwargs):
        if host in answers:
            ip = answers[host].pop(0) if len(answers[host]) > 1 else answers[host][0]
            family = socket.AF_INET6 if ":" in ip else socket.AF_INET
            return [(family, socket.SOCK_STREAM, 6, "", (ip, port))]
        return original(host, port, *args, **kwargs)

    return _fake


def test_dns_lookup_timeout(monkeypatch):
    def slow_getaddrinfo(*args, **kwargs):
        time.sleep(1)
        return []

    monkeypatch.setattr(socket, "getaddrinfo", slow_getaddrinfo)
    started = time.monotonic()
    with pytest.raises(UnsafeURLError) as exc_info:
        resolve_host("slow.test", 80, timeout=0.2)
    assert exc_info.value.status_code == 504
    assert time.monotonic() - started < 0.9


def test_validate_url_returns_pinned_address(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo({"img.test.": ["93.184.216.34"]}))
    assert validate_url("https://IMG.test./a.png") == ("img.test", "93.184.216.34")


def test_dns_rebinding_uses_pinned_ip(monkeypatch, upstream, allow_loopback):
    """First lookup returns the (allowed) fake upstream, every later lookup a
    private address. Pinning must make the connection use the first answer."""
    port = int(upstream.rsplit(":", 1)[1])
    monkeypatch.setattr(
        socket, "getaddrinfo", fake_getaddrinfo({"rebind.test": ["127.0.0.1", "10.0.0.1"]})
    )

    session = url_guard.create_guarded_session()
    host, ip = validate_url(f"http://rebind.test:{port}/png")
    session.pin(host, ip)
    with session.get(f"http://rebind.test:{port}/png", timeout=5) as response:
        assert response.status_code == 200
    session.close()


def test_unvalidated_host_is_refused(upstream):
    import requests

    session = url_guard.create_guarded_session()
    with pytest.raises(requests.RequestException) as exc_info:
        session.get(f"{upstream}/png", timeout=5)
    session.close()
    assert url_guard.is_blocked_address_error(exc_info.value)


@pytest.mark.parametrize(
    "ip, expected",
    [
        ("8.8.8.8", True),
        ("2606:4700:4700::1111", True),
        ("127.0.0.1", False),
        ("::ffff:10.0.0.1", False),
        ("64:ff9b::7f00:1", False),  # NAT64 -> 127.0.0.1
        ("64:ff9b::a9fe:a9fe", False),  # NAT64 -> 169.254.169.254
        ("64:ff9b::808:808", True),  # NAT64 -> 8.8.8.8
        ("64:ff9b:1::1", False),  # local-use NAT64 prefix
        ("2002:7f00:1::", False),  # 6to4 -> 127.0.0.1
        ("2002:a00:1::", False),  # 6to4 -> 10.0.0.1
        ("2001:0:4136:e378:8000:63bf:3fff:fdd2", False),  # Teredo
        ("100.64.0.1", False),  # carrier-grade NAT
        ("192.0.0.8", False),  # IETF protocol assignments
        ("198.18.0.1", False),  # benchmarking
        ("fc00::1", False),  # unique local
        ("fe80::1", False),  # link local
        ("2001:db8::1", False),  # documentation
        ("not-an-ip", False),
    ],
)
def test_is_public_address(ip, expected):
    assert url_guard.is_public_address(ip) is expected
