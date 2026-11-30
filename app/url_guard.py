"""Protection against Server-Side Request Forgery (SSRF).

Two layers are used:

1. ``validate_url`` resolves the hostname up front and rejects URLs that
   point to non-public addresses. This gives a clear error early and is
   re-applied to every redirect hop.
2. ``GuardedAdapter`` re-checks the *actual* peer address of every socket
   the HTTP client opens. This closes the DNS-rebinding gap where a host
   resolves to a public IP during validation and to a private IP when the
   real connection is made.
"""

import ipaddress
import socket
from urllib.parse import urlparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool

ALLOWED_SCHEMES = {"http", "https"}


class UnsafeURLError(ValueError):
    """Raised when a URL is malformed or targets a forbidden address."""

    def __init__(self, message: str, status_code: int = 403):
        super().__init__(message)
        self.status_code = status_code


class BlockedAddressError(OSError):
    """Raised at connect time when the peer address is not public."""


def is_public_address(ip: str) -> bool:
    """Return True only for globally routable unicast addresses."""
    try:
        addr = ipaddress.ip_address(ip.split("%", 1)[0])
    except ValueError:
        return False

    # Unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1).
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped

    return addr.is_global and not addr.is_multicast


def is_host_allowed(host: str, allowed_hosts) -> bool:
    """Match ``host`` against an allow-list.

    An empty allow-list allows every host. Entries are exact hostnames, or
    "*.example.com" to allow every subdomain of example.com.
    """
    if not allowed_hosts:
        return True
    host = host.lower().rstrip(".")
    for pattern in allowed_hosts:
        if pattern.startswith("*."):
            if host.endswith(pattern[1:]):
                return True
        elif host == pattern:
            return True
    return False


def resolve_host(host: str, port: int) -> list:
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise UnsafeURLError(f"Cannot resolve host: {host}", 502) from exc
    return sorted({info[4][0] for info in infos})


def validate_url(url: str, allowed_hosts=()) -> None:
    """Raise UnsafeURLError unless the URL is safe to fetch."""
    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError as exc:
        raise UnsafeURLError("Invalid url", 400) from exc

    if parsed.scheme not in ALLOWED_SCHEMES or not parsed.hostname:
        raise UnsafeURLError("Invalid url", 400)

    if parsed.username or parsed.password:
        raise UnsafeURLError("Credentials in url are not allowed")

    if not is_host_allowed(parsed.hostname, allowed_hosts):
        raise UnsafeURLError("Host is not in the allow-list")

    port = port or (443 if parsed.scheme == "https" else 80)
    addresses = resolve_host(parsed.hostname, port)

    # Every resolved address must be public; otherwise an attacker could
    # publish a DNS record that mixes public and private addresses.
    if not addresses or not all(is_public_address(ip) for ip in addresses):
        raise UnsafeURLError("Destination address is not allowed")


def _check_socket(sock: socket.socket) -> None:
    peer_ip = sock.getpeername()[0]
    if not is_public_address(peer_ip):
        sock.close()
        raise BlockedAddressError(f"Connection to {peer_ip} is not allowed")


class _GuardedHTTPConnection(HTTPConnection):
    def _new_conn(self):
        sock = super()._new_conn()
        _check_socket(sock)
        return sock


class _GuardedHTTPSConnection(HTTPSConnection):
    def _new_conn(self):
        sock = super()._new_conn()
        _check_socket(sock)
        return sock


class _GuardedHTTPConnectionPool(HTTPConnectionPool):
    ConnectionCls = _GuardedHTTPConnection


class _GuardedHTTPSConnectionPool(HTTPSConnectionPool):
    ConnectionCls = _GuardedHTTPSConnection


class GuardedAdapter(HTTPAdapter):
    """HTTPAdapter whose connections refuse non-public peer addresses."""

    def init_poolmanager(self, *args, **kwargs):
        super().init_poolmanager(*args, **kwargs)
        self.poolmanager.pool_classes_by_scheme = {
            "http": _GuardedHTTPConnectionPool,
            "https": _GuardedHTTPSConnectionPool,
        }


def create_guarded_session() -> requests.Session:
    session = requests.Session()
    # Ignore HTTP(S)_PROXY env vars: a proxy would hide the real peer
    # address and bypass the socket-level check.
    session.trust_env = False
    adapter = GuardedAdapter(max_retries=0)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session


def is_blocked_address_error(exc: BaseException) -> bool:
    """Detect a BlockedAddressError wrapped inside requests/urllib3 errors."""
    seen = set()
    stack = [exc]
    while stack:
        current = stack.pop()
        if current is None or id(current) in seen:
            continue
        seen.add(id(current))
        if isinstance(current, BlockedAddressError):
            return True
        stack.append(getattr(current, "reason", None))
        stack.append(current.__cause__)
        stack.append(current.__context__)
        stack.extend(arg for arg in current.args if isinstance(arg, BaseException))
    return False
