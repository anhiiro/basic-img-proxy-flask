"""Protection against Server-Side Request Forgery (SSRF).

Two layers are used:

1. ``validate_url`` resolves the hostname up front and rejects URLs that
   point to non-public addresses. This gives a clear error early and is
   re-applied to every redirect hop.
2. The address validated in step 1 is *pinned*: the HTTP client connects to
   exactly that IP instead of resolving the hostname a second time, so DNS
   rebinding cannot swap in a private address (TLS SNI and certificate
   checks still use the original hostname). Each socket's peer address is
   also re-checked at connect time, and connections to hosts that were not
   validated are refused outright.

DNS lookups run in a small thread pool so they can be bounded by a timeout;
``socket.getaddrinfo`` itself has no timeout parameter.
"""

import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeoutError
from typing import ClassVar
from urllib.parse import urlparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool

ALLOWED_SCHEMES = {"http", "https"}
DEFAULT_DNS_TIMEOUT = 5.0
# RFC 6052 well-known NAT64 prefix.
NAT64_PREFIX = ipaddress.IPv6Network("64:ff9b::/96")

# Non-public ranges from the IANA special-purpose address registries.
# ``ipaddress.is_global`` alone is not enough: its tables differ between
# Python patch releases (e.g. 3.11.9 treats 64:ff9b:1::/48 as global), so the
# guard keeps its own list and requires both checks to pass.
BLOCKED_NETWORKS = [
    ipaddress.ip_network(net)
    for net in (
        # IPv4
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.88.99.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        # IPv6
        "::/127",
        "::ffff:0:0/96",
        "64:ff9b:1::/48",
        "100::/64",
        "2001::/23",
        "2001:db8::/32",
        "2002::/16",
        "3fff::/20",
        "5f00::/16",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    )
]

# A lookup that times out keeps its worker thread busy until the OS resolver
# gives up, so the pool is bounded to cap the number of such threads.
_dns_pool = ThreadPoolExecutor(max_workers=16, thread_name_prefix="dns")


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

    if isinstance(addr, ipaddress.IPv6Address):
        # Teredo tunnels to an obfuscated client address that cannot be
        # validated, so it is never allowed.
        if addr.teredo:
            return False

        # IPv6 forms that embed an IPv4 address are judged by that address:
        # IPv4-mapped (::ffff:a.b.c.d), 6to4 (2002:AABB:CCDD::) and NAT64
        # (64:ff9b::a.b.c.d). Python reports the NAT64 prefix as global, but
        # on a network with a NAT64 gateway 64:ff9b::7f00:1 reaches 127.0.0.1.
        embedded = addr.ipv4_mapped or addr.sixtofour
        if embedded is None and addr in NAT64_PREFIX:
            embedded = ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
        if embedded is not None:
            addr = embedded

    if any(addr in net for net in BLOCKED_NETWORKS if net.version == addr.version):
        return False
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


def normalize_host(host: str) -> str:
    return host.strip("[]").rstrip(".").lower()


def resolve_host(host: str, port: int, timeout: float = DEFAULT_DNS_TIMEOUT) -> list:
    """Resolve ``host`` within ``timeout`` seconds, keeping resolver order."""
    future = _dns_pool.submit(socket.getaddrinfo, host, port, proto=socket.IPPROTO_TCP)
    try:
        infos = future.result(timeout=timeout)
    except FutureTimeoutError as exc:
        future.cancel()
        raise UnsafeURLError(f"DNS lookup timed out: {host}", 504) from exc
    except (socket.gaierror, UnicodeError) as exc:
        raise UnsafeURLError(f"Cannot resolve host: {host}", 502) from exc
    return list(dict.fromkeys(info[4][0] for info in infos))


def validate_url(url: str, allowed_hosts=(), dns_timeout: float = DEFAULT_DNS_TIMEOUT):
    """Raise UnsafeURLError unless the URL is safe to fetch.

    :return: ``(hostname, ip)`` - the validated address to connect to.
    """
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
    addresses = resolve_host(parsed.hostname, port, dns_timeout)

    # Every resolved address must be public; otherwise an attacker could
    # publish a DNS record that mixes public and private addresses.
    if not addresses or not all(is_public_address(ip) for ip in addresses):
        raise UnsafeURLError("Destination address is not allowed")

    return normalize_host(parsed.hostname), addresses[0]


def _check_socket(sock: socket.socket) -> None:
    peer_ip = sock.getpeername()[0]
    if not is_public_address(peer_ip):
        sock.close()
        raise BlockedAddressError(f"Connection to {peer_ip} is not allowed")


class _PinnedConnectionMixin:
    """Connect to the pinned IP of the host instead of resolving it again.

    ``pinned_hosts`` maps a normalized hostname to its validated IP and is
    bound per session by ``create_guarded_session``.
    """

    pinned_hosts: ClassVar[dict] = {}

    def _new_conn(self):
        pinned_ip = self.pinned_hosts.get(normalize_host(self._dns_host))
        if pinned_ip is None:
            # Fail closed: every connection must go through validate_url.
            raise BlockedAddressError(f"Host {self._dns_host} was not validated")

        # urllib3 connects to ``_dns_host`` while TLS (SNI and certificate
        # verification) uses ``host``, so swapping only ``_dns_host`` keeps
        # HTTPS correct for the original hostname.
        original = self._dns_host
        self._dns_host = pinned_ip
        try:
            sock = super()._new_conn()
        finally:
            self._dns_host = original

        _check_socket(sock)
        return sock


class GuardedSession(requests.Session):
    pinned_hosts: dict

    def pin(self, host: str, ip: str) -> None:
        self.pinned_hosts[normalize_host(host)] = ip


def create_guarded_session() -> GuardedSession:
    session = GuardedSession()
    # Ignore HTTP(S)_PROXY env vars: a proxy would hide the real peer
    # address and bypass the socket-level check.
    session.trust_env = False
    session.pinned_hosts = {}

    # Connection classes are created per session so that each one sees only
    # the addresses validated for this session.
    attrs = {"pinned_hosts": session.pinned_hosts}
    http_conn = type("PinnedHTTPConnection", (_PinnedConnectionMixin, HTTPConnection), attrs)
    https_conn = type("PinnedHTTPSConnection", (_PinnedConnectionMixin, HTTPSConnection), attrs)
    pool_classes = {
        "http": type("PinnedHTTPPool", (HTTPConnectionPool,), {"ConnectionCls": http_conn}),
        "https": type("PinnedHTTPSPool", (HTTPSConnectionPool,), {"ConnectionCls": https_conn}),
    }

    class _Adapter(HTTPAdapter):
        def init_poolmanager(self, *args, **kwargs):
            super().init_poolmanager(*args, **kwargs)
            self.poolmanager.pool_classes_by_scheme = pool_classes

    adapter = _Adapter(max_retries=0)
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
        # ``reason`` is an exception on urllib3 errors but a plain string on
        # ssl errors, so only follow values that are exceptions.
        candidates = [getattr(current, "reason", None), current.__cause__, current.__context__]
        candidates.extend(current.args)
        stack.extend(c for c in candidates if isinstance(c, BaseException))
    return False
