"""Decide whether, and for how long, an upstream response may be cached.

The proxy is a *shared* cache, so it follows the shared-cache rules of
RFC 9111: ``s-maxage`` takes precedence over ``max-age``, which takes
precedence over ``Expires``; ``private`` and ``no-store`` forbid storing.
``no-cache`` (store but revalidate every time) is treated as "do not store"
because the proxy does not implement revalidation.
"""

from dataclasses import dataclass
from email.utils import parsedate_to_datetime

UNCACHEABLE_DIRECTIVES = {"no-store", "private", "no-cache"}


@dataclass(frozen=True)
class CachePolicy:
    cacheable: bool
    # Freshness lifetime in seconds from now; None when upstream gave none.
    ttl: float | None = None


def parse_cache_control(value: str) -> dict:
    """Parse ``Cache-Control`` into {directive: argument or None}."""
    directives = {}
    for part in value.split(","):
        name, _, argument = part.strip().partition("=")
        name = name.strip().lower()
        if name:
            directives[name] = argument.strip().strip('"') or None
    return directives


def _delta_seconds(value: str | None) -> float | None:
    if value is None or not value.isdigit():
        return None
    return float(value)


def _http_date(value: str | None) -> float | None:
    if not value:
        return None
    try:
        return parsedate_to_datetime(value).timestamp()
    except (TypeError, ValueError, IndexError, OverflowError):
        return None


def upstream_cache_policy(headers, now: float) -> CachePolicy:
    """Return the caching policy announced by an upstream response."""
    cache_control = headers.get("Cache-Control")
    directives = parse_cache_control(cache_control or "")

    if UNCACHEABLE_DIRECTIVES & directives.keys():
        return CachePolicy(cacheable=False)
    # HTTP/1.0 fallback, only honored when Cache-Control is absent.
    if cache_control is None and "no-cache" in headers.get("Pragma", "").lower():
        return CachePolicy(cacheable=False)

    for directive in ("s-maxage", "max-age"):
        if directive in directives:
            ttl = _delta_seconds(directives[directive])
            if ttl is None:
                # Malformed lifetime: RFC 9111 says treat it as stale.
                return CachePolicy(cacheable=False)
            return CachePolicy(cacheable=ttl > 0, ttl=ttl)

    if "Expires" in headers:
        expires = _http_date(headers.get("Expires"))
        if expires is None:
            # An invalid Expires (e.g. "0") means "already expired".
            return CachePolicy(cacheable=False)
        # Measure relative to the upstream clock when it sent a Date header.
        reference = _http_date(headers.get("Date")) or now
        ttl = expires - reference
        return CachePolicy(cacheable=ttl > 0, ttl=ttl)

    return CachePolicy(cacheable=True)
