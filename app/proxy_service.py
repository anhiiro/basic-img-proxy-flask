import logging
import time
from urllib.parse import urljoin, urlparse

import requests

from app.cache import ImageCache
from app.http_cache import upstream_cache_policy
from app.image_sniff import peek, resolve_content_type, sniff_image_type
from app.url_guard import (
    UnsafeURLError,
    create_guarded_session,
    is_blocked_address_error,
    is_host_allowed,
    validate_url,
)

logger = logging.getLogger(__name__)

# Only raster formats are served. SVG is deliberately excluded because it
# can embed scripts that would run under the proxy's origin (XSS).
ALLOWED_IMAGE_TYPES = {
    "image/apng",
    "image/avif",
    "image/bmp",
    "image/gif",
    "image/jpeg",
    "image/png",
    "image/tiff",
    "image/vnd.microsoft.icon",
    "image/webp",
    "image/x-icon",
}

MAX_REDIRECTS = 5
REDIRECT_STATUSES = {301, 302, 303, 307, 308}
CHUNK_SIZE = 64 * 1024
# Browser cache lifetime for cached images when the cache has no TTL.
DEFAULT_CLIENT_MAX_AGE = 86400

# The body is relayed decoded (see stream_body), so Content-Encoding is never
# passed through, and Content-Length only when the upstream body was not
# encoded.
# Upstream failures worth remembering for NEGATIVE_CACHE_TTL. Errors decided
# before contacting the upstream (400, 401, 403) are cheap to recompute.
NEGATIVE_CACHE_STATUSES = {404, 413, 415, 502, 504}

PASSTHROUGH_RESPONSE_HEADERS = {
    "content-length",
    "cache-control",
    "etag",
    "last-modified",
    "expires",
}


class ImageTooLargeError(Exception):
    pass


class DeadlineExceededError(Exception):
    pass


def limited_chunks(chunks, max_bytes: int, deadline: float):
    """Pass chunks through, aborting on size or total-time overrun.

    The ``timeout`` given to requests only bounds each individual socket
    read, so a server trickling one byte at a time could otherwise hold a
    worker forever. ``deadline`` is an absolute ``time.monotonic()`` value.
    """
    received = 0
    for chunk in chunks:
        if not chunk:
            continue
        received += len(chunk)
        if max_bytes and received > max_bytes:
            raise ImageTooLargeError()
        if time.monotonic() > deadline:
            raise DeadlineExceededError()
        yield chunk


def build_request_headers(img_url: str) -> dict:
    parsed = urlparse(img_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    return {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/123.0.0.0 Safari/537.36"
        ),
        "Accept": "image/avif,image/webp,image/apng,image/*,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        # Images are already compressed; asking for identity avoids having
        # to keep Content-Encoding in sync between upstream and our client.
        "Accept-Encoding": "identity",
        "Referer": origin + "/",
        "Origin": origin,
    }


def filter_response_headers(upstream_headers) -> list:
    encoded = upstream_headers.get("Content-Encoding", "identity").lower() != "identity"
    return [
        (key, value)
        for key, value in upstream_headers.items()
        if key.lower() in PASSTHROUGH_RESPONSE_HEADERS
        and not (encoded and key.lower() == "content-length")
    ]


def normalize_content_type(content_type: str) -> str:
    """Strip parameters such as charset: "image/png; x=y" -> "image/png"."""
    return content_type.split(";", 1)[0].strip().lower()


def error_result(status_code: int, message: str, **extra) -> dict:
    return {"error": {"error": message, **extra}, "status_code": status_code}


def stream_body(chunks, upstream, session):
    """Relay the (already size/deadline limited) body, then release the
    connection."""
    try:
        yield from chunks
    except Exception:
        # Headers are already sent, so the status cannot change any more;
        # the client simply receives a truncated body.
        logger.warning("Upstream stream aborted for %s", upstream.url, exc_info=True)
    finally:
        upstream.close()
        session.close()


def open_upstream(
    session,
    url: str,
    timeout: int,
    deadline: float,
    allowed_hosts=(),
    dns_timeout: float = 5.0,
):
    """GET the URL, following redirects manually.

    Redirects are not delegated to requests so that every hop is validated
    against the SSRF rules before any connection is made.
    """
    for _ in range(MAX_REDIRECTS + 1):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise DeadlineExceededError()
        host, ip = validate_url(url, allowed_hosts, min(dns_timeout, remaining))
        session.pin(host, ip)
        upstream = session.get(
            url,
            headers=build_request_headers(url),
            stream=True,
            timeout=timeout,
            allow_redirects=False,
        )

        if upstream.status_code not in REDIRECT_STATUSES:
            return upstream

        location = upstream.headers.get("Location")
        upstream.close()
        if not location:
            raise UnsafeURLError("Redirect without Location header", 502)
        url = urljoin(url, location)

    raise UnsafeURLError("Too many redirects", 502)


def cached_result(cache: ImageCache, entry, head_only: bool = False) -> dict:
    if head_only:
        entry.close()

    # Let clients cache the image for as long as our own copy stays valid.
    if entry.expires_at is not None:
        max_age = max(0, int(entry.expires_at - time.time()))
    elif cache.ttl_seconds:
        max_age = max(0, int(cache.ttl_seconds - (time.time() - entry.created_at)))
    else:
        max_age = DEFAULT_CLIENT_MAX_AGE

    return {
        # An empty list (not b"") so the declared Content-Length is kept.
        "body": [] if head_only else cache.read_body(entry),
        "status_code": 200,
        "headers": [
            ("Content-Type", entry.content_type),
            ("Content-Length", str(entry.size)),
            ("Cache-Control", f"public, max-age={max_age}"),
            ("ETag", f'"{entry.etag}"'),
        ],
        "close": entry.close,
    }


def fetch_remote_image(
    url: str,
    timeout: int,
    cache: ImageCache | None = None,
    max_bytes: int = 0,
    deadline_seconds: float = 0,
    allowed_hosts=(),
    dns_timeout: float = 5.0,
    head_only: bool = False,
):
    """Fetch ``url`` and return either a body result or an error result.

    A body result has ``body``, ``status_code``, ``headers`` and ``close``;
    callers that do not consume ``body`` must call ``close()`` to release
    the open cache file or upstream connection.

    :param timeout: per-connect / per-read socket timeout in seconds.
    :param max_bytes: maximum image size (0 = unlimited).
    :param deadline_seconds: maximum total download time (0 = 3x timeout).
    :param allowed_hosts: optional host allow-list, applied to every redirect hop.
    :param dns_timeout: maximum time for each DNS lookup in seconds.
    :param head_only: answer a HEAD request: run every check on the upstream
        response headers but never download the body.
    """
    # Check the allow-list before the cache so that tightening it also
    # stops serving entries cached for hosts that are no longer allowed.
    try:
        parsed_host = urlparse(url).hostname or ""
    except ValueError:
        parsed_host = ""
    if not is_host_allowed(parsed_host, allowed_hosts):
        return error_result(403, "Host is not in the allow-list")

    if cache is not None:
        entry = cache.open_entry(url)
        if entry is not None:
            return cached_result(cache, entry, head_only)
        failure = cached_failure(cache, url)
        if failure is not None:
            return failure

    deadline_seconds = deadline_seconds or timeout * 3
    deadline = time.monotonic() + deadline_seconds
    fetch_args = (url, timeout, cache, max_bytes, deadline, allowed_hosts, dns_timeout, head_only)

    if cache is None or head_only:
        return _fetch_upstream(*fetch_args)

    # Deduplicate concurrent misses: the lock holder downloads, the others
    # wait and then serve what it stored.
    with cache.fill_lock(
        url, wait_seconds=deadline_seconds, stale_seconds=deadline_seconds * 2
    ) as (
        acquired,
        waited,
    ):
        if waited:
            # The lock holder may have stored the image, or its failure.
            entry = cache.open_entry(url)
            if entry is not None:
                return cached_result(cache, entry)
            failure = cached_failure(cache, url)
            if failure is not None:
                return failure
        if not acquired:
            logger.info("Cache lock wait timed out for %s; fetching anyway", url)

        result = _fetch_upstream(*fetch_args)
        if "error" in result and result["status_code"] in NEGATIVE_CACHE_STATUSES:
            cache.store_failure(url, result["status_code"], result["error"])
        return result


def cached_failure(cache: ImageCache, url: str) -> dict | None:
    failure = cache.get_failure(url)
    if failure is None:
        return None
    status_code, error = failure
    return {"error": error, "status_code": status_code}


def _fetch_upstream(
    url, timeout, cache, max_bytes, deadline, allowed_hosts, dns_timeout, head_only
):
    session = create_guarded_session()
    upstream = None
    handed_off = False

    try:
        upstream = open_upstream(session, url, timeout, deadline, allowed_hosts, dns_timeout)

        # Never relay upstream error pages: their body and content type are
        # attacker-controlled (e.g. an HTML page served from our origin).
        if upstream.status_code != 200:
            return error_result(
                404 if upstream.status_code == 404 else 502,
                "Upstream returned an error",
                upstream_status=upstream.status_code,
            )

        content_type = normalize_content_type(upstream.headers.get("Content-Type", ""))
        if content_type not in ALLOWED_IMAGE_TYPES:
            return error_result(
                415, "URL did not return a supported image", content_type=content_type
            )

        # Reject early when the server announces an oversized body. The
        # streamed byte count is still enforced since the header may lie.
        declared_length = upstream.headers.get("Content-Length", "")
        if max_bytes and declared_length.isdigit() and int(declared_length) > max_bytes:
            raise ImageTooLargeError()

        if head_only:
            # The upstream connection is closed in ``finally`` without
            # reading the body; the cache is not populated.
            return {
                "body": [],
                "status_code": 200,
                "headers": [
                    ("Content-Type", content_type),
                    *filter_response_headers(upstream.headers),
                ],
                "close": lambda: None,
            }

        # iter_content decodes any Content-Encoding and wraps mid-stream
        # failures into requests exceptions, which are handled below.
        chunks = limited_chunks(upstream.iter_content(CHUNK_SIZE), max_bytes, deadline)

        # The header is attacker-controlled: verify the actual bytes before
        # anything is sent or cached, and label the response by what it is.
        head, chunks = peek(chunks)
        detected = sniff_image_type(head)
        if detected is None:
            return error_result(
                415, "Response body is not a supported image", content_type=content_type
            )
        if detected != content_type:
            logger.info("Upstream declared %s but sent %s: %s", content_type, detected, url)
        content_type = resolve_content_type(content_type, detected)

        policy = upstream_cache_policy(upstream.headers, time.time())
        if cache is not None and not policy.cacheable:
            # no-store / private / no-cache / already expired: serve the image
            # but keep no copy. The upstream Cache-Control is passed through.
            logger.info("Not caching %s: upstream forbids it", url)
        elif cache is not None:
            # A failed write never leaves a partial entry behind.
            entry = cache.store(url, content_type, chunks, ttl=policy.ttl)
            return cached_result(cache, entry)

        handed_off = True
        body = stream_body(chunks, upstream, session)

        def close_stream(upstream=upstream):
            # Closing a generator that never started skips its ``finally``,
            # so release the upstream resources explicitly as well.
            body.close()
            upstream.close()
            session.close()

        return {
            "body": body,
            "status_code": 200,
            "headers": [("Content-Type", content_type), *filter_response_headers(upstream.headers)],
            "close": close_stream,
        }

    except ImageTooLargeError:
        return error_result(413, "Image is too large", max_bytes=max_bytes)
    except DeadlineExceededError:
        return error_result(504, "Upstream download took too long")
    except UnsafeURLError as exc:
        return error_result(exc.status_code, str(exc))
    except requests.exceptions.Timeout:
        return error_result(504, "Upstream timeout")
    except requests.exceptions.RequestException as exc:
        if is_blocked_address_error(exc):
            return error_result(403, "Destination address is not allowed")
        logger.info("Upstream request failed for %s: %s", url, exc)
        return error_result(502, "Upstream request failed")
    finally:
        # Unless the streaming generator took ownership, release everything.
        if not handed_off:
            if upstream is not None:
                upstream.close()
            session.close()
