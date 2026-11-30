import logging
from typing import Optional
from urllib.parse import urljoin, urlparse

import requests

from app.cache import ImageCache
from app.url_guard import (
    UnsafeURLError,
    create_guarded_session,
    is_blocked_address_error,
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

PASSTHROUGH_RESPONSE_HEADERS = {
    "content-length",
    "content-encoding",
    "cache-control",
    "etag",
    "last-modified",
    "expires",
}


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
    return [
        (key, value)
        for key, value in upstream_headers.items()
        if key.lower() in PASSTHROUGH_RESPONSE_HEADERS
    ]


def normalize_content_type(content_type: str) -> str:
    """Strip parameters such as charset: "image/png; x=y" -> "image/png"."""
    return content_type.split(";", 1)[0].strip().lower()


def error_result(status_code: int, message: str, **extra) -> dict:
    return {"error": {"error": message, **extra}, "status_code": status_code}


def raw_stream(upstream: requests.Response, session: requests.Session):
    """Relay the upstream body as-is, then release the connection."""
    try:
        for chunk in upstream.raw.stream(CHUNK_SIZE, decode_content=False):
            if chunk:
                yield chunk
    except Exception:
        # Headers are already sent, so the status cannot change any more;
        # the client simply receives a truncated body.
        logger.warning("Upstream stream aborted for %s", upstream.url, exc_info=True)
    finally:
        upstream.close()
        session.close()


def open_upstream(session: requests.Session, url: str, timeout: int):
    """GET the URL, following redirects manually.

    Redirects are not delegated to requests so that every hop is validated
    against the SSRF rules before any connection is made.
    """
    for _ in range(MAX_REDIRECTS + 1):
        validate_url(url)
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


def cached_result(cache: ImageCache, entry) -> dict:
    return {
        "body": cache.read_body(entry),
        "status_code": 200,
        "headers": [
            ("Content-Type", entry.content_type),
            ("Content-Length", str(entry.size)),
        ],
    }


def fetch_remote_image(url: str, timeout: int, cache: Optional[ImageCache] = None):
    if cache is not None:
        entry = cache.get(url)
        if entry is not None:
            return cached_result(cache, entry)

    session = create_guarded_session()
    upstream = None
    handed_off = False

    try:
        upstream = open_upstream(session, url, timeout)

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

        if cache is not None:
            # iter_content wraps mid-stream failures into requests exceptions,
            # which are handled below; a failed write never leaves a partial
            # entry behind.
            entry = cache.store(url, content_type, upstream.iter_content(CHUNK_SIZE))
            return cached_result(cache, entry)

        handed_off = True
        return {
            "body": raw_stream(upstream, session),
            "status_code": 200,
            "headers": [("Content-Type", content_type)]
            + filter_response_headers(upstream.headers),
        }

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
