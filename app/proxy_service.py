import hashlib
import mimetypes
from pathlib import Path
from urllib.parse import urljoin, urlparse

import requests

from app.url_guard import (
    UnsafeURLError,
    create_guarded_session,
    is_blocked_address_error,
    validate_url,
)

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

HOP_BY_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
}

PASSTHROUGH_RESPONSE_HEADERS = {
    "content-type",
    "content-length",
    "content-disposition",
    "content-encoding",
    "cache-control",
    "etag",
    "last-modified",
    "expires",
    "accept-ranges",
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
        "Referer": origin + "/",
        "Origin": origin,
    }


def filter_response_headers(upstream_headers):
    headers = []
    for key, value in upstream_headers.items():
        key_lower = key.lower()

        if key_lower in HOP_BY_HOP_HEADERS:
            continue

        if key_lower in PASSTHROUGH_RESPONSE_HEADERS:
            headers.append((key, value))

    return headers


def normalize_content_type(content_type: str) -> str:
    """Strip parameters such as charset: "image/png; x=y" -> "image/png"."""
    return content_type.split(";", 1)[0].strip().lower()


def build_cache_path(cache_dir: str, img_url: str) -> Path:
    parsed = urlparse(img_url)
    suffix = Path(parsed.path).suffix or ".bin"
    digest = hashlib.sha256(img_url.encode("utf-8")).hexdigest()
    return Path(cache_dir) / f"{digest}{suffix}"


def guess_content_type(file_path: Path) -> str:
    content_type, _ = mimetypes.guess_type(str(file_path))
    return content_type or "application/octet-stream"


def raw_stream(upstream, chunk_size=8192):
    try:
        for chunk in upstream.raw.stream(chunk_size, decode_content=False):
            if chunk:
                yield chunk
    finally:
        upstream.close()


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


def fetch_remote_image(url: str, timeout: int, enable_cache: bool, cache_dir: str):
    session = create_guarded_session()

    try:
        cache_path = None

        if enable_cache:
            Path(cache_dir).mkdir(parents=True, exist_ok=True)
            cache_path = build_cache_path(cache_dir, url)

            if cache_path.exists():
                return {
                    "body": open(cache_path, "rb"),
                    "status_code": 200,
                    "headers": [("Content-Type", guess_content_type(cache_path))],
                }

        upstream = open_upstream(session, url, timeout)

        # Never relay upstream error pages: their body and content type are
        # attacker-controlled (e.g. an HTML page served from our origin).
        if upstream.status_code != 200:
            upstream_status = upstream.status_code
            upstream.close()
            session.close()
            return {
                "error": {
                    "error": "Upstream returned an error",
                    "upstream_status": upstream_status,
                },
                "status_code": 404 if upstream_status == 404 else 502,
            }

        content_type = normalize_content_type(upstream.headers.get("Content-Type", ""))
        if content_type not in ALLOWED_IMAGE_TYPES:
            upstream.close()
            session.close()
            return {
                "error": {
                    "error": "URL did not return a supported image",
                    "content_type": content_type,
                },
                "status_code": 415,
            }

        response_headers = filter_response_headers(upstream.headers)

        if enable_cache and cache_path:
            with open(cache_path, "wb") as f:
                for chunk in upstream.raw.stream(8192, decode_content=False):
                    if chunk:
                        f.write(chunk)

            upstream.close()
            session.close()

            return {
                "body": open(cache_path, "rb"),
                "status_code": 200,
                "headers": [
                    ("Content-Type", content_type),
                ],
            }

        return {
            "body": raw_stream(upstream),
            "status_code": 200,
            "headers": response_headers,
        }

    except UnsafeURLError as exc:
        session.close()
        return {
            "error": {"error": str(exc)},
            "status_code": exc.status_code,
        }
    except requests.exceptions.Timeout:
        session.close()
        return {
            "error": {"error": "Upstream timeout"},
            "status_code": 504,
        }
    except requests.exceptions.RequestException as exc:
        session.close()
        if is_blocked_address_error(exc):
            return {
                "error": {"error": "Destination address is not allowed"},
                "status_code": 403,
            }
        return {
            "error": {
                "error": "Upstream request failed",
                "detail": str(exc),
            },
            "status_code": 502,
        }