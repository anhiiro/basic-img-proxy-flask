import hmac

from flask import Blueprint, Response, current_app, jsonify, request

from app.proxy_service import fetch_remote_image
from app.signing import SignatureError, verify_signature

bp = Blueprint("main", __name__)


@bp.after_request
def add_security_headers(response):
    # Defense in depth: forbid MIME sniffing and neutralise any active
    # content in case a non-image body is ever returned.
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Content-Security-Policy"] = "default-src 'none'; sandbox"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@bp.get("/")
def index():
    return {
        "ok": True,
        "service": "img-proxy-flask",
        "usage": {
            "health": "/health",
            "proxy": "/img?url=https://example.com/image.jpg",
        },
    }


@bp.get("/health")
def health():
    return {"status": "healthy"}


def check_access(url: str):
    """Return an error response, or None when the request is allowed.

    - No ``API_KEY`` and no ``SIGNING_KEY``: open access.
    - ``X-API-Key`` header (server-to-server). The key is deliberately not
      accepted in the query string, where it would leak into access logs.
    - ``sig`` (+ optional ``exp``) query params signed with ``SIGNING_KEY``,
      for URLs embedded in pages, e.g. ``<img src>``.
    """
    api_key = current_app.config["API_KEY"]
    signing_key = current_app.config["SIGNING_KEY"]
    if not api_key and not signing_key:
        return None

    provided_key = request.headers.get("X-API-Key", "")
    # Constant-time comparison to avoid leaking the key through timing.
    if (
        api_key
        and provided_key
        and hmac.compare_digest(provided_key.encode("utf-8"), api_key.encode("utf-8"))
    ):
        return None

    sig = request.args.get("sig", "")
    if signing_key and sig:
        try:
            verify_signature(signing_key, url, sig, request.args.get("exp"))
        except SignatureError as exc:
            return jsonify({"error": str(exc)}), 403
        return None

    return jsonify({"error": "Unauthorized"}), 401


@bp.get("/img")
def proxy_image():
    url = request.args.get("url", "").strip()

    denied = check_access(url)
    if denied is not None:
        return denied

    if not url:
        return jsonify({"error": "Missing query param: url"}), 400

    result = fetch_remote_image(
        url=url,
        timeout=current_app.config["PROXY_TIMEOUT"],
        cache=current_app.extensions.get("image_cache"),
        max_bytes=current_app.config["MAX_IMAGE_BYTES"],
        deadline_seconds=current_app.config["DOWNLOAD_DEADLINE"],
        allowed_hosts=current_app.config["ALLOWED_HOSTS"],
        dns_timeout=current_app.config["DNS_TIMEOUT"],
        # Flask routes HEAD to GET views; avoid downloading the image for it.
        head_only=request.method == "HEAD",
    )

    if "error" in result:
        return jsonify(result["error"]), result["status_code"]

    headers = dict(result["headers"])
    etag = headers.get("ETag", "").strip('"')
    if etag and request.if_none_match.contains(etag):
        # The client already has this version: release the open cache file
        # and answer without a body.
        result["close"]()
        return Response(
            status=304,
            headers={
                key: headers[key]
                for key in ("ETag", "Cache-Control", "Expires", "Last-Modified")
                if key in headers
            },
        )

    return Response(
        result["body"],
        status=result["status_code"],
        headers=result["headers"],
        direct_passthrough=True,
    )
