import hmac

from flask import Blueprint, current_app, jsonify, request, Response

from app.proxy_service import fetch_remote_image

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
        "service": "flask-image-proxy",
        "usage": {
            "health": "/health",
            "proxy": "/img?url=https://example.com/image.jpg",
        },
    }


@bp.get("/health")
def health():
    return {"status": "healthy"}


def is_authorized() -> bool:
    expected = current_app.config["API_KEY"]
    if not expected:
        return True
    provided = request.headers.get("X-API-Key") or request.args.get("key", "")
    # Constant-time comparison to avoid leaking the key through timing.
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


@bp.get("/img")
def proxy_image():
    if not is_authorized():
        return jsonify({"error": "Unauthorized"}), 401

    url = request.args.get("url", "").strip()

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

    return Response(
        result["body"],
        status=result["status_code"],
        headers=result["headers"],
        direct_passthrough=True,
    )