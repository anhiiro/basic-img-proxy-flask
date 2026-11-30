import os

from dotenv import load_dotenv
from flask import Flask
from werkzeug.middleware.proxy_fix import ProxyFix

from app.cache import ImageCache
from app.routes import bp

load_dotenv()


def env_bool(name: str, default: bool = False) -> bool:
    """Parse a boolean environment variable ("1", "true", "yes", "on")."""
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def create_app():
    app = Flask(__name__)

    # Debug mode exposes the Werkzeug debugger (remote code execution),
    # so it must be enabled explicitly and is never on by default.
    app.config["DEBUG"] = env_bool("FLASK_DEBUG", False)
    app.config["HOST"] = os.getenv("HOST", "127.0.0.1")
    app.config["PORT"] = int(os.getenv("PORT", "8080"))
    app.config["PROXY_TIMEOUT"] = int(os.getenv("PROXY_TIMEOUT", "20"))
    app.config["DNS_TIMEOUT"] = float(os.getenv("DNS_TIMEOUT", "5"))
    app.config["MAX_IMAGE_BYTES"] = int(os.getenv("MAX_IMAGE_BYTES", str(10 * 1024 * 1024)))
    app.config["DOWNLOAD_DEADLINE"] = float(os.getenv("DOWNLOAD_DEADLINE", "60"))
    # Optional access control for /img (see routes.check_access):
    # API_KEY is sent as the X-API-Key header, SIGNING_KEY signs proxy URLs.
    app.config["API_KEY"] = os.getenv("API_KEY", "")
    app.config["SIGNING_KEY"] = os.getenv("SIGNING_KEY", "")
    # Optional comma-separated host allow-list, e.g. "cdn.example.com,*.img.net".
    app.config["ALLOWED_HOSTS"] = [
        host.strip().lower() for host in os.getenv("ALLOWED_HOSTS", "").split(",") if host.strip()
    ]
    app.config["ENABLE_CACHE"] = env_bool("ENABLE_CACHE", False)
    app.config["CACHE_DIR"] = os.getenv("CACHE_DIR", ".cache")
    app.config["CACHE_TTL"] = int(os.getenv("CACHE_TTL", "86400"))
    app.config["NEGATIVE_CACHE_TTL"] = int(os.getenv("NEGATIVE_CACHE_TTL", "60"))
    app.config["CACHE_MAX_BYTES"] = int(os.getenv("CACHE_MAX_BYTES", str(500 * 1024 * 1024)))

    # Only trust X-Forwarded-* headers when running behind a known number
    # of reverse proxies; otherwise clients could spoof their IP/host.
    trusted_proxies = int(os.getenv("TRUSTED_PROXIES", "0"))
    if trusted_proxies > 0:
        app.wsgi_app = ProxyFix(
            app.wsgi_app,
            x_for=trusted_proxies,
            x_proto=trusted_proxies,
            x_host=trusted_proxies,
        )

    app.extensions["image_cache"] = (
        ImageCache(
            app.config["CACHE_DIR"],
            ttl_seconds=app.config["CACHE_TTL"],
            max_bytes=app.config["CACHE_MAX_BYTES"],
            negative_ttl_seconds=app.config["NEGATIVE_CACHE_TTL"],
        )
        if app.config["ENABLE_CACHE"]
        else None
    )

    app.register_blueprint(bp)

    return app
