"""Gunicorn settings for production: ``gunicorn`` (no arguments needed).

The proxy spends almost all of its time waiting on upstream servers and
slow clients, so threaded workers (gthread) are used: with the default sync
worker every in-flight download would block a whole process.
"""

import multiprocessing
import os

from dotenv import load_dotenv

load_dotenv()


def env(name: str, default: str) -> str:
    """Like os.getenv, but treat an empty value (``NAME=``) as unset."""
    return os.getenv(name) or default


wsgi_app = "app:create_app()"

# Gunicorn is meant to sit behind a reverse proxy or in a container, so it
# listens on all interfaces unless HOST says otherwise.
bind = f"{env('HOST', '0.0.0.0')}:{env('PORT', '8080')}"  # noqa: S104

worker_class = "gthread"
workers = int(env("WEB_CONCURRENCY", str(multiprocessing.cpu_count())))
threads = int(env("GUNICORN_THREADS", "16"))

# A request may legitimately take up to DNS_TIMEOUT + DOWNLOAD_DEADLINE, so
# the worker timeout must be larger or long downloads get killed mid-way.
timeout = int(float(env("DOWNLOAD_DEADLINE", "60")) + float(env("DNS_TIMEOUT", "5")) + 30)
graceful_timeout = 30
keepalive = 5

# Restart workers periodically to bound the impact of any slow leak.
max_requests = 2000
max_requests_jitter = 200

accesslog = "-"
errorlog = "-"
