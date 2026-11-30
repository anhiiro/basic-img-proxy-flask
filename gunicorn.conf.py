"""Gunicorn settings for production: ``gunicorn`` (no arguments needed).

The proxy spends almost all of its time waiting on upstream servers and
slow clients, so threaded workers (gthread) are used: with the default sync
worker every in-flight download would block a whole process.
"""

import multiprocessing
import os

from dotenv import load_dotenv

load_dotenv()

wsgi_app = "app:create_app()"

bind = f"{os.getenv('HOST', '0.0.0.0')}:{os.getenv('PORT', '8080')}"

worker_class = "gthread"
workers = int(os.getenv("WEB_CONCURRENCY", str(multiprocessing.cpu_count())))
threads = int(os.getenv("GUNICORN_THREADS", "16"))

# A request may legitimately take up to DNS_TIMEOUT + DOWNLOAD_DEADLINE, so
# the worker timeout must be larger or long downloads get killed mid-way.
timeout = int(float(os.getenv("DOWNLOAD_DEADLINE", "60")) + float(os.getenv("DNS_TIMEOUT", "5")) + 30)
graceful_timeout = 30
keepalive = 5

# Restart workers periodically to bound the impact of any slow leak.
max_requests = 2000
max_requests_jitter = 200

accesslog = "-"
errorlog = "-"
