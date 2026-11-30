# syntax=docker/dockerfile:1

# --- build stage: install dependencies into a self-contained virtualenv ----
FROM python:3.12-slim AS build

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN python -m venv /opt/venv
COPY requirements.txt /tmp/requirements.txt
RUN /opt/venv/bin/pip install -r /tmp/requirements.txt


# --- runtime stage --------------------------------------------------------
FROM python:3.12-slim

# WEB_CONCURRENCY is set explicitly because cpu_count() inside a container
# reports the host's CPUs, not the container's limit.
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOST=0.0.0.0 \
    PORT=8080 \
    ENABLE_CACHE=true \
    CACHE_DIR=/data/cache \
    WEB_CONCURRENCY=2

# Unprivileged user; only the cache volume is writable by it.
RUN useradd --system --uid 10001 --no-create-home --home-dir /nonexistent \
        --shell /usr/sbin/nologin app \
    && mkdir -p /data/cache \
    && chown app:app /data/cache

COPY --from=build /opt/venv /opt/venv
WORKDIR /srv/img-proxy
COPY app ./app
COPY gunicorn.conf.py ./

USER app
VOLUME ["/data/cache"]
EXPOSE 8080

# The slim image has no curl, so the health check uses Python.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/health' % os.environ.get('PORT', '8080'), timeout=4)"]

# Keep gunicorn's runtime files off the (possibly read-only) image filesystem:
# the control socket goes to /tmp (a tmpfs in docker-compose.yml) and worker
# heartbeat files to /dev/shm.
CMD ["gunicorn", "--control-socket", "/tmp/gunicorn.ctl", "--worker-tmp-dir", "/dev/shm"]
