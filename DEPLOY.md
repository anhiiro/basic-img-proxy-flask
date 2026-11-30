# Deploying img-proxy-flask

The app is served by gunicorn (settings in [gunicorn.conf.py](gunicorn.conf.py)).
In production it should sit behind a reverse proxy that terminates TLS and
applies rate limiting.

## Docker

The image runs gunicorn as an unprivileged user (uid 10001) and keeps the
cache in the `/data/cache` volume. The cache is enabled by default in the
image.

```bash
docker compose up -d --build
curl http://127.0.0.1:8080/health
```

[docker-compose.yml](docker-compose.yml) publishes the port on `127.0.0.1`
only and hardens the container:

- read-only filesystem, with a tmpfs on `/tmp`;
- `no-new-privileges` and all Linux capabilities dropped;
- a named volume `cache` for `/data/cache`.

Configuration comes from environment variables (see the table in the
[README](README.md#configuration)). Compose reads them from your shell or
from a `.env` file next to `docker-compose.yml`, for example:

```dotenv
SIGNING_KEY=change-me
WEB_CONCURRENCY=4
CACHE_MAX_BYTES=1073741824
```

Notes:

- Set `WEB_CONCURRENCY` explicitly. Inside a container `cpu_count()` reports
  the host's CPUs, not the container's limit.
- The image has a `HEALTHCHECK` on `/health`. `docker ps` shows the status.
- To run without compose, use the same hardening flags:

  ```bash
  docker build -t img-proxy-flask .
  docker run -d --name img-proxy -p 127.0.0.1:8080:8080 \
    --read-only --tmpfs /tmp --cap-drop ALL \
    --security-opt no-new-privileges:true \
    -v img-proxy-cache:/data/cache \
    -e SIGNING_KEY=change-me img-proxy-flask
  ```

CI builds the image and checks that it becomes healthy, runs as the
unprivileged user, can write only to the cache volume, and blocks SSRF.
