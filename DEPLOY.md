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

## nginx reverse proxy

[deploy/nginx/](deploy/nginx/) contains:

| File | Purpose |
|---|---|
| `img-proxy.conf` | Production template: HTTP→HTTPS redirect, TLS, HTTP/2, rate limiting |
| `img-proxy-proxy.conf` | Shared proxy settings (timeouts, headers, limits), included by both configs |
| `compose.conf` | Plain-HTTP config used by `docker compose --profile nginx` |
| `enable-cache.py` | Prints `img-proxy.conf` with the optional nginx cache enabled (used by CI) |

Install on a host running nginx:

```bash
sudo cp deploy/nginx/img-proxy-proxy.conf /etc/nginx/snippets/
sudo cp deploy/nginx/img-proxy.conf /etc/nginx/conf.d/img-proxy.conf
# edit server_name and the certificate paths, then
sudo nginx -t && sudo systemctl reload nginx
```

Run the app with `TRUSTED_PROXIES=1` so it trusts nginx's `X-Forwarded-*`
headers (and nothing else).

What the config does:

- **Timeouts:** `proxy_read_timeout` is 100 s, above `DNS_TIMEOUT +
  DOWNLOAD_DEADLINE` (65 s by default). Raise it if you raise those settings,
  or nginx answers slow downloads with 504.
- **Rate limiting:** 20 requests/s per client IP with a burst of 40, and 20
  concurrent connections per IP. Excess requests get `429`.
- **Methods:** only `GET` (and `HEAD`) reach the app; anything else gets 403.

### With docker compose

```bash
TRUSTED_PROXIES=1 docker compose --profile nginx up -d --build
curl http://127.0.0.1/health
```

nginx listens on port 80 (`NGINX_PORT` to change it) and forwards to the app
container. It speaks plain HTTP: terminate TLS in front of it (load balancer,
CDN) or adapt `img-proxy.conf`.

### nginx cache (optional)

The app already caches on disk. nginx can add a second, in-memory-indexed
layer in front of it. Uncomment the `proxy_cache_path` line and the
`proxy_cache*` block in `img-proxy.conf`. It honors the `Cache-Control` and
`ETag` headers the app sends.

The block includes `proxy_cache_convert_head off` and keys the cache on the
request method. Without that, nginx turns `HEAD` into `GET` when caching, and
the app would download the full image for every `HEAD` request.

CI checks both variants of the template with `nginx -t` and runs the compose
stack with nginx: health, SSRF blocking, method restriction and rate limiting
(a burst of 120 requests must produce some `429`).

## systemd (without Docker)

Run gunicorn directly on the host, behind the nginx config above.
[deploy/systemd/img-proxy.service](deploy/systemd/img-proxy.service) expects
the app in `/opt/img-proxy-flask` and its settings in
`/etc/img-proxy/img-proxy.env`.

```bash
# 1. Service user and code
sudo useradd --system --no-create-home --shell /usr/sbin/nologin img-proxy
sudo mkdir -p /opt/img-proxy-flask
sudo cp -r app gunicorn.conf.py requirements.txt /opt/img-proxy-flask/
sudo python3 -m venv /opt/img-proxy-flask/.venv
sudo /opt/img-proxy-flask/.venv/bin/pip install -r /opt/img-proxy-flask/requirements.txt

# 2. Settings (may contain secrets, so readable by the service group only)
sudo install -d -m 0750 -g img-proxy /etc/img-proxy
sudo install -m 0640 -g img-proxy deploy/systemd/img-proxy.env.example /etc/img-proxy/img-proxy.env
sudoedit /etc/img-proxy/img-proxy.env      # set SIGNING_KEY etc.

# 3. Unit
sudo cp deploy/systemd/img-proxy.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now img-proxy
curl http://127.0.0.1:8080/health
```

Operations:

- `sudo systemctl reload img-proxy` reloads gunicorn gracefully (`SIGHUP`),
  for example after updating the code in `/opt/img-proxy-flask`.
- `journalctl -u img-proxy -f` shows the access and error logs.
- The cache lives in `/var/cache/img-proxy`. systemd creates it
  (`CacheDirectory=`), owned by the service user.

The unit is hardened. It drops all capabilities, uses
`ProtectSystem=strict` (only the cache and runtime directories are writable),
has a private `/tmp` and a system-call filter, among other settings. Check
the result with `systemd-analyze security img-proxy`. Commented
`IPAddressAllow`/`IPAddressDeny` lines add a kernel-level SSRF fence: enable
them only if nginx reaches gunicorn through localhost.

CI installs the app exactly like this on an Ubuntu runner. It starts and
reloads the unit and checks health, SSRF blocking, and that the service runs
as `img-proxy`.
