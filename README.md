# img-proxy-flask

A small Flask service that fetches a remote image and serves it from your own
origin, with an optional on-disk cache.

```
GET /img?url=https://example.com/photo.jpg
```

## Quick start

```bash
python -m venv .venv
.venv/bin/pip install -r requirements.txt   # Windows: .venv\Scripts\pip
cp .env.example .env
python run.py
```

Production: see [DEPLOY.md](DEPLOY.md) (Docker, reverse proxy, systemd).
Gunicorn alone (Linux; settings come from [gunicorn.conf.py](gunicorn.conf.py)):

```bash
gunicorn
```

The config uses threaded workers (`gthread`) because the proxy mostly waits
on upstream servers and clients. Tune with `WEB_CONCURRENCY` (processes,
default: CPU count) and `GUNICORN_THREADS` (threads per process, default 16).

## Endpoints

| Method     | Path      | Description                                         |
|------------|-----------|-----------------------------------------------------|
| GET        | `/`       | Usage info                                          |
| GET        | `/health` | Health check                                        |
| GET, HEAD  | `/img`    | Proxy an image. Query: `url`, optional `sig`, `exp` |

`HEAD /img` runs all checks against the upstream response headers but never
downloads the image. Cached images are sent with `Cache-Control` and `ETag`,
and `If-None-Match` is answered with `304 Not Modified`.

### Error responses

All errors are JSON: `{"error": "..."}`.

| Status | Meaning                                                            |
|--------|--------------------------------------------------------------------|
| 400    | Missing or malformed `url`                                         |
| 401    | Access control is enabled and no valid credentials were sent       |
| 403    | Bad/expired signature, private destination, or host not allowed    |
| 404    | Upstream returned 404                                              |
| 413    | Image is larger than `MAX_IMAGE_BYTES`                             |
| 415    | Upstream did not return a supported raster image                   |
| 502    | Upstream error, unresolvable host or too many redirects            |
| 504    | DNS, upstream or total download (`DOWNLOAD_DEADLINE`) timed out    |

## Access control

Both mechanisms are optional; with neither configured the service is open.

- **Signed URLs** (`SIGNING_KEY`), for links embedded in pages such as
  `<img src>`. Each link carries `sig = base64url(HMAC-SHA256(key, url + "\n" + exp))`,
  so the secret never appears in URLs or logs and a leaked link only grants
  access to that one image. Generate links with:

  ```bash
  SIGNING_KEY=... python -m app.signing https://example.com/a.png --ttl 3600
  # /img?url=https%3A%2F%2Fexample.com%2Fa.png&exp=...&sig=...
  ```

  Or from Python: `app.signing.build_signed_path(key, url, ttl=None)`.

- **API key** (`API_KEY`), for server-to-server calls, sent as the
  `X-API-Key` header. It is not accepted in the query string.

## Configuration

All settings are environment variables (a `.env` file is loaded automatically).

| Variable            | Default      | Description                                                       |
|---------------------|--------------|-------------------------------------------------------------------|
| `HOST`              | `127.0.0.1`  | Bind address (`run.py`; gunicorn defaults to `0.0.0.0`)           |
| `PORT`              | `8080`       | Port                                                              |
| `FLASK_DEBUG`       | `false`      | Werkzeug debugger. **Never enable on a reachable host.**          |
| `TRUSTED_PROXIES`   | `0`          | Number of reverse proxies whose `X-Forwarded-*` headers to trust  |
| `SIGNING_KEY`       | _(empty)_    | Secret for signed URLs (see above)                                |
| `API_KEY`           | _(empty)_    | Key required in the `X-API-Key` header                            |
| `ALLOWED_HOSTS`     | _(empty)_    | Comma-separated host allow-list, supports `*.example.com`         |
| `DNS_TIMEOUT`       | `5`          | Maximum time for one DNS lookup (seconds)                         |
| `PROXY_TIMEOUT`     | `20`         | Per connect/read socket timeout (seconds)                         |
| `DOWNLOAD_DEADLINE` | `60`         | Maximum total time to download one image (seconds)                |
| `MAX_IMAGE_BYTES`   | `10485760`   | Maximum image size (10 MB)                                        |
| `ENABLE_CACHE`      | `false`      | Enable the on-disk cache                                          |
| `CACHE_DIR`         | `.cache`     | Cache directory                                                   |
| `CACHE_TTL`         | `86400`      | Cache entry lifetime in seconds (`0` = never expire)              |
| `CACHE_MAX_BYTES`   | `524288000`  | Cache size limit, LRU eviction (`0` = unlimited)                  |
| `NEGATIVE_CACHE_TTL`| `60`         | Seconds to remember upstream failures (`0` = disabled)            |
| `WEB_CONCURRENCY`   | CPU count    | Gunicorn worker processes                                         |
| `GUNICORN_THREADS`  | `16`         | Threads per gunicorn worker                                       |

## How it works

- **SSRF protection**: only `http`/`https` URLs whose host resolves (within
  `DNS_TIMEOUT`) to public addresses are fetched. The address is checked
  against an explicit list of IANA special-purpose ranges, including IPv6
  forms that embed IPv4 (mapped, 6to4, NAT64) and Teredo. The validated IP is
  **pinned**: the connection goes to exactly that address, while TLS still
  verifies the original hostname, so DNS rebinding cannot redirect it. Each
  socket's peer address is re-checked at connect time. Redirects are followed
  manually (max 5) with every hop re-validated. Environment proxy settings
  are ignored.
- **Content restrictions**: only raster image types are served (SVG is
  rejected because it can carry scripts). The first bytes of every body are
  checked against known image signatures (PNG, JPEG, GIF, WebP, AVIF, BMP,
  TIFF, ICO): a body that is not a real image is rejected with 415, and when
  the upstream `Content-Type` is wrong the detected type is served instead.
  `HEAD` requests do not download the body, so they only check headers. Upstream error pages are never
  relayed. Responses carry `X-Content-Type-Options: nosniff` and a sandboxing
  `Content-Security-Policy`.
- **Upstream cache headers**: images marked `no-store`, `private` or
  `no-cache` (or already expired) are served but never stored. Otherwise an
  entry lives for the shorter of `CACHE_TTL` and the upstream lifetime
  (`s-maxage`, then `max-age`, then `Expires`), and clients get a matching
  `max-age`.
- **Cache**: each entry is one file (metadata + body) published atomically,
  streamed from the handle opened at lookup so it stays consistent even if
  evicted mid-response. Concurrent misses for the same URL are deduplicated
  with a lock file, which works across gunicorn processes. Size-based LRU
  eviction is throttled (after 2% of `CACHE_MAX_BYTES` written or 60 s), so
  the cache may briefly exceed the limit by about that margin.
- **Negative cache**: with the cache enabled, upstream failures (404, 413,
  415, 502, 504) are remembered for `NEGATIVE_CACHE_TTL` seconds, so a broken
  URL is not fetched again on every request. Concurrent requests waiting on
  the same URL get the remembered failure too.
- **Abuse**: without `SIGNING_KEY` / `API_KEY` / `ALLOWED_HOSTS` the service
  is an open proxy. For public deployments enable at least one of them and
  add rate limiting at the reverse proxy (e.g. nginx `limit_req`).

> The proxy sends browser-like `User-Agent` and `Referer` headers. Make sure
> you are allowed to re-serve images from the sites you proxy.

## Tests

```bash
pip install -r requirements-dev.txt
pytest
ruff check . && ruff format --check .   # lint, as run in CI
```

The suite runs a local fake upstream server and needs no network access.
Leaked sockets or files fail the run (see [pytest.ini](pytest.ini)). CI runs it
on Python 3.10 to 3.13, lints with ruff and boots gunicorn as a smoke test.
