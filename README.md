# basic-img-proxy-flask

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

Production:

```bash
gunicorn -w 4 -b 0.0.0.0:8080 "app:create_app()"
```

## Endpoints

| Method | Path      | Description                                   |
|--------|-----------|-----------------------------------------------|
| GET    | `/`       | Usage info                                    |
| GET    | `/health` | Health check                                  |
| GET    | `/img`    | Proxy an image. Query: `url`, optional `key`  |

### Error responses

All errors are JSON: `{"error": "..."}`.

| Status | Meaning                                                        |
|--------|----------------------------------------------------------------|
| 400    | Missing or malformed `url`                                     |
| 401    | `API_KEY` is set and the key is missing or wrong               |
| 403    | Destination is a private address or not in `ALLOWED_HOSTS`     |
| 404    | Upstream returned 404                                          |
| 413    | Image is larger than `MAX_IMAGE_BYTES`                         |
| 415    | Upstream did not return a supported raster image               |
| 502    | Upstream error, unresolvable host or too many redirects        |
| 504    | Upstream timed out or exceeded `DOWNLOAD_DEADLINE`             |

## Configuration

All settings are environment variables (a `.env` file is loaded automatically).

| Variable            | Default      | Description                                                       |
|---------------------|--------------|-------------------------------------------------------------------|
| `HOST`              | `127.0.0.1`  | Bind address for `run.py`                                         |
| `PORT`              | `8080`       | Port for `run.py`                                                 |
| `FLASK_DEBUG`       | `false`      | Werkzeug debugger. **Never enable on a reachable host.**          |
| `TRUSTED_PROXIES`   | `0`          | Number of reverse proxies whose `X-Forwarded-*` headers to trust  |
| `API_KEY`           | _(empty)_    | If set, `/img` requires `X-API-Key` header or `key` query param   |
| `ALLOWED_HOSTS`     | _(empty)_    | Comma-separated host allow-list, supports `*.example.com`         |
| `PROXY_TIMEOUT`     | `20`         | Per connect/read socket timeout (seconds)                         |
| `DOWNLOAD_DEADLINE` | `60`         | Maximum total time to download one image (seconds)                |
| `MAX_IMAGE_BYTES`   | `10485760`   | Maximum image size (10 MB)                                        |
| `ENABLE_CACHE`      | `false`      | Enable the on-disk cache                                          |
| `CACHE_DIR`         | `.cache`     | Cache directory                                                   |
| `CACHE_TTL`         | `86400`      | Cache entry lifetime in seconds (`0` = never expire)              |
| `CACHE_MAX_BYTES`   | `524288000`  | Cache size limit, LRU eviction (`0` = unlimited)                  |

## Security model

- **SSRF protection**: only `http`/`https` URLs whose host resolves to public
  addresses are fetched. Redirects are followed manually (max 5) and every hop
  is re-validated. The real peer address of each socket is checked again at
  connect time, which also defeats DNS rebinding. Environment proxy settings
  are ignored.
- **Content restrictions**: only raster image types are served (SVG is
  rejected because it can carry scripts). Upstream error pages are never
  relayed. Responses carry `X-Content-Type-Options: nosniff` and a sandboxing
  `Content-Security-Policy`.
- **Resource limits**: size limit, total download deadline and a bounded cache.
- **Abuse**: without `API_KEY` / `ALLOWED_HOSTS` the service is an open proxy.
  For public deployments set at least one of them and add rate limiting at the
  reverse proxy (e.g. nginx `limit_req`).

> The proxy sends browser-like `User-Agent` and `Referer` headers. Make sure
> you are allowed to re-serve images from the sites you proxy.

## Tests

```bash
pip install -r requirements-dev.txt
pytest
```

The test suite runs a local fake upstream server and needs no network access.
