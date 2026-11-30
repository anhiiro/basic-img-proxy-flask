import os
import time

import pytest

from app.cache import ImageCache
from tests.conftest import PNG_BODY


def get_img(client, url):
    return client.get("/img", query_string={"url": url})


def test_cache_hit_serves_same_bytes(make_client, upstream, allow_loopback, tmp_path):
    client = make_client(ENABLE_CACHE="true")
    first = get_img(client, f"{upstream}/png")
    second = get_img(client, f"{upstream}/png")

    assert first.status_code == second.status_code == 200
    assert first.data == second.data == PNG_BODY
    assert second.headers["Content-Length"] == str(len(PNG_BODY))
    assert len(list((tmp_path / "cache").glob("*.img"))) == 1


def test_cache_content_type_ignores_url_extension(make_client, upstream, allow_loopback):
    client = make_client(ENABLE_CACHE="true")
    url = f"{upstream}/png-html-ext.html"
    get_img(client, url)
    cached = get_img(client, url)
    assert cached.headers["Content-Type"] == "image/png"


def test_cache_stores_decoded_body(make_client, upstream, allow_loopback):
    """A server that gzips anyway must not produce a corrupted cached image."""
    client = make_client(ENABLE_CACHE="true")
    get_img(client, f"{upstream}/gzip")
    cached = get_img(client, f"{upstream}/gzip")
    assert cached.data == PNG_BODY
    assert "Content-Encoding" not in cached.headers


def test_truncated_upstream_is_not_cached(make_client, upstream, allow_loopback, tmp_path):
    client = make_client(ENABLE_CACHE="true")
    assert get_img(client, f"{upstream}/truncated").status_code == 502
    # Only the short-lived failure record may exist, never an image entry.
    assert not list((tmp_path / "cache").glob("*.img"))


def test_failed_store_keeps_no_partial_file(tmp_path):
    cache = ImageCache(str(tmp_path))

    def broken_stream():
        yield b"partial"
        raise ConnectionError("reset")

    with pytest.raises(ConnectionError):
        cache.store("http://x/a.png", "image/png", broken_stream())

    assert list(tmp_path.iterdir()) == []
    assert cache.get("http://x/a.png") is None


def test_ttl_expiry(tmp_path):
    cache = ImageCache(str(tmp_path), ttl_seconds=1)
    cache.store("u", "image/png", [b"data"]).close()
    assert cache.get("u") is not None
    time.sleep(1.1)
    assert cache.get("u") is None


def test_lru_eviction(tmp_path):
    entry_size = 512 + 1000  # fixed header + body
    cache = ImageCache(str(tmp_path), max_bytes=entry_size * 3 + 100)

    for key in ("a", "b", "c"):
        cache.store(key, "image/png", [b"x" * 1000]).close()
        time.sleep(0.05)

    cache.get("a")  # mark "a" as recently used
    time.sleep(0.05)
    cache.store("d", "image/png", [b"x" * 1000]).close()

    # "b" is now the least recently used entry and must be the one evicted.
    survivors = {key for key in "abcd" if cache.get(key)}
    assert survivors == {"a", "c", "d"}


def test_stale_temp_files_are_cleaned(tmp_path):
    cache = ImageCache(str(tmp_path), max_bytes=10_000)
    stale = tmp_path / ".tmp-leftover"
    stale.write_bytes(b"junk")
    old = time.time() - 7200
    os.utime(stale, (old, old))

    cache.store("u", "image/png", [b"data"]).close()
    assert not stale.exists()


def test_body_matches_metadata_when_entry_is_replaced(tmp_path):
    """The handle opened at lookup must keep serving the original body even if
    another request replaces the entry before the body is streamed."""
    cache = ImageCache(str(tmp_path))
    cache.store("u", "image/png", [b"old-body"]).close()

    entry = cache.open_entry("u")
    # On POSIX this replaces the file; on Windows the replace is refused
    # because the file is open and the existing entry is kept. Either way the
    # open handle must still yield the original bytes.
    cache.store("u", "image/png", [b"a-much-longer-new-body"]).close()

    body = b"".join(cache.read_body(entry))
    assert body == b"old-body"
    assert entry.size == len(body)
    assert entry.file is None  # handle released after streaming


def test_get_does_not_leak_handles(tmp_path):
    cache = ImageCache(str(tmp_path))
    cache.store("u", "image/png", [b"data"]).close()
    assert cache.get("u").file is None


def test_cached_response_has_cache_headers(make_client, upstream, allow_loopback):
    client = make_client(ENABLE_CACHE="true", CACHE_TTL="3600")
    response = get_img(client, f"{upstream}/png")
    max_age = int(response.headers["Cache-Control"].split("max-age=")[1])
    assert response.headers["Cache-Control"].startswith("public")
    assert 3590 <= max_age <= 3600
    assert response.headers["ETag"]


def test_conditional_request_returns_304(make_client, upstream, allow_loopback):
    client = make_client(ENABLE_CACHE="true")
    etag = get_img(client, f"{upstream}/png").headers["ETag"]

    response = client.get(
        "/img", query_string={"url": f"{upstream}/png"}, headers={"If-None-Match": etag}
    )
    assert response.status_code == 304
    assert response.data == b""
    assert response.headers["ETag"] == etag

    stale = client.get(
        "/img", query_string={"url": f"{upstream}/png"}, headers={"If-None-Match": '"other"'}
    )
    assert stale.status_code == 200


def test_concurrent_misses_fetch_upstream_once(make_client, upstream, allow_loopback):
    from concurrent.futures import ThreadPoolExecutor

    from tests.conftest import UpstreamHandler

    client = make_client(ENABLE_CACHE="true")
    UpstreamHandler.hits.pop("/counted", None)

    def fetch(_):
        response = client.application.test_client().get(
            "/img", query_string={"url": f"{upstream}/counted"}
        )
        return response.status_code, response.data

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(fetch, range(8)))

    assert all(status == 200 and body == PNG_BODY for status, body in results)
    assert UpstreamHandler.hits["/counted"] == 1


def test_fill_lock_wait_timeout(tmp_path):
    cache = ImageCache(str(tmp_path))
    with cache.fill_lock("u", wait_seconds=1) as (acquired, waited):
        assert acquired and not waited
        started = time.monotonic()
        with cache.fill_lock("u", wait_seconds=0.2) as (acquired2, waited2):
            assert not acquired2 and waited2
        assert 0.15 < time.monotonic() - started < 1
    assert not list(tmp_path.glob("*.lock"))


def test_stale_lock_takeover_is_not_undone_by_old_owner(tmp_path):
    from contextlib import ExitStack

    cache = ImageCache(str(tmp_path))
    with ExitStack() as old_owner:
        acquired, _ = old_owner.enter_context(cache.fill_lock("u", wait_seconds=0))
        assert acquired

        # A second worker judges the lock stale and takes it over.
        with cache.fill_lock("u", wait_seconds=1, stale_seconds=0) as (acquired2, _):
            assert acquired2
            # The old owner finishing must not delete the new owner's lock.
            old_owner.close()
            assert len(list(tmp_path.glob("*.lock"))) == 1

    assert not list(tmp_path.glob("*.lock"))


def test_eviction_scans_are_throttled(tmp_path, monkeypatch):
    cache = ImageCache(str(tmp_path), max_bytes=1_000_000)
    scans = []
    monkeypatch.setattr(cache, "evict", lambda keep=None: scans.append(keep))

    # First store always scans; small writes afterwards do not.
    for i in range(10):
        cache.store(f"u{i}", "image/png", [b"x" * 100]).close()
    assert len(scans) == 1

    # Writing 2% of max_bytes triggers the next scan.
    cache.store("big", "image/png", [b"x" * 20_000]).close()
    assert len(scans) == 2

    # So does the time interval.
    import app.cache as cache_module

    monkeypatch.setattr(cache_module, "EVICT_INTERVAL_SECONDS", 0)
    cache.store("later", "image/png", [b"x"]).close()
    assert len(scans) == 3
