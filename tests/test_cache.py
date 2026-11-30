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
    assert not list((tmp_path / "cache").iterdir())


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
    cache.store("u", "image/png", [b"data"])
    assert cache.get("u") is not None
    time.sleep(1.1)
    assert cache.get("u") is None


def test_lru_eviction(tmp_path):
    entry_size = 512 + 1000  # fixed header + body
    cache = ImageCache(str(tmp_path), max_bytes=entry_size * 3 + 100)

    for key in ("a", "b", "c"):
        cache.store(key, "image/png", [b"x" * 1000])
        time.sleep(0.05)

    cache.get("a")  # mark "a" as recently used
    time.sleep(0.05)
    cache.store("d", "image/png", [b"x" * 1000])

    # "b" is now the least recently used entry and must be the one evicted.
    survivors = {key for key in "abcd" if cache.get(key)}
    assert survivors == {"a", "c", "d"}


def test_stale_temp_files_are_cleaned(tmp_path):
    cache = ImageCache(str(tmp_path), max_bytes=10_000)
    stale = tmp_path / ".tmp-leftover"
    stale.write_bytes(b"junk")
    old = time.time() - 7200
    os.utime(stale, (old, old))

    cache.store("u", "image/png", [b"data"])
    assert not stale.exists()
