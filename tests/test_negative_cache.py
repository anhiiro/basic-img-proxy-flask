from concurrent.futures import ThreadPoolExecutor

import pytest

from app.cache import ImageCache
from tests.conftest import UpstreamHandler

URL_PATH = "/counted-404"


@pytest.fixture(autouse=True)
def reset_hits():
    UpstreamHandler.hits.pop(URL_PATH, None)


def get_img(client, url):
    return client.get("/img", query_string={"url": url})


def test_failure_is_remembered(make_client, upstream, allow_loopback):
    client = make_client(ENABLE_CACHE="true", NEGATIVE_CACHE_TTL="60")
    first = get_img(client, f"{upstream}{URL_PATH}")
    second = get_img(client, f"{upstream}{URL_PATH}")

    assert first.status_code == second.status_code == 404
    assert first.json == second.json
    assert UpstreamHandler.hits[URL_PATH] == 1


def test_negative_cache_can_be_disabled(make_client, upstream, allow_loopback):
    client = make_client(ENABLE_CACHE="true", NEGATIVE_CACHE_TTL="0")
    get_img(client, f"{upstream}{URL_PATH}")
    get_img(client, f"{upstream}{URL_PATH}")
    assert UpstreamHandler.hits[URL_PATH] == 2


def test_failures_not_remembered_without_cache(make_client, upstream, allow_loopback):
    client = make_client(ENABLE_CACHE="false", NEGATIVE_CACHE_TTL="60")
    get_img(client, f"{upstream}{URL_PATH}")
    get_img(client, f"{upstream}{URL_PATH}")
    assert UpstreamHandler.hits[URL_PATH] == 2


def test_concurrent_requests_share_the_failure(make_client, upstream, allow_loopback):
    client = make_client(ENABLE_CACHE="true", NEGATIVE_CACHE_TTL="60")

    def fetch(_):
        return get_img(client.application.test_client(), f"{upstream}{URL_PATH}").status_code

    with ThreadPoolExecutor(max_workers=6) as pool:
        statuses = list(pool.map(fetch, range(6)))

    assert statuses == [404] * 6
    assert UpstreamHandler.hits[URL_PATH] == 1


def test_access_errors_are_not_remembered(make_client, tmp_path):
    client = make_client(ENABLE_CACHE="true", NEGATIVE_CACHE_TTL="60")
    assert get_img(client, "http://10.0.0.1/a.png").status_code == 403
    cache_dir = tmp_path / "cache"
    assert not cache_dir.exists() or not list(cache_dir.glob("*.err"))


def test_failure_record_expires(tmp_path, monkeypatch):
    import app.cache as cache_module

    cache = ImageCache(str(tmp_path), negative_ttl_seconds=30)
    cache.store_failure("u", 502, {"error": "Upstream request failed"})
    assert cache.get_failure("u") == (502, {"error": "Upstream request failed"})

    real_time = cache_module.time.time
    monkeypatch.setattr(cache_module.time, "time", lambda: real_time() + 31)
    assert cache.get_failure("u") is None
    assert not list(tmp_path.glob("*.err"))


def test_corrupt_failure_record_is_dropped(tmp_path):
    cache = ImageCache(str(tmp_path), negative_ttl_seconds=30)
    cache.store_failure("u", 404, {"error": "x"})
    next(tmp_path.glob("*.err")).write_text("{not json", encoding="utf-8")
    assert cache.get_failure("u") is None
    assert not list(tmp_path.glob("*.err"))


def test_eviction_drops_expired_failure_records(tmp_path):
    import os
    import time

    cache = ImageCache(str(tmp_path), max_bytes=10_000, negative_ttl_seconds=30)
    cache.store_failure("old", 404, {"error": "x"})
    old_record = next(tmp_path.glob("*.err"))
    past = time.time() - 60
    os.utime(old_record, (past, past))

    cache.evict()
    assert not old_record.exists()
