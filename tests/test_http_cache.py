import pytest

from app.http_cache import CachePolicy, parse_cache_control, upstream_cache_policy
from tests.conftest import PNG_BODY

NOW = 1_700_000_000.0  # 2023-11-14T22:13:20Z


def policy(**headers):
    return upstream_cache_policy({k.replace("_", "-"): v for k, v in headers.items()}, NOW)


def test_parse_cache_control():
    assert parse_cache_control('public, max-age=60, s-maxage="120", no-transform') == {
        "public": None,
        "max-age": "60",
        "s-maxage": "120",
        "no-transform": None,
    }


@pytest.mark.parametrize(
    "cache_control, expected",
    [
        ("no-store", CachePolicy(False)),
        ("private, max-age=600", CachePolicy(False)),
        ("no-cache", CachePolicy(False)),
        ("public, max-age=60", CachePolicy(True, 60)),
        ("max-age=60, s-maxage=300", CachePolicy(True, 300)),  # shared cache
        ("max-age=0", CachePolicy(False, 0)),
        ("max-age=abc", CachePolicy(False)),
        ("public", CachePolicy(True)),
    ],
)
def test_cache_control_policy(cache_control, expected):
    assert policy(Cache_Control=cache_control) == expected


def test_no_headers_means_cacheable_without_lifetime():
    assert policy() == CachePolicy(True)


def test_expires_relative_to_upstream_date():
    result = policy(
        Date="Tue, 14 Nov 2023 22:13:20 GMT",
        Expires="Tue, 14 Nov 2023 22:23:20 GMT",
    )
    assert result == CachePolicy(True, 600)


def test_expires_in_the_past_or_invalid():
    assert not policy(Expires="Thu, 01 Jan 1970 00:00:00 GMT").cacheable
    assert not policy(Expires="0").cacheable


def test_max_age_beats_expires():
    result = policy(Cache_Control="max-age=30", Expires="Thu, 01 Jan 1970 00:00:00 GMT")
    assert result == CachePolicy(True, 30)


def test_pragma_only_without_cache_control():
    assert not policy(Pragma="no-cache").cacheable
    assert policy(Pragma="no-cache", Cache_Control="max-age=60").cacheable


# --- integration --------------------------------------------------------------


def get_img(client, url):
    return client.get("/img", query_string={"url": url})


@pytest.mark.parametrize("path", ["/cc/no-store", "/cc/private", "/cc/no-cache", "/expired"])
def test_uncacheable_images_are_served_but_not_stored(
    make_client, upstream, allow_loopback, tmp_path, path
):
    client = make_client(ENABLE_CACHE="true")
    response = get_img(client, f"{upstream}{path}")
    assert response.status_code == 200
    assert response.data == PNG_BODY
    assert not (tmp_path / "cache").exists() or not list((tmp_path / "cache").glob("*.img"))


def test_upstream_max_age_caps_cache_lifetime(make_client, upstream, allow_loopback, tmp_path):
    client = make_client(ENABLE_CACHE="true", CACHE_TTL="3600")
    response = get_img(client, f"{upstream}/cc/max-age=60")
    assert response.status_code == 200
    assert len(list((tmp_path / "cache").glob("*.img"))) == 1
    max_age = int(response.headers["Cache-Control"].split("max-age=")[1])
    assert 50 <= max_age <= 60


def test_cache_ttl_caps_long_upstream_lifetime(make_client, upstream, allow_loopback):
    client = make_client(ENABLE_CACHE="true", CACHE_TTL="100")
    response = get_img(client, f"{upstream}/cc/max-age=86400")
    max_age = int(response.headers["Cache-Control"].split("max-age=")[1])
    assert 90 <= max_age <= 100


def test_entry_expires_with_upstream_lifetime(tmp_path, monkeypatch):
    import app.cache as cache_module
    from app.cache import ImageCache

    cache = ImageCache(str(tmp_path), ttl_seconds=3600)
    cache.store("u", "image/png", [b"data"], ttl=10).close()
    assert cache.get("u") is not None

    real_time = cache_module.time.time
    monkeypatch.setattr(cache_module.time, "time", lambda: real_time() + 11)
    assert cache.get("u") is None
