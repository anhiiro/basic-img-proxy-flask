import pytest

from tests.conftest import PNG_BODY


def get_img(client, url, **kwargs):
    return client.get("/img", query_string={"url": url, **kwargs.pop("query", {})}, **kwargs)


# --- basics ---------------------------------------------------------------


def test_health(make_client):
    assert make_client().get("/health").json == {"status": "healthy"}


def test_debug_is_off_by_default(make_client):
    assert make_client().application.debug is False


def test_missing_url(make_client):
    assert make_client().get("/img").status_code == 400


def test_proxies_png(make_client, upstream, allow_loopback):
    response = get_img(make_client(), f"{upstream}/png")
    assert response.status_code == 200
    assert response.headers["Content-Type"] == "image/png"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert "sandbox" in response.headers["Content-Security-Policy"]
    assert response.data == PNG_BODY


# --- SSRF -------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/a.png",
        "http://localhost/a.png",
        "http://10.0.0.1/a.png",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/a.png",
        "http://[::ffff:127.0.0.1]/a.png",
    ],
)
def test_blocks_private_destinations(make_client, url):
    response = get_img(make_client(), url)
    assert response.status_code == 403


@pytest.mark.parametrize("url", ["ftp://example.com/a.png", "not-a-url", "http:///a.png"])
def test_rejects_invalid_urls(make_client, url):
    assert get_img(make_client(), url).status_code == 400


def test_rejects_credentials_in_url(make_client):
    assert get_img(make_client(), "http://user:pass@example.com/a.png").status_code == 403


def test_redirect_to_private_address_is_blocked(make_client, upstream, allow_loopback):
    url = f"{upstream}/redirect?to=http://169.254.169.254/latest/meta-data/"
    assert get_img(make_client(), url).status_code == 403


def test_follows_safe_redirect(make_client, upstream, allow_loopback):
    url = f"{upstream}/redirect?to=/png"
    response = get_img(make_client(), url)
    assert response.status_code == 200
    assert response.data == PNG_BODY


def test_redirect_loop_is_bounded(make_client, upstream, allow_loopback):
    assert get_img(make_client(), f"{upstream}/loop").status_code == 502


def test_socket_guard_blocks_unvalidated_connection(upstream):
    """Simulates DNS rebinding: skip validate_url and connect directly."""
    import requests

    from app.url_guard import create_guarded_session, is_blocked_address_error

    with pytest.raises(requests.RequestException) as exc_info:
        create_guarded_session().get(f"{upstream}/png", timeout=5)
    assert is_blocked_address_error(exc_info.value)


# --- content checks -----------------------------------------------------------


@pytest.mark.parametrize("path", ["/svg", "/html"])
def test_rejects_non_raster_content(make_client, upstream, allow_loopback, path):
    assert get_img(make_client(), f"{upstream}{path}").status_code == 415


def test_does_not_relay_upstream_error_pages(make_client, upstream, allow_loopback):
    response = get_img(make_client(), f"{upstream}/404")
    assert response.status_code == 404
    assert response.is_json
    assert b"<h1>" not in response.data


# --- limits -----------------------------------------------------------------


def test_rejects_declared_oversized_image(make_client, upstream, allow_loopback):
    client = make_client(MAX_IMAGE_BYTES=100)
    assert get_img(client, f"{upstream}/png").status_code == 413


def test_size_limit_enforced_while_caching(make_client, upstream, allow_loopback, tmp_path):
    client = make_client(MAX_IMAGE_BYTES=1000, ENABLE_CACHE="true")
    assert get_img(client, f"{upstream}/big-no-length").status_code == 413
    assert not list((tmp_path / "cache").glob("*.img"))


def test_size_limit_truncates_stream(make_client, upstream, allow_loopback):
    client = make_client(MAX_IMAGE_BYTES=1000)
    response = get_img(client, f"{upstream}/big-no-length")
    assert len(response.data) <= 1000


def test_total_deadline(make_client, upstream, allow_loopback):
    client = make_client(DOWNLOAD_DEADLINE=0.5, ENABLE_CACHE="true")
    assert get_img(client, f"{upstream}/slow").status_code == 504


# --- access control ---------------------------------------------------------


def test_api_key_required_when_configured(make_client, upstream, allow_loopback):
    client = make_client(API_KEY="s3cret")
    url = f"{upstream}/png"
    assert get_img(client, url).status_code == 401
    assert get_img(client, url, headers={"X-API-Key": "wrong"}).status_code == 401
    assert get_img(client, url, headers={"X-API-Key": "s3cret"}).status_code == 200


def test_api_key_not_accepted_in_query(make_client, upstream, allow_loopback):
    """Secrets in query strings leak into access logs."""
    client = make_client(API_KEY="s3cret")
    assert get_img(client, f"{upstream}/png", query={"key": "s3cret"}).status_code == 401


def test_signed_url(make_client, upstream, allow_loopback):
    from app.signing import build_signed_path

    client = make_client(SIGNING_KEY="sign-me")
    url = f"{upstream}/png"

    assert client.get(build_signed_path("sign-me", url)).status_code == 200
    assert client.get(build_signed_path("sign-me", url, ttl=60)).status_code == 200
    assert get_img(client, url).status_code == 401
    assert client.get(build_signed_path("wrong-key", url)).status_code == 403
    # A signature is only valid for the URL it was made for.
    other = build_signed_path("sign-me", f"{upstream}/html").replace("%2Fhtml", "%2Fpng")
    assert client.get(other).status_code == 403


def test_signed_url_expiry(make_client, upstream, allow_loopback):
    from app.signing import compute_signature

    client = make_client(SIGNING_KEY="sign-me")
    url = f"{upstream}/png"
    sig = compute_signature("sign-me", url, 1)  # expired in 1970
    response = get_img(client, url, query={"sig": sig, "exp": "1"})
    assert response.status_code == 403
    assert response.json["error"] == "Signature expired"
    # Tampering with exp invalidates the signature.
    response = get_img(client, url, query={"sig": sig, "exp": "99999999999"})
    assert response.json["error"] == "Invalid signature"


def test_api_key_and_signing_can_coexist(make_client, upstream, allow_loopback):
    from app.signing import build_signed_path

    client = make_client(API_KEY="s3cret", SIGNING_KEY="sign-me")
    url = f"{upstream}/png"
    assert get_img(client, url, headers={"X-API-Key": "s3cret"}).status_code == 200
    assert client.get(build_signed_path("sign-me", url)).status_code == 200


def test_signing_cli(monkeypatch, capsys):
    from app import signing

    monkeypatch.setenv("SIGNING_KEY", "sign-me")
    assert signing.main(["https://example.com/a.png"]) == 0
    path = capsys.readouterr().out.strip()
    assert path.startswith("/img?url=https%3A%2F%2Fexample.com%2Fa.png&sig=")

    monkeypatch.delenv("SIGNING_KEY")
    assert signing.main(["https://example.com/a.png"]) == 1


def test_host_allow_list(make_client, upstream, allow_loopback):
    client = make_client(ALLOWED_HOSTS="127.0.0.1")
    assert get_img(client, f"{upstream}/png").status_code == 200
    assert get_img(client, "https://example.com/a.png").status_code == 403


def test_host_allow_list_applies_to_redirects(make_client, upstream, allow_loopback):
    client = make_client(ALLOWED_HOSTS="127.0.0.1")
    url = f"{upstream}/redirect?to=https://example.com/a.png"
    assert get_img(client, url).status_code == 403


def test_blocked_error_check_handles_string_reason():
    """ssl.SSLError exposes ``reason`` as a str; this used to crash with 500."""
    import ssl

    import requests

    from app.url_guard import is_blocked_address_error

    tls_error = ssl.SSLCertVerificationError(1, "certificate verify failed")
    tls_error.reason = "CERTIFICATE_VERIFY_FAILED"
    wrapped = requests.exceptions.SSLError(tls_error)
    assert is_blocked_address_error(wrapped) is False


# --- HEAD -------------------------------------------------------------------


def test_head_does_not_download_body(make_client, upstream, allow_loopback, monkeypatch):
    import app.proxy_service as proxy_service

    def fail(*args, **kwargs):
        raise AssertionError("body must not be streamed for HEAD")

    monkeypatch.setattr(proxy_service, "stream_body", fail)
    monkeypatch.setattr(proxy_service, "limited_chunks", fail)

    response = make_client().head("/img", query_string={"url": f"{upstream}/png"})
    assert response.status_code == 200
    assert response.headers["Content-Type"] == "image/png"
    assert response.headers["Content-Length"] == str(len(PNG_BODY))
    assert response.data == b""


def test_head_runs_content_checks(make_client, upstream, allow_loopback):
    client = make_client()
    assert client.head("/img", query_string={"url": f"{upstream}/svg"}).status_code == 415


def test_head_on_miss_does_not_populate_cache(make_client, upstream, allow_loopback, tmp_path):
    client = make_client(ENABLE_CACHE="true")
    client.head("/img", query_string={"url": f"{upstream}/png"})
    assert not (tmp_path / "cache").exists() or not list((tmp_path / "cache").glob("*.img"))


def test_head_served_from_cache(make_client, upstream, allow_loopback):
    client = make_client(ENABLE_CACHE="true")
    get_img(client, f"{upstream}/png")
    response = client.head("/img", query_string={"url": f"{upstream}/png"})
    assert response.status_code == 200
    assert response.headers["Content-Length"] == str(len(PNG_BODY))


def test_conditional_request_on_streamed_response(make_client, upstream, allow_loopback):
    """Upstream ETags are relayed when streaming; a matching If-None-Match
    must yield 304 (this used to raise KeyError and return 500)."""
    client = make_client()
    url = f"{upstream}/png-etag"
    assert get_img(client, url).headers["ETag"] == '"upstream-v1"'

    response = get_img(client, url, headers={"If-None-Match": '"upstream-v1"'})
    assert response.status_code == 304
    assert response.data == b""


# --- image signature --------------------------------------------------------


@pytest.mark.parametrize("enable_cache", ["false", "true"])
def test_rejects_body_that_is_not_an_image(make_client, upstream, allow_loopback, enable_cache):
    client = make_client(ENABLE_CACHE=enable_cache)
    response = get_img(client, f"{upstream}/html-as-png")
    assert response.status_code == 415
    assert b"<script>" not in response.data


@pytest.mark.parametrize("enable_cache", ["false", "true"])
def test_serves_detected_type_when_header_lies(make_client, upstream, allow_loopback, enable_cache):
    from tests.conftest import JPEG_BODY

    client = make_client(ENABLE_CACHE=enable_cache)
    response = get_img(client, f"{upstream}/jpeg-as-png")
    assert response.status_code == 200
    assert response.headers["Content-Type"] == "image/jpeg"
    assert response.data == JPEG_BODY


def test_keeps_compatible_declared_type(make_client, upstream, allow_loopback):
    response = get_img(make_client(), f"{upstream}/apng")
    assert response.headers["Content-Type"] == "image/apng"


def test_streamed_gzip_body_is_decoded(make_client, upstream, allow_loopback):
    response = get_img(make_client(), f"{upstream}/gzip")
    assert response.status_code == 200
    assert response.data == PNG_BODY
    assert "Content-Encoding" not in response.headers
