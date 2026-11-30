import pytest

from app.image_sniff import peek, resolve_content_type, sniff_image_type


def avif_head(major=b"avif", compatible=(b"mif1",)):
    brands = b"".join(compatible)
    size = 16 + len(brands)
    return size.to_bytes(4, "big") + b"ftyp" + major + b"\x00\x00\x00\x00" + brands


@pytest.mark.parametrize(
    "head, expected",
    [
        (b"\x89PNG\r\n\x1a\n" + b"\x00" * 8, "image/png"),
        (b"\xff\xd8\xff\xe0", "image/jpeg"),
        (b"GIF89a", "image/gif"),
        (b"GIF87a", "image/gif"),
        (b"RIFF\x00\x00\x00\x00WEBPVP8 ", "image/webp"),
        (avif_head(), "image/avif"),
        (avif_head(major=b"mif1", compatible=(b"miaf", b"avif")), "image/avif"),
        (avif_head(major=b"heic", compatible=(b"mif1",)), None),
        (b"BM\x00\x00", "image/bmp"),
        (b"II*\x00", "image/tiff"),
        (b"MM\x00*", "image/tiff"),
        (b"\x00\x00\x01\x00", "image/x-icon"),
        (b"<svg xmlns=", None),
        (b"<html>", None),
        (b"", None),
    ],
)
def test_sniff_image_type(head, expected):
    assert sniff_image_type(head) == expected


def test_resolve_content_type():
    assert resolve_content_type("image/apng", "image/png") == "image/apng"
    assert resolve_content_type("image/vnd.microsoft.icon", "image/x-icon") == (
        "image/vnd.microsoft.icon"
    )
    assert resolve_content_type("image/png", "image/jpeg") == "image/jpeg"


def test_peek_keeps_the_whole_body():
    head, rest = peek([b"ab", b"cd", b"ef", b"gh"], size=3)
    assert head == b"abcd"
    assert b"".join(rest) == b"abcdefgh"


def test_peek_short_and_empty_bodies():
    head, rest = peek([b"x"], size=64)
    assert (head, b"".join(rest)) == (b"x", b"x")
    head, rest = peek([], size=64)
    assert (head, list(rest)) == (b"", [])
