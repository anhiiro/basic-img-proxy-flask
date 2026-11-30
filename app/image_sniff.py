"""Identify raster image formats from their leading bytes ("magic bytes").

The upstream ``Content-Type`` header is attacker-controlled; checking the
actual bytes ensures that only real images are served, whatever the header
claims.
"""

import itertools

# Enough to cover every signature below, including the AVIF ``ftyp`` box.
SNIFF_BYTES = 64

# Declared types accepted for each detected type (aliases of the same format).
COMPATIBLE_TYPES = {
    "image/png": {"image/png", "image/apng"},
    "image/x-icon": {"image/x-icon", "image/vnd.microsoft.icon"},
}


def sniff_image_type(head: bytes) -> str | None:
    """Return the MIME type of the image starting with ``head``, or None."""
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if head.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if head.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "image/webp"
    if head[4:8] == b"ftyp" and _is_avif_ftyp(head):
        return "image/avif"
    if head.startswith(b"BM"):
        return "image/bmp"
    if head.startswith((b"II*\x00", b"MM\x00*")):
        return "image/tiff"
    if head.startswith(b"\x00\x00\x01\x00"):
        return "image/x-icon"
    return None


def _is_avif_ftyp(head: bytes) -> bool:
    # ISO-BMFF ftyp box: size (4) "ftyp" (4) major brand (4) minor version
    # (4) then compatible brands (4 each) up to the box size.
    box_size = int.from_bytes(head[0:4], "big")
    end = min(box_size, len(head))
    brands = [head[8:12]] + [head[i : i + 4] for i in range(16, end - 3, 4)]
    return any(brand in (b"avif", b"avis") for brand in brands)


def resolve_content_type(declared: str, detected: str) -> str:
    """Keep the declared type when it is an alias of the detected format
    (e.g. image/apng for a PNG file); otherwise trust the bytes."""
    if declared in COMPATIBLE_TYPES.get(detected, {detected}):
        return declared
    return detected


def peek(chunks, size: int = SNIFF_BYTES):
    """Read at least ``size`` bytes from an iterator of chunks.

    Returns ``(head, chunks)`` where the new ``chunks`` iterator still yields
    the complete body, starting with the bytes that were peeked.
    """
    iterator = iter(chunks)
    head = b""
    for chunk in iterator:
        head += chunk
        if len(head) >= size:
            break
    return head, itertools.chain([head] if head else [], iterator)
