"""Signed proxy URLs (the approach used by Camo / imgproxy / thumbor).

Instead of putting a shared secret in the query string, where it ends up in
access logs, browser history and Referer headers, each proxy URL carries an
HMAC of the target URL. A leaked link only grants access to that one image
(until ``exp``, when given), and the secret itself never leaves the server.

    sig = base64url(HMAC-SHA256(SIGNING_KEY, url + "\\n" + exp))

Generate a link from the command line:

    SIGNING_KEY=... python -m app.signing https://example.com/a.png --ttl 3600
"""

import argparse
import base64
import hashlib
import hmac
import os
import sys
import time
from typing import Optional
from urllib.parse import urlencode


class SignatureError(Exception):
    pass


def _message(url: str, exp: Optional[int]) -> bytes:
    return f"{url}\n{exp if exp is not None else ''}".encode("utf-8")


def compute_signature(key: str, url: str, exp: Optional[int] = None) -> str:
    digest = hmac.new(key.encode("utf-8"), _message(url, exp), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def verify_signature(
    key: str, url: str, sig: str, exp: Optional[str] = None, now: Optional[float] = None
) -> None:
    """Raise SignatureError unless ``sig`` is valid and not expired."""
    exp_value = None
    if exp:
        if not exp.isdigit():
            raise SignatureError("Invalid exp")
        exp_value = int(exp)

    expected = compute_signature(key, url, exp_value)
    # Constant-time comparison to avoid leaking the signature through timing.
    if not hmac.compare_digest(sig.encode("utf-8"), expected.encode("utf-8")):
        raise SignatureError("Invalid signature")

    if exp_value is not None and (now or time.time()) > exp_value:
        raise SignatureError("Signature expired")


def build_signed_path(key: str, url: str, ttl: Optional[int] = None) -> str:
    # The proxy strips surrounding whitespace before verifying.
    url = url.strip()
    params = {"url": url}
    exp = int(time.time()) + ttl if ttl else None
    if exp is not None:
        params["exp"] = str(exp)
    params["sig"] = compute_signature(key, url, exp)
    return "/img?" + urlencode(params)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Print a signed /img path.")
    parser.add_argument("url", help="Image URL to proxy")
    parser.add_argument("--ttl", type=int, default=None, help="Link lifetime in seconds")
    args = parser.parse_args(argv)

    key = os.getenv("SIGNING_KEY")
    if not key:
        print("SIGNING_KEY is not set", file=sys.stderr)
        return 1

    print(build_signed_path(key, args.url, args.ttl))
    return 0


if __name__ == "__main__":
    sys.exit(main())
