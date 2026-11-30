"""On-disk image cache.

Each entry is a single file named after the SHA-256 of the source URL:

    <one line of JSON metadata>\\n<raw image bytes>

Keeping metadata and body in the same file means an entry can be published
with one atomic ``os.replace``: readers either see the complete old entry,
the complete new entry, or nothing - never a half-written file.
"""

import hashlib
import json
import logging
import os
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Iterator, Optional

logger = logging.getLogger(__name__)

ENTRY_SUFFIX = ".img"
TMP_PREFIX = ".tmp-"
# Temp files older than this were left behind by a crashed worker.
STALE_TMP_SECONDS = 3600


@dataclass
class CacheEntry:
    path: Path
    content_type: str
    size: int
    body_offset: int
    created_at: float


class ImageCache:
    def __init__(self, cache_dir: str, ttl_seconds: int = 0, max_bytes: int = 0):
        """
        :param ttl_seconds: entries older than this are refetched (0 = never expire).
        :param max_bytes: total cache size limit; least recently used entries
            are evicted once it is exceeded (0 = unlimited).
        """
        self.cache_dir = Path(cache_dir)
        self.ttl_seconds = ttl_seconds
        self.max_bytes = max_bytes

    def _entry_path(self, url: str) -> Path:
        digest = hashlib.sha256(url.encode("utf-8")).hexdigest()
        # The URL's own extension is intentionally not reused: it is
        # attacker-controlled and must never influence the content type.
        return self.cache_dir / f"{digest}{ENTRY_SUFFIX}"

    def get(self, url: str) -> Optional[CacheEntry]:
        path = self._entry_path(url)
        try:
            with open(path, "rb") as f:
                meta = json.loads(f.readline())
                body_offset = f.tell()
        except FileNotFoundError:
            return None
        except (OSError, ValueError):
            logger.warning("Dropping unreadable cache entry %s", path)
            self._remove(path)
            return None

        if self.ttl_seconds and time.time() - meta["created_at"] > self.ttl_seconds:
            self._remove(path)
            return None

        # Bump mtime so size-based eviction behaves like an LRU.
        try:
            os.utime(path)
        except OSError:
            pass

        return CacheEntry(
            path=path,
            content_type=meta["content_type"],
            size=meta["size"],
            body_offset=body_offset,
            created_at=meta["created_at"],
        )

    def store(self, url: str, content_type: str, chunks: Iterable[bytes]) -> CacheEntry:
        """Write ``chunks`` to a temp file, then atomically publish it.

        If ``chunks`` raises (timeout, connection reset, size limit, ...),
        the temp file is removed and the previous entry, if any, is kept.
        """
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=TMP_PREFIX, dir=self.cache_dir)
        tmp_path = Path(tmp_name)

        try:
            with os.fdopen(fd, "wb") as f:
                # Reserve a fixed-width header so the real size can be
                # written in place once the body has been fully received.
                header_width = 512
                f.write(b" " * (header_width - 1) + b"\n")

                size = 0
                for chunk in chunks:
                    f.write(chunk)
                    size += len(chunk)

                meta = {
                    "url": url,
                    "content_type": content_type,
                    "size": size,
                    "created_at": time.time(),
                }
                header = json.dumps(meta).encode("utf-8")
                if len(header) >= header_width:
                    # Very long URLs: drop the informational field.
                    meta.pop("url")
                    header = json.dumps(meta).encode("utf-8")
                f.seek(0)
                f.write(header.ljust(header_width - 1) + b"\n")

            final_path = self._entry_path(url)
            try:
                os.replace(tmp_path, final_path)
            except PermissionError:
                # Windows refuses to replace a file another request is
                # currently reading. The existing entry is for the same URL,
                # so keep it and discard ours.
                existing = self.get(url)
                if existing is None:
                    raise
                self._remove(tmp_path)
                return existing
        except BaseException:
            self._remove(tmp_path)
            raise

        if self.max_bytes:
            self.evict(keep=final_path)

        return CacheEntry(
            path=final_path,
            content_type=content_type,
            size=size,
            body_offset=header_width,
            created_at=meta["created_at"],
        )

    def evict(self, keep: Optional[Path] = None) -> None:
        """Delete stale temp files and the least recently used entries
        until the cache fits in ``max_bytes``."""
        now = time.time()
        entries = []
        total = 0

        for path in self.cache_dir.iterdir():
            try:
                stat = path.stat()
            except OSError:
                continue

            if path.name.startswith(TMP_PREFIX):
                if now - stat.st_mtime > STALE_TMP_SECONDS:
                    self._remove(path)
                continue

            if path.suffix == ENTRY_SUFFIX:
                entries.append((stat.st_mtime, stat.st_size, path))
                total += stat.st_size

        entries.sort()
        for _, size, path in entries:
            if total <= self.max_bytes:
                break
            if path == keep:
                continue
            self._remove(path)
            total -= size

    @staticmethod
    def read_body(entry: CacheEntry, chunk_size: int = 64 * 1024) -> Iterator[bytes]:
        with open(entry.path, "rb") as f:
            f.seek(entry.body_offset)
            while True:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                yield chunk

    @staticmethod
    def _remove(path: Path) -> None:
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        except OSError:
            logger.warning("Could not remove cache file %s", path)
