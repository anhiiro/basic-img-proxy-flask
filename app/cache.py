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
from typing import BinaryIO, Iterable, Iterator, Optional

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
    # Open handle positioned at the body, set by ``open_entry`` only.
    # Streaming from the handle opened at lookup time guarantees that the
    # body matches the metadata even if the file is evicted, expired or
    # replaced concurrently (POSIX keeps an unlinked open file readable).
    file: Optional[BinaryIO] = None

    @property
    def etag(self) -> str:
        # The file name identifies the URL and created_at the version, so a
        # refetched image always gets a new validator.
        return f"{self.path.stem[:16]}-{int(self.created_at * 1000):x}"

    def close(self) -> None:
        if self.file is not None:
            self.file.close()
            self.file = None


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
        """Return the entry's metadata only (no open file handle)."""
        entry = self.open_entry(url)
        if entry is not None:
            entry.close()
        return entry

    def open_entry(self, url: str) -> Optional[CacheEntry]:
        """Return the entry with an open handle; the caller must close it,
        typically by consuming ``read_body``."""
        path = self._entry_path(url)
        try:
            f = open(path, "rb")
        except FileNotFoundError:
            return None
        except OSError:
            logger.warning("Cannot open cache entry %s", path)
            return None

        try:
            meta = json.loads(f.readline())
            body_offset = f.tell()
            content_type = meta["content_type"]
            size = meta["size"]
            created_at = meta["created_at"]
        except (OSError, ValueError, KeyError):
            f.close()
            logger.warning("Dropping unreadable cache entry %s", path)
            self._remove(path)
            return None

        if self.ttl_seconds and time.time() - created_at > self.ttl_seconds:
            f.close()
            self._remove(path)
            return None

        # Bump mtime so size-based eviction behaves like an LRU.
        try:
            os.utime(path)
        except OSError:
            pass

        return CacheEntry(
            path=path,
            content_type=content_type,
            size=size,
            body_offset=body_offset,
            created_at=created_at,
            file=f,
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
                existing = self.open_entry(url)
                if existing is None:
                    raise
                self._remove(tmp_path)
                return existing
        except BaseException:
            self._remove(tmp_path)
            raise

        if self.max_bytes:
            self.evict(keep=final_path)

        entry = self.open_entry(url)
        if entry is None:
            raise OSError(f"Cache entry vanished right after being written: {final_path}")
        return entry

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
        """Stream the body from the handle opened at lookup, then close it."""
        try:
            f = entry.file
            if f is None:
                raise ValueError("Entry has no open file; use open_entry()")
            f.seek(entry.body_offset)
            while True:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                yield chunk
        finally:
            entry.close()

    @staticmethod
    def _remove(path: Path) -> None:
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        except OSError:
            logger.warning("Could not remove cache file %s", path)
