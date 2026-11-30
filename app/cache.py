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
import threading
import time
import uuid
from collections.abc import Iterable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

logger = logging.getLogger(__name__)

ENTRY_SUFFIX = ".img"
LOCK_SUFFIX = ".lock"
FAILURE_SUFFIX = ".err"
LOCK_POLL_SECONDS = 0.05
EVICT_WRITE_FRACTION = 0.02
EVICT_INTERVAL_SECONDS = 60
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
    # Absolute expiry time (epoch seconds), or None when the entry never
    # expires. It is the earliest of CACHE_TTL and the upstream lifetime.
    expires_at: float | None = None
    # Open handle positioned at the body, set by ``open_entry`` only.
    # Streaming from the handle opened at lookup time guarantees that the
    # body matches the metadata even if the file is evicted, expired or
    # replaced concurrently (POSIX keeps an unlinked open file readable).
    file: BinaryIO | None = None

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
    def __init__(
        self,
        cache_dir: str,
        ttl_seconds: int = 0,
        max_bytes: int = 0,
        negative_ttl_seconds: int = 0,
    ):
        """
        :param ttl_seconds: entries older than this are refetched (0 = never expire).
        :param max_bytes: total cache size limit; least recently used entries
            are evicted once it is exceeded (0 = unlimited).
        :param negative_ttl_seconds: how long an upstream failure is remembered
            so that a broken URL does not hit the upstream on every request
            (0 = disabled).
        """
        self.cache_dir = Path(cache_dir)
        self.ttl_seconds = ttl_seconds
        self.max_bytes = max_bytes
        self.negative_ttl_seconds = negative_ttl_seconds

        # Eviction scans the whole directory, so it is throttled: a scan runs
        # only after EVICT_WRITE_FRACTION of max_bytes has been written by
        # this process, or EVICT_INTERVAL_SECONDS have passed. The cache may
        # therefore briefly exceed max_bytes by roughly that margin.
        self._scan_lock = threading.Lock()
        self._bytes_since_scan = 0
        self._last_scan = float("-inf")

    def _entry_path(self, url: str) -> Path:
        digest = hashlib.sha256(url.encode("utf-8")).hexdigest()
        # The URL's own extension is intentionally not reused: it is
        # attacker-controlled and must never influence the content type.
        return self.cache_dir / f"{digest}{ENTRY_SUFFIX}"

    # --- negative cache ---------------------------------------------------

    def store_failure(self, url: str, status_code: int, error: dict) -> None:
        """Remember an upstream failure for ``negative_ttl_seconds``.

        Stored as a small JSON file next to the entry and published with an
        atomic replace, so every worker process sees it.
        """
        if not self.negative_ttl_seconds:
            return
        record = {
            "status_code": status_code,
            "error": error,
            "expires_at": time.time() + self.negative_ttl_seconds,
        }
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=TMP_PREFIX, dir=self.cache_dir)
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(record, f)
            os.replace(tmp_path, self._failure_path(url))
        except OSError:
            # Best effort: failing to remember a failure must not fail the
            # request (e.g. Windows refusing to replace a file being read).
            self._remove(tmp_path)
            logger.warning("Could not store negative cache entry for %s", url)

    def get_failure(self, url: str) -> tuple[int, dict] | None:
        """Return ``(status_code, error)`` for a remembered failure, if fresh."""
        if not self.negative_ttl_seconds:
            return None
        path = self._failure_path(url)
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
            status_code, error = int(record["status_code"]), record["error"]
            expires_at = float(record["expires_at"])
        except FileNotFoundError:
            return None
        except (OSError, ValueError, KeyError, TypeError):
            self._remove(path)
            return None
        if time.time() > expires_at:
            self._remove(path)
            return None
        return status_code, error

    def clear_failure(self, url: str) -> None:
        self._remove(self._failure_path(url))

    def _failure_path(self, url: str) -> Path:
        return self._entry_path(url).with_suffix(FAILURE_SUFFIX)

    @contextmanager
    def fill_lock(self, url: str, wait_seconds: float, stale_seconds: float = 300):
        """Single-flight guard for filling one cache entry.

        Only the holder downloads the URL; concurrent requests for the same
        URL wait and then read the entry it stored instead of hitting the
        upstream again. The lock is a file created with O_EXCL, so it works
        across processes (e.g. several gunicorn workers) on POSIX and
        Windows alike.

        Yields ``(acquired, waited)``. If the lock cannot be taken within
        ``wait_seconds`` the caller proceeds without it (``acquired`` is
        False), trading deduplication for availability. A lock older than
        ``stale_seconds`` is assumed to belong to a crashed worker.
        """
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        lock_path = self._entry_path(url).with_suffix(LOCK_SUFFIX)
        # Unique owner token: a worker whose lock was taken over as stale
        # must not delete the new owner's lock when it finally finishes.
        token = f"{os.getpid()}-{uuid.uuid4().hex}".encode("ascii")
        give_up_at = time.monotonic() + wait_seconds
        waited = False
        acquired = False

        while True:
            try:
                fd = os.open(lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            except OSError:
                # FileExistsError, or Windows "access denied" while the lock
                # file is being deleted by another worker.
                pass
            else:
                # Close right away: the lock is the file's existence, and an
                # open handle would stop Windows from deleting a stale lock.
                with os.fdopen(fd, "wb") as f:
                    f.write(token)
                acquired = True
                break

            if self._is_stale(lock_path, stale_seconds):
                logger.warning("Removing stale cache lock %s", lock_path)
                self._remove(lock_path)
                if not lock_path.exists():
                    continue

            if time.monotonic() >= give_up_at:
                break
            waited = True
            time.sleep(LOCK_POLL_SECONDS)

        try:
            yield acquired, waited
        finally:
            if acquired:
                self._release_lock(lock_path, token)

    @staticmethod
    def _is_stale(lock_path: Path, stale_seconds: float) -> bool:
        try:
            return time.time() - lock_path.stat().st_mtime > stale_seconds
        except OSError:
            return False

    def _release_lock(self, lock_path: Path, token: bytes) -> None:
        try:
            if lock_path.read_bytes() != token:
                return  # taken over by another worker after being judged stale
        except OSError:
            return
        self._remove(lock_path)

    def get(self, url: str) -> CacheEntry | None:
        """Return the entry's metadata only (no open file handle)."""
        entry = self.open_entry(url)
        if entry is not None:
            entry.close()
        return entry

    def open_entry(self, url: str) -> CacheEntry | None:
        """Return the entry with an open handle; the caller must close it,
        typically by consuming ``read_body``."""
        path = self._entry_path(url)
        try:
            # Not a context manager: the open handle is handed to the caller.
            f = open(path, "rb")  # noqa: SIM115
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
            expires_at = meta.get("expires_at")
        except (OSError, ValueError, KeyError):
            f.close()
            logger.warning("Dropping unreadable cache entry %s", path)
            self._remove(path)
            return None

        now = time.time()
        # The CACHE_TTL check also covers entries written before a lower
        # TTL was configured.
        expired = (self.ttl_seconds and now - created_at > self.ttl_seconds) or (
            expires_at is not None and now > expires_at
        )
        if expired:
            f.close()
            self._remove(path)
            return None

        # Bump mtime so size-based eviction behaves like an LRU.
        with suppress(OSError):
            os.utime(path)

        return CacheEntry(
            path=path,
            content_type=content_type,
            size=size,
            body_offset=body_offset,
            created_at=created_at,
            expires_at=expires_at,
            file=f,
        )

    def store(
        self,
        url: str,
        content_type: str,
        chunks: Iterable[bytes],
        ttl: float | None = None,
    ) -> CacheEntry:
        """Write ``chunks`` to a temp file, then atomically publish it.

        :param ttl: freshness lifetime announced by the upstream, in seconds.
            The entry expires at the earliest of this and ``ttl_seconds``.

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

                created_at = time.time()
                lifetimes = [t for t in (self.ttl_seconds or None, ttl) if t is not None]
                meta = {
                    "url": url,
                    "content_type": content_type,
                    "size": size,
                    "created_at": created_at,
                    "expires_at": created_at + min(lifetimes) if lifetimes else None,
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
            self._maybe_evict(size, keep=final_path)

        entry = self.open_entry(url)
        if entry is None:
            raise OSError(f"Cache entry vanished right after being written: {final_path}")
        return entry

    def _maybe_evict(self, written: int, keep: Path | None = None) -> None:
        self._bytes_since_scan += written
        due = (
            self._bytes_since_scan >= self.max_bytes * EVICT_WRITE_FRACTION
            or time.monotonic() - self._last_scan >= EVICT_INTERVAL_SECONDS
        )
        # Never let two threads scan at once; the one that loses just skips.
        if not due or not self._scan_lock.acquire(blocking=False):
            return
        try:
            self._bytes_since_scan = 0
            self._last_scan = time.monotonic()
            self.evict(keep=keep)
        finally:
            self._scan_lock.release()

    def evict(self, keep: Path | None = None) -> None:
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

            if path.name.startswith(TMP_PREFIX) or path.suffix == LOCK_SUFFIX:
                if now - stat.st_mtime > STALE_TMP_SECONDS:
                    self._remove(path)
                continue

            if path.suffix == FAILURE_SUFFIX:
                # Failure records are tiny; just drop the expired ones.
                if now - stat.st_mtime > self.negative_ttl_seconds:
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
