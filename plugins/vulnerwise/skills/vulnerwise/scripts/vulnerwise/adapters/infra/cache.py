"""Local JSON file cache and the fetch policy shared by every source.

`CachedFetcher.fetch` applies the same policy to every lookup:

1. cache entry still valid      -> use it (CACHED);
2. otherwise query the network  -> store and use the answer (OK);
3. network failed, entry exists -> use the expired entry (STALE, degraded mode);
4. network failed, no entry     -> UNAVAILABLE.

Every entry keeps the time it was stored, and that time is what the report shows as
the query date, so cached evidence is never presented as fresh.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from vulnerwise.adapters.infra.http import NetworkError
from vulnerwise.domain.report import SourceState


def default_cache_dir() -> Path:
    """Return the cache directory when ``--cache-dir`` is not given.

    Returns:
        ``$VULNERWISE_CACHE_DIR``, else ``$XDG_CACHE_HOME/vulnerwise``, else
        ``~/.cache/vulnerwise``.
    """
    if env := os.environ.get("VULNERWISE_CACHE_DIR"):
        return Path(env)
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "vulnerwise"


def _now() -> datetime:
    """Current time in UTC (replaced by a fixed clock in tests)."""
    return datetime.now(UTC)


@dataclass(frozen=True)
class CacheEntry:
    """A cached value and when it was stored (the original query time)."""

    value: Any
    stored_at: datetime


class JsonFileCache:
    """Key-value cache with one JSON file per key.

    File names are the SHA-256 of the key, spread over 256 subdirectories. Writes go
    through a temporary file and an atomic rename, so a crash never leaves a
    half-written entry. Corrupt entries read as missing.

    Args:
        directory: Cache root; created on the first write.
        clock: Source of the storage time.
    """

    def __init__(self, directory: Path, clock: Callable[[], datetime] = _now) -> None:
        self.directory = directory
        self.clock = clock

    def _path(self, key: str) -> Path:
        """File that holds a key."""
        digest = hashlib.sha256(key.encode()).hexdigest()
        return self.directory / digest[:2] / f"{digest}.json"

    def get(self, key: str) -> CacheEntry | None:
        """Read an entry; None when missing, unreadable or corrupt."""
        try:
            raw = json.loads(self._path(key).read_text(encoding="utf-8"))
            return CacheEntry(raw["value"], datetime.fromisoformat(raw["stored_at"]))
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def set(self, key: str, value: Any) -> datetime:
        """Store a JSON-serialisable value.

        A write failure is ignored: the cache is an optimisation and must not stop
        the audit.

        Args:
            key: Cache key.
            value: JSON-serialisable value.

        Returns:
            The storage time, which becomes the value's query date.
        """
        stored_at = self.clock()
        path = self._path(key)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            payload = json.dumps({"key": key, "stored_at": stored_at.isoformat(), "value": value})
            fd, tmp = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
            os.replace(tmp, path)
        except OSError:
            pass  # the cache is an optimisation: a write failure does not stop the audit
        return stored_at


@dataclass(frozen=True)
class Fetched:
    """Outcome of one lookup through `CachedFetcher`.

    Attributes:
        value: The data, or None when UNAVAILABLE.
        state: Where it came from (OK, CACHED, STALE) or UNAVAILABLE.
        stored_at: Original query time; None when UNAVAILABLE.
        error: Network error that led to STALE or UNAVAILABLE, if any.
    """

    value: Any
    state: SourceState
    stored_at: datetime | None
    error: str = ""

    @property
    def ok(self) -> bool:
        """True when a value is available, fresh or stale."""
        return self.state is not SourceState.UNAVAILABLE


class CachedFetcher:
    """Applies the cache-first fetch policy described in the module docstring.

    Args:
        cache: Where entries are stored.
        offline: Never call the loader; use the cache only (``--offline``).
    """

    def __init__(self, cache: JsonFileCache, offline: bool = False) -> None:
        self.cache = cache
        self.offline = offline

    @property
    def clock(self) -> Callable[[], datetime]:
        """The cache's clock, used to judge freshness."""
        return self.cache.clock

    def lookup(self, key: str, ttl: timedelta) -> tuple[CacheEntry | None, bool]:
        """Read an entry and tell whether it is still valid.

        Args:
            key: Cache key.
            ttl: How long an entry stays valid.

        Returns:
            ``(entry, fresh)``: the entry or None, and whether it is younger than `ttl`.
        """
        entry = self.cache.get(key)
        if entry is None:
            return None, False
        return entry, self.clock() - entry.stored_at < ttl

    def store(self, key: str, value: Any) -> datetime:
        """Store a value fetched over the network; return its storage time."""
        return self.cache.set(key, value)

    def fallback(self, entry: CacheEntry | None, error: str) -> Fetched:
        """Result after a network failure: STALE with the old entry, else UNAVAILABLE."""
        if entry is not None:
            return Fetched(entry.value, SourceState.STALE, entry.stored_at, error)
        return Fetched(None, SourceState.UNAVAILABLE, None, error)

    def fetch(self, key: str, ttl: timedelta, loader: Callable[[], Any]) -> Fetched:
        """Get a value, from the cache or by calling `loader`.

        Args:
            key: Cache key.
            ttl: How long a stored value stays valid.
            loader: Fetches the value over the network; may raise `NetworkError`.
                Other exceptions propagate.

        Returns:
            The value with its state and original query time.
        """
        entry, fresh = self.lookup(key, ttl)
        if entry is not None and fresh:
            return Fetched(entry.value, SourceState.CACHED, entry.stored_at)
        if self.offline:
            return self.fallback(entry, "offline mode")
        try:
            value = loader()
        except NetworkError as exc:
            return self.fallback(entry, str(exc))
        return Fetched(value, SourceState.OK, self.store(key, value))


def combine_states(states: Iterable[SourceState]) -> SourceState:
    """Combine the states of several lookups of one source into one.

    Any failure makes the source PARTIAL (UNAVAILABLE if all failed); otherwise any
    stale entry makes it STALE; otherwise OK if anything was fetched, else CACHED.

    Args:
        states: State of each lookup.

    Returns:
        The combined state; SKIPPED when there were no lookups.

    Example:
        >>> combine_states([SourceState.OK, SourceState.CACHED])
        <SourceState.OK: 'queried'>
        >>> combine_states([SourceState.OK, SourceState.UNAVAILABLE])
        <SourceState.PARTIAL: 'partial'>
    """
    items = list(states)
    if not items:
        return SourceState.SKIPPED
    failed = items.count(SourceState.UNAVAILABLE)
    if failed == len(items):
        return SourceState.UNAVAILABLE
    if failed:
        return SourceState.PARTIAL
    if SourceState.STALE in items:
        return SourceState.STALE
    if SourceState.OK in items:
        return SourceState.OK
    return SourceState.CACHED


def oldest(dates: Iterable[datetime | None]) -> datetime | None:
    """Return the oldest query time, shown for a source that combines several lookups."""
    valid = [d for d in dates if d is not None]
    return min(valid) if valid else None
