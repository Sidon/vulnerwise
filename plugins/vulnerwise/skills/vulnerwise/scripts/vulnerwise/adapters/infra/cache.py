"""Cache local em arquivos JSON e política de busca (rede, cache válido, cache expirado).

Política de `CachedFetcher.fetch`:
1. cache dentro da validade  -> usa o cache (CACHED);
2. senão consulta a rede     -> grava e usa (OK);
3. rede falhou e há cache    -> usa o cache expirado (STALE: modo degradado);
4. rede falhou e não há cache -> UNAVAILABLE.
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
    if env := os.environ.get("VULNERWISE_CACHE_DIR"):
        return Path(env)
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "vulnerwise"


def _now() -> datetime:
    return datetime.now(UTC)


@dataclass(frozen=True)
class CacheEntry:
    value: Any
    stored_at: datetime


class JsonFileCache:
    def __init__(self, directory: Path, clock: Callable[[], datetime] = _now) -> None:
        self.directory = directory
        self.clock = clock

    def _path(self, key: str) -> Path:
        digest = hashlib.sha256(key.encode()).hexdigest()
        return self.directory / digest[:2] / f"{digest}.json"

    def get(self, key: str) -> CacheEntry | None:
        try:
            raw = json.loads(self._path(key).read_text(encoding="utf-8"))
            return CacheEntry(raw["value"], datetime.fromisoformat(raw["stored_at"]))
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def set(self, key: str, value: Any) -> datetime:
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
            pass  # cache é otimização: falha de escrita não interrompe a auditoria
        return stored_at


@dataclass(frozen=True)
class Fetched:
    value: Any
    state: SourceState
    stored_at: datetime | None
    error: str = ""

    @property
    def ok(self) -> bool:
        return self.state is not SourceState.UNAVAILABLE


class CachedFetcher:
    def __init__(self, cache: JsonFileCache, offline: bool = False) -> None:
        self.cache = cache
        self.offline = offline

    @property
    def clock(self) -> Callable[[], datetime]:
        return self.cache.clock

    def lookup(self, key: str, ttl: timedelta) -> tuple[CacheEntry | None, bool]:
        """Retorna (entrada, está_válida)."""
        entry = self.cache.get(key)
        if entry is None:
            return None, False
        return entry, self.clock() - entry.stored_at < ttl

    def store(self, key: str, value: Any) -> datetime:
        return self.cache.set(key, value)

    def fallback(self, entry: CacheEntry | None, error: str) -> Fetched:
        if entry is not None:
            return Fetched(entry.value, SourceState.STALE, entry.stored_at, error)
        return Fetched(None, SourceState.UNAVAILABLE, None, error)

    def fetch(self, key: str, ttl: timedelta, loader: Callable[[], Any]) -> Fetched:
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
    """Estado agregado de várias buscas de uma mesma fonte."""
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
    valid = [d for d in dates if d is not None]
    return min(valid) if valid else None
