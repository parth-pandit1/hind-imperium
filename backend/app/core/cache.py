"""Bounded in-memory TTL cache for threat intelligence lookups."""

import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from typing import Any


class TTLCache:
    """Thread-safe bounded LRU+TTL in-memory cache."""

    def __init__(
        self,
        max_entries: int = 500,
        ttl_seconds: int = 86400,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.max_entries = max_entries
        self.ttl_seconds = ttl_seconds
        self._clock = clock or time.monotonic
        self._store: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()
        self._lock = threading.Lock()

    def get(self, key: str) -> dict[str, Any] | None:
        """Return cached copy if present and unexpired; otherwise None."""
        now = self._clock()
        with self._lock:
            entry = self._store.get(key)
            if entry is None:
                return None
            expires_at, value = entry
            if now >= expires_at:
                del self._store[key]
                return None
            self._store.move_to_end(key)
            return dict(value)

    def set(self, key: str, value: dict[str, Any]) -> None:
        """Insert or update a cache entry, evicting oldest if at capacity."""
        now = self._clock()
        expires_at = now + self.ttl_seconds
        with self._lock:
            if key in self._store:
                self._store.move_to_end(key)
            self._store[key] = (expires_at, dict(value))
            while len(self._store) > self.max_entries:
                self._store.popitem(last=False)

    def clear(self) -> None:
        """Remove all entries."""
        with self._lock:
            self._store.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._store)


# 24h TTL, max 500 entries shared across intel lookups
intel_cache = TTLCache(max_entries=500, ttl_seconds=86400)
