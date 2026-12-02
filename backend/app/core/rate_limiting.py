"""In-memory rate limiters for VirusTotal quotas and per-IP API throttling."""

import math
import threading
import time
from collections import deque
from collections.abc import Callable


class QuotaLimiter:
    """Sliding-window dual-window quota limiter (e.g., 4/min and 500/day)."""

    def __init__(
        self,
        rpm: int = 4,
        rpd: int = 500,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.rpm = rpm
        self.rpd = rpd
        self._clock = clock or time.monotonic
        self._minute_window: deque[float] = deque()
        self._day_window: deque[float] = deque()
        self._lock = threading.Lock()

    def _prune(self, now: float) -> None:
        while self._minute_window and now - self._minute_window[0] >= 60.0:
            self._minute_window.popleft()
        while self._day_window and now - self._day_window[0] >= 86400.0:
            self._day_window.popleft()

    def consume(self) -> tuple[bool, int]:
        """Try to consume 1 quota unit. Returns (allowed, retry_after_seconds)."""
        now = self._clock()
        with self._lock:
            self._prune(now)
            if len(self._day_window) >= self.rpd:
                retry = math.ceil(86400.0 - (now - self._day_window[0]))
                return False, max(1, retry)
            if len(self._minute_window) >= self.rpm:
                retry = math.ceil(60.0 - (now - self._minute_window[0]))
                return False, max(1, retry)
            self._minute_window.append(now)
            self._day_window.append(now)
            return True, 0

    def reset(self) -> None:
        """Reset recorded timestamps."""
        with self._lock:
            self._minute_window.clear()
            self._day_window.clear()


class IPRateLimiter:
    """Per-IP sliding-window rate limiter keyed by scope (file or hash)."""

    def __init__(
        self,
        window_seconds: int = 600,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.window_seconds = window_seconds
        self._clock = clock or time.monotonic
        self._buckets: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def check(self, scope: str, ip: str, limit: int) -> tuple[bool, int]:
        """Check and record request for (scope, ip). Returns (allowed, retry_after)."""
        now = self._clock()
        key = f"{scope}:{ip}"
        with self._lock:
            q = self._buckets.setdefault(key, deque())
            while q and now - q[0] >= self.window_seconds:
                q.popleft()
            if len(q) >= limit:
                retry = math.ceil(self.window_seconds - (now - q[0]))
                return False, max(1, retry)
            q.append(now)
            # Prune idle keys occasionally to prevent unbounded growth
            if len(self._buckets) > 2000:
                stale = [
                    k
                    for k, v in self._buckets.items()
                    if not v or now - v[-1] >= self.window_seconds
                ]
                for k in stale:
                    del self._buckets[k]
            return True, 0

    def reset(self) -> None:
        """Reset all per-IP buckets."""
        with self._lock:
            self._buckets.clear()


# Process-wide singletons
vt_quota_limiter = QuotaLimiter(rpm=4, rpd=500)
ip_rate_limiter = IPRateLimiter(window_seconds=600)
