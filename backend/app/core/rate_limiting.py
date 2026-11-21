"""Token-bucket rate limiter for external API calls."""

import time
from dataclasses import dataclass, field


@dataclass
class TokenBucket:
    """Simple in-memory token bucket rate limiter.

    Args:
        rate: Number of tokens added per period.
        period: Length of period in seconds.
        max_tokens: Maximum bucket capacity.
    """

    rate: int
    period: float
    max_tokens: int
    _tokens: float = field(init=False)
    _last_refill: float = field(init=False)

    def __post_init__(self) -> None:
        self._tokens = float(self.max_tokens)
        self._last_refill = time.monotonic()

    def _refill(self) -> None:
        """Add tokens based on elapsed time."""
        now = time.monotonic()
        elapsed = now - self._last_refill
        new_tokens = elapsed * (self.rate / self.period)
        self._tokens = min(self.max_tokens, self._tokens + new_tokens)
        self._last_refill = now

    def consume(self, tokens: int = 1) -> bool:
        """Try to consume tokens. Returns True if successful."""
        self._refill()
        if self._tokens >= tokens:
            self._tokens -= tokens
            return True
        return False


# VirusTotal: 4 requests per minute
vt_rate_limiter = TokenBucket(rate=4, period=60.0, max_tokens=4)
