"""Tests for the token bucket rate limiter."""

from app.core.rate_limiting import TokenBucket


def test_consume_within_limit():
    """Should allow consumption within capacity."""
    bucket = TokenBucket(rate=4, period=60.0, max_tokens=4)
    for _ in range(4):
        assert bucket.consume() is True


def test_consume_over_limit():
    """Should deny consumption when tokens are exhausted."""
    bucket = TokenBucket(rate=4, period=60.0, max_tokens=4)
    for _ in range(4):
        bucket.consume()
    assert bucket.consume() is False
