"""Tests for VirusTotal quota limiter, IP rate limiter, and TTL cache."""

from app.core.cache import TTLCache
from app.core.rate_limiting import IPRateLimiter, QuotaLimiter


def test_vt_quota_rpm_and_recovery():
    now = 100.0
    limiter = QuotaLimiter(rpm=4, rpd=500, clock=lambda: now)
    for _ in range(4):
        allowed, retry = limiter.consume()
        assert allowed is True
        assert retry == 0

    allowed, retry = limiter.consume()
    assert allowed is False
    assert retry == 60

    now += 61.0
    allowed, retry = limiter.consume()
    assert allowed is True


def test_vt_quota_rpd_limit():
    now = 1000.0
    limiter = QuotaLimiter(rpm=10, rpd=5, clock=lambda: now)
    for _ in range(5):
        allowed, _ = limiter.consume()
        assert allowed is True

    now += 65.0  # past 1 minute window, still in 24h day window
    allowed, retry = limiter.consume()
    assert allowed is False
    assert retry > 86000


def test_ip_rate_limiter_scopes():
    now = 500.0
    ip_lim = IPRateLimiter(window_seconds=600, clock=lambda: now)
    for _ in range(5):
        ok, _ = ip_lim.check("file", "1.2.3.4", limit=5)
        assert ok is True

    ok, retry = ip_lim.check("file", "1.2.3.4", limit=5)
    assert ok is False
    assert retry == 600

    # Hash scope on same IP stays independent
    ok_hash, _ = ip_lim.check("hash", "1.2.3.4", limit=20)
    assert ok_hash is True


def test_ttl_cache_expiry_and_eviction():
    now = 10.0
    cache = TTLCache(max_entries=2, ttl_seconds=60, clock=lambda: now)
    cache.set("k1", {"status": "ok"})
    cache.set("k2", {"status": "not_found"})
    cache.set("k3", {"status": "ok"})  # evicts k1

    assert cache.get("k1") is None
    assert cache.get("k2") == {"status": "not_found"}

    now += 61.0
    assert cache.get("k2") is None
