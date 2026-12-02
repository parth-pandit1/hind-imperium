"""End-to-end API integration tests for stateless NDJSON streaming endpoints."""

import io
import json
import tempfile
from pathlib import Path

from fastapi.testclient import TestClient

from app.core.config import settings
from app.core.rate_limiting import ip_rate_limiter


def _parse_ndjson(body: str) -> list[dict]:
    return [json.loads(line) for line in body.splitlines() if line.strip()]


def test_health_check(client: TestClient):
    res = client.get("/health")
    assert res.status_code == 200
    assert res.json() == {"status": "ok", "service": "Hind Imperium"}


def test_analyze_file_stream_and_temp_deletion(client: TestClient, eicar_file: Path, monkeypatch):
    ip_rate_limiter.reset()

    async def fake_vt(h: str, **kwargs):
        return {
            "status": "ok",
            "malicious": 60,
            "suspicious": 0,
            "harmless": 0,
            "undetected": 5,
            "threat_label": "eicar",
            "top_engines": [{"engine": "ClamAV", "result": "Eicar-Test-Signature"}],
        }

    async def fake_mb(h: str, **kwargs):
        return {"status": "not_found"}

    monkeypatch.setattr("app.services.pipeline.vt_lookup", fake_vt)
    monkeypatch.setattr("app.services.pipeline.mb_lookup", fake_mb)

    created_temps: list[Path] = []
    orig_named_temp = tempfile.NamedTemporaryFile

    def spy_named_temp(*args, **kwargs):
        handle = orig_named_temp(*args, **kwargs)
        created_temps.append(Path(handle.name))
        return handle

    monkeypatch.setattr("app.api.analyze.tempfile.NamedTemporaryFile", spy_named_temp)

    eicar_bytes = eicar_file.read_bytes()
    res = client.post(
        "/api/v1/analyze/file",
        files={"file": ("eicar.com", io.BytesIO(eicar_bytes), "application/octet-stream")},
    )
    assert res.status_code == 200
    assert res.headers["x-accel-buffering"] == "no"
    assert res.headers["cache-control"] == "no-cache"

    events = _parse_ndjson(res.text)
    event_types = [e["type"] for e in events]
    assert "stage" in event_types
    assert "partial" in event_types
    assert event_types[-1] == "result"

    result = events[-1]["data"]
    assert result["score"] >= 80
    assert result["verdict"] == "Malicious"
    assert result["hashes"]["sha256"].startswith("275a021b")
    assert any(m["rule"] == "eicar_test_file" for m in result["yara"])

    # Verify temporary file was deleted cleanly
    assert len(created_temps) == 1
    assert not created_temps[0].exists()


def test_reject_empty_and_oversized_file(client: TestClient, monkeypatch):
    ip_rate_limiter.reset()

    empty_res = client.post(
        "/api/v1/analyze/file",
        files={"file": ("empty.bin", io.BytesIO(b""), "application/octet-stream")},
    )
    assert empty_res.status_code == 400

    monkeypatch.setattr(settings, "MAX_UPLOAD_SIZE_MB", 1)
    oversized = io.BytesIO(b"A" * (1024 * 1024 + 1))
    big_res = client.post(
        "/api/v1/analyze/file",
        files={"file": ("big.bin", oversized, "application/octet-stream")},
    )
    assert big_res.status_code == 413


def test_analyze_hash_normalized_and_vt_429_resilience(client: TestClient, monkeypatch):
    ip_rate_limiter.reset()

    async def fake_vt_quota(h: str, **kwargs):
        return {"status": "quota_reached", "message": "429 quota"}

    async def fake_mb_hit(h: str, **kwargs):
        return {
            "status": "ok",
            "signature": "EICAR",
            "tags": ["test"],
            "first_seen": "2024-01-01",
        }

    monkeypatch.setattr("app.services.pipeline.vt_lookup", fake_vt_quota)
    monkeypatch.setattr("app.services.pipeline.mb_lookup", fake_mb_hit)

    upper_sha = "275A021BBFB6489E54D471899F7DB9D1663FC695EC2FE2A2C4538AABF651FD0F"
    res = client.post("/api/v1/analyze/indicator", json={"value": upper_sha})
    assert res.status_code == 200

    events = _parse_ndjson(res.text)
    result = events[-1]["data"]
    assert result["indicator_type"] == "hash"
    assert result["hashes"]["sha256"] == upper_sha.lower()
    assert result["virustotal"]["status"] == "quota_reached"
    assert result["malwarebazaar"]["signature"] == "EICAR"
    assert result["score"] == 30


def test_reject_invalid_and_private_indicator(client: TestClient):
    ip_rate_limiter.reset()
    bad = client.post("/api/v1/analyze/indicator", json={"value": "invalid_indicator"})
    assert bad.status_code == 400

    priv = client.post("/api/v1/analyze/indicator", json={"value": "127.0.0.1"})
    assert priv.status_code == 200
    events = _parse_ndjson(priv.text)
    assert events[-1]["type"] == "error"
    assert events[-1]["code"] == "private_address"


def test_rate_limit_indicator_and_file(client: TestClient, monkeypatch):
    async def noop(h: str, **kwargs):
        return {"status": "unconfigured"}

    monkeypatch.setattr("app.services.pipeline.vt_lookup", noop)
    monkeypatch.setattr("app.services.pipeline.mb_lookup", noop)

    ip_rate_limiter.reset()
    for _ in range(20):
        ok = client.post("/api/v1/analyze/indicator", json={"value": "0" * 64})
        assert ok.status_code == 200

    blocked_ind = client.post("/api/v1/analyze/indicator", json={"value": "0" * 64})
    assert blocked_ind.status_code == 429
    assert "retry-after" in {k.lower() for k in blocked_ind.headers}

    ip_rate_limiter.reset()
    for _ in range(5):
        ok_f = client.post(
            "/api/v1/analyze/file",
            files={"file": ("clean.txt", io.BytesIO(b"hello world"), "text/plain")},
        )
        assert ok_f.status_code == 200

    blocked_file = client.post(
        "/api/v1/analyze/file",
        files={"file": ("clean.txt", io.BytesIO(b"hello world"), "text/plain")},
    )
    assert blocked_file.status_code == 429
    assert "retry-after" in {k.lower() for k in blocked_file.headers}
