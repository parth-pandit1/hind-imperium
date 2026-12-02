"""End-to-end API integration tests for stateless NDJSON streaming endpoints."""

import io
import json
import socket
import tempfile
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from app.core.cache import intel_cache
from app.core.config import settings
from app.core.rate_limiting import QuotaLimiter, ip_rate_limiter
from app.services.intel import urlhaus, virustotal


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


def test_analyze_indicator_url_domain_ip_and_no_outbound_to_targets(
    client: TestClient, monkeypatch
):
    ip_rate_limiter.reset()
    intel_cache.clear()
    monkeypatch.setattr(settings, "VT_API_KEY", "vt-api-secret")
    monkeypatch.setattr(settings, "ABUSECH_AUTH_KEY", "abusech-secret")
    monkeypatch.setattr(virustotal, "vt_quota_limiter", QuotaLimiter(rpm=50, rpd=100))

    seen_http_hosts: set[str] = set()

    def _mock_transport(request: httpx.Request) -> httpx.Response:
        seen_http_hosts.add(request.url.host)
        url_str = str(request.url)

        if request.url.host == "www.virustotal.com":
            if "/api/v3/urls/" in url_str:
                return httpx.Response(
                    200,
                    json={
                        "data": {
                            "attributes": {
                                "last_analysis_stats": {
                                    "malicious": 12,
                                    "suspicious": 1,
                                    "harmless": 70,
                                    "undetected": 7,
                                },
                                "reputation": -40,
                                "categories": {"Forcepoint": "malicious-web"},
                                "last_final_url": "https://bad-host.example/final.exe",
                                "title": "Dropper",
                                "last_http_response_code": 200,
                            }
                        }
                    },
                )
            if "/api/v3/domains/clean-domain.example" in url_str:
                return httpx.Response(
                    200,
                    json={
                        "data": {
                            "attributes": {
                                "last_analysis_stats": {
                                    "malicious": 0,
                                    "suspicious": 0,
                                    "harmless": 80,
                                    "undetected": 10,
                                },
                                "reputation": 10,
                                "registrar": "Clean Registrar LLC",
                                "creation_date": 1609459200,
                                "last_dns_records": [
                                    {"type": "A", "value": "93.184.216.34", "ttl": 300}
                                ],
                            }
                        }
                    },
                )
            if "/api/v3/ip_addresses/8.8.8.8" in url_str:
                return httpx.Response(429)

        if request.url.host == "urlhaus-api.abuse.ch":
            body = request.content.decode()
            if "bad-host.example" in body:
                return httpx.Response(
                    200,
                    json={
                        "query_status": "ok",
                        "url_status": "online",
                        "threat": "malware_download",
                        "tags": ["stealer"],
                        "payloads": [{"sha256_hash": "a" * 64}],
                        "urlhaus_reference": "https://urlhaus.abuse.ch/url/123/",
                    },
                )
            if "clean-domain.example" in body:
                return httpx.Response(200, json={"query_status": "no_results"})
            if "8.8.8.8" in body:
                raise httpx.ReadTimeout("timed out")

        raise AssertionError(f"Unexpected external URL requested: {url_str}")

    class MockedAsyncClient(httpx.AsyncClient):
        def __init__(self, *args, **kwargs):
            kwargs["transport"] = httpx.MockTransport(_mock_transport)
            super().__init__(*args, **kwargs)

    def _forbid_socket(*args, **kwargs):
        raise AssertionError("Unexpected raw DNS/socket call attempted")

    monkeypatch.setattr(virustotal.httpx, "AsyncClient", MockedAsyncClient)
    monkeypatch.setattr(urlhaus.httpx, "AsyncClient", MockedAsyncClient)
    monkeypatch.setattr(socket, "getaddrinfo", _forbid_socket)
    monkeypatch.setattr(socket, "create_connection", _forbid_socket)

    # 1. Refanged malicious URL -> consensus 80+ Malicious
    res_url = client.post(
        "/api/v1/analyze/indicator",
        json={"value": "hxxps[:]//bad-host[.]example/dropper(.)exe"},
    )
    assert res_url.status_code == 200
    ev_url = _parse_ndjson(res_url.text)
    assert any(e.get("type") == "stage" and e.get("name") == "urlhaus" for e in ev_url)
    final_url_res = ev_url[-1]["data"]
    assert final_url_res["indicator_type"] == "url"
    assert final_url_res["indicator"] == "https://bad-host.example/dropper.exe"
    assert final_url_res["was_cleaned"] is True
    assert final_url_res["score"] >= 80
    assert final_url_res["verdict"] == "Malicious"
    assert final_url_res["urlhaus"]["listed"] is True
    assert final_url_res["virustotal"]["details"]["final_url"] == "https://bad-host.example/final.exe"

    # 2. Clean domain -> score 0 Clean with DNS/registrar metadata
    res_dom = client.post("/api/v1/analyze/indicator", json={"value": "clean-domain.example"})
    assert res_dom.status_code == 200
    final_dom_res = _parse_ndjson(res_dom.text)[-1]["data"]
    assert final_dom_res["indicator_type"] == "domain"
    assert final_dom_res["score"] == 0
    assert final_dom_res["verdict"] == "Clean"
    assert final_dom_res["virustotal"]["details"]["registrar"] == "Clean Registrar LLC"
    assert final_dom_res["virustotal"]["details"]["dns_records"][0]["value"] == "93.184.216.34"

    # 3. IP with VT 429 + URLhaus timeout -> graceful partial degradation
    res_ip = client.post("/api/v1/analyze/indicator", json={"value": "8.8.8.8"})
    assert res_ip.status_code == 200
    final_ip_res = _parse_ndjson(res_ip.text)[-1]["data"]
    assert final_ip_res["indicator_type"] == "ip"
    assert final_ip_res["virustotal"]["status"] == "quota_reached"
    assert final_ip_res["urlhaus"]["status"] == "error"
    assert final_ip_res["score"] == 0

    # Strict outbound allowlist proof: never contacted target URL/domain/IP
    assert seen_http_hosts <= {"www.virustotal.com", "urlhaus-api.abuse.ch"}
    assert "bad-host.example" not in seen_http_hosts
    assert "clean-domain.example" not in seen_http_hosts
    assert "8.8.8.8" not in seen_http_hosts


def test_dedicated_per_type_endpoints(client: TestClient, monkeypatch):
    ip_rate_limiter.reset()
    intel_cache.clear()

    async def fake_vt_hash(h: str, **kwargs):
        return {"status": "not_found"}

    async def fake_mb_hash(h: str, **kwargs):
        return {"status": "not_found"}

    async def fake_vt_ind(kind: str, val: str, **kwargs):
        return {"status": "not_found"}

    async def fake_uh_ind(kind: str, val: str, **kwargs):
        return {"status": "not_found", "listed": False}

    monkeypatch.setattr("app.services.pipeline.vt_lookup", fake_vt_hash)
    monkeypatch.setattr("app.services.pipeline.mb_lookup", fake_mb_hash)
    monkeypatch.setattr("app.services.pipeline.vt_indicator_lookup", fake_vt_ind)
    monkeypatch.setattr("app.services.pipeline.uh_lookup", fake_uh_ind)

    cases = [
        ("/api/v1/analyze/hash", "44d88612fea8a8f36de82e1278abb02f", "hash", "example.com"),
        ("/api/v1/analyze/ip", "8.8.8.8", "ip", "example.com"),
        ("/api/v1/analyze/domain", "example.com", "domain", "8.8.8.8"),
        ("/api/v1/analyze/url", "https://example.com/", "url", "example.com"),
    ]
    for endpoint, valid_val, expected_kind, wrong_val in cases:
        ok_res = client.post(endpoint, json={"value": valid_val})
        assert ok_res.status_code == 200
        result = _parse_ndjson(ok_res.text)[-1]["data"]
        assert result["indicator_type"] == expected_kind

        bad_res = client.post(endpoint, json={"value": wrong_val})
        assert bad_res.status_code == 400

    # Unified /indicator honors optional expected_type too
    mismatch = client.post(
        "/api/v1/analyze/indicator",
        json={"value": "example.com", "expected_type": "ip"},
    )
    assert mismatch.status_code == 400
