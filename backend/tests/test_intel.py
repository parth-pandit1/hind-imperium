"""Tests for VirusTotal and MalwareBazaar clients using mocked httpx transport."""

import httpx

from app.core.cache import TTLCache
from app.core.rate_limiting import QuotaLimiter
from app.services.intel import malwarebazaar, virustotal


async def test_virustotal_found_and_cached():
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        assert request.headers["x-apikey"] == "vt-secret"
        return httpx.Response(
            200,
            json={
                "data": {
                    "attributes": {
                        "md5": "44d88612fea8a8f36de82e1278abb02f",
                        "sha1": "3395856ce81f2b7382dee72602f798b642f14140",
                        "sha256": "275a" + "0" * 60,
                        "size": 68,
                        "type_description": "Text",
                        "last_analysis_stats": {
                            "malicious": 58,
                            "suspicious": 2,
                            "harmless": 0,
                            "undetected": 10,
                        },
                        "popular_threat_classification": {
                            "suggested_threat_label": "eicar.test.file",
                            "popular_threat_category": [
                                {"value": "trojan", "count": 12},
                                {"value": "downloader", "count": 5},
                            ],
                        },
                        "tags": [f"tag-{i}" for i in range(12)],
                        "sandbox_verdicts": {
                            "Zenbox": {"category": "malicious", "sandbox_name": "Zenbox"},
                            "CAPA": {"category": "harmless", "sandbox_name": "CAPA"},
                        },
                        "crowdsourced_yara_results": [
                            {"rule_name": f"yara_rule_{i}"} for i in range(7)
                        ],
                        "last_analysis_results": {
                            f"Engine{i:02d}": {"category": "malicious", "result": f"Malware.{i}"}
                            for i in range(12)
                        },
                        "first_submission_date": 1700000000,
                        "last_analysis_date": 1700001000,
                    }
                }
            },
        )

    cache = TTLCache()
    limiter = QuotaLimiter()
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        res1 = await virustotal.lookup_hash(
            "275a" + "0" * 60, api_key="vt-secret", cache=cache, limiter=limiter, client=client
        )
        res2 = await virustotal.lookup_hash(
            "275a" + "0" * 60, api_key="vt-secret", cache=cache, limiter=limiter, client=client
        )

    assert calls == 1
    assert res1["status"] == "ok"
    assert res1["malicious"] == 58
    assert res1["threat_label"] == "eicar.test.file"
    assert len(res1["top_engines"]) == 8
    assert len(res1["behavior_tags"]) == 8
    assert res1["threat_categories"] == ["trojan", "downloader"]
    assert res1["sandbox_verdicts"][0] == {"engine": "Zenbox", "category": "malicious"}
    assert len(res1["crowdsourced_yara"]) == 5
    assert res1["vt_link"] == f"https://www.virustotal.com/gui/file/{'275a' + '0' * 60}"
    assert res2["cached"] is True


async def test_virustotal_not_found_429_and_timeout():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("404"):
            return httpx.Response(404)
        if request.url.path.endswith("429"):
            return httpx.Response(429)
        raise httpx.ReadTimeout("timed out")

    cache = TTLCache()
    limiter = QuotaLimiter()
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        not_found = await virustotal.lookup_hash(
            "a" * 61 + "404", api_key="vt-secret", cache=cache, limiter=limiter, client=client
        )
        quota = await virustotal.lookup_hash(
            "b" * 61 + "429", api_key="vt-secret", cache=cache, limiter=limiter, client=client
        )
        timeout = await virustotal.lookup_hash(
            "c" * 64, api_key="vt-secret", cache=cache, limiter=limiter, client=client
        )

    assert not_found["status"] == "not_found"
    assert quota["status"] == "quota_reached"
    assert timeout["status"] == "error"
    assert cache.get("vt:" + "b" * 61 + "429") is None


async def test_malwarebazaar_found_not_found_429_timeout():
    def handler(request: httpx.Request) -> httpx.Response:
        body = request.content.decode()
        if "missinghash" in body:
            return httpx.Response(200, json={"query_status": "hash_not_found"})
        if "ratelimited" in body:
            return httpx.Response(429)
        if "timeouthash" in body:
            raise httpx.ConnectTimeout("timeout")
        return httpx.Response(
            200,
            json={
                "query_status": "ok",
                "data": [
                    {
                        "signature": "LockBit",
                        "tags": ["ransomware", "exe"],
                        "first_seen": "2024-01-01 00:00:00",
                        "file_type": "exe",
                        "delivery_method": "email_attachment",
                    }
                ],
            },
        )

    cache = TTLCache()
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        found = await malwarebazaar.lookup_hash(
            "abcd" * 16, auth_key="mb-secret", cache=cache, client=client
        )
        not_found = await malwarebazaar.lookup_hash(
            "missinghash", auth_key="mb-secret", cache=cache, client=client
        )
        quota = await malwarebazaar.lookup_hash(
            "ratelimited", auth_key="mb-secret", cache=cache, client=client
        )
        timeout = await malwarebazaar.lookup_hash(
            "timeouthash", auth_key="mb-secret", cache=cache, client=client
        )

    assert found["status"] == "ok"
    assert found["signature"] == "LockBit"
    assert found["tags"] == ["ransomware", "exe"]
    assert not_found["status"] == "not_found"
    assert quota["status"] == "quota_reached"
    assert timeout["status"] == "error"
