"""Tests for VirusTotal and MalwareBazaar clients using mocked httpx transport."""

import httpx

from app.core.cache import TTLCache
from app.core.config import Settings
from app.core.rate_limiting import QuotaLimiter
from app.services.intel import malwarebazaar, urlhaus, virustotal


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


def test_abusech_key_fallback():
    s1 = Settings(ABUSECH_AUTH_KEY="primary-key", MALWAREBAZAAR_AUTH_KEY="legacy-key")
    assert s1.abusech_key == "primary-key"
    s2 = Settings(ABUSECH_AUTH_KEY="", MALWAREBAZAAR_AUTH_KEY="legacy-key")
    assert s2.abusech_key == "legacy-key"


async def test_virustotal_url_domain_ip_and_extras():
    seen_paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_paths.append(request.url.path)
        assert request.headers["x-apikey"] == "vt-secret"
        if request.url.path.startswith("/api/v3/urls/"):
            return httpx.Response(
                200,
                json={
                    "data": {
                        "attributes": {
                            "reputation": -15,
                            "tags": ["phishing"],
                            "categories": {"BitDefender": "phishing", "Sophos": "malicious"},
                            "last_final_url": "https://evil.example.com/login",
                            "title": "Fake Login",
                            "last_http_response_code": 200,
                            "last_analysis_stats": {
                                "malicious": 12,
                                "suspicious": 1,
                                "harmless": 50,
                                "undetected": 10,
                            },
                            "last_analysis_results": {
                                "Kaspersky": {"category": "malicious", "result": "phishing"}
                            },
                        }
                    }
                },
            )
        if request.url.path == "/api/v3/domains/example.org":
            return httpx.Response(
                200,
                json={
                    "data": {
                        "attributes": {
                            "reputation": 10,
                            "registrar": "Example Registrar",
                            "creation_date": 1600000000,
                            "last_dns_records": [
                                {"type": "A", "value": "93.184.216.34", "ttl": 300}
                            ],
                            "last_analysis_stats": {
                                "malicious": 0,
                                "suspicious": 0,
                                "harmless": 70,
                                "undetected": 5,
                            },
                            "last_analysis_results": {},
                        }
                    }
                },
            )
        return httpx.Response(
            200,
            json={
                "data": {
                    "attributes": {
                        "reputation": 0,
                        "asn": 15169,
                        "as_owner": "GOOGLE",
                        "country": "US",
                        "network": "8.8.8.0/24",
                        "last_analysis_stats": {
                            "malicious": 0,
                            "suspicious": 0,
                            "harmless": 70,
                            "undetected": 5,
                        },
                        "last_analysis_results": {},
                    }
                }
            },
        )

    cache = TTLCache()
    limiter = QuotaLimiter(rpm=10)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        url_res = await virustotal.lookup_indicator(
            "url",
            "https://evil.example.com/",
            api_key="vt-secret",
            cache=cache,
            limiter=limiter,
            client=client,
        )
        dom_res = await virustotal.lookup_indicator(
            "domain",
            "example.org",
            api_key="vt-secret",
            cache=cache,
            limiter=limiter,
            client=client,
        )
        ip_res = await virustotal.lookup_indicator(
            "ip", "8.8.8.8", api_key="vt-secret", cache=cache, limiter=limiter, client=client
        )

    expected_b64 = virustotal.vt_url_id("https://evil.example.com/")
    assert "=" not in expected_b64
    assert seen_paths[0] == f"/api/v3/urls/{expected_b64}"
    assert url_res["details"]["title"] == "Fake Login"
    assert url_res["details"]["http_status"] == 200
    assert dom_res["details"]["registrar"] == "Example Registrar"
    assert len(dom_res["details"]["dns_records"]) == 1
    assert ip_res["details"]["asn"] == 15169
    assert ip_res["details"]["as_owner"] == "GOOGLE"


async def test_urlhaus_url_and_host_cases():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Auth-Key"] == "uh-key"
        body = request.content.decode()
        if "429" in body:
            return httpx.Response(429)
        if "403" in body:
            return httpx.Response(403, json={"query_status": "unknown_auth_key"})
        if "timeout" in body:
            raise httpx.ReadTimeout("timed out")
        if "clean.example" in body:
            return httpx.Response(200, json={"query_status": "no_results"})
        if request.url.path.endswith("/v1/url/"):
            return httpx.Response(
                200,
                json={
                    "query_status": "ok",
                    "url_status": "online",
                    "threat": "malware_download",
                    "tags": ["emotet", "doc"],
                    "date_added": "2025-01-10 12:00:00 UTC",
                    "payloads": [{"sha256_hash": "abc"}],
                    "urlhaus_reference": "https://urlhaus.abuse.ch/url/999/",
                },
            )
        return httpx.Response(
            200,
            json={
                "query_status": "ok",
                "url_count": 2,
                "firstseen": "2025-01-01 00:00:00",
                "blacklists": {"spamhaus_dbl": "abused_legit_malware", "surbl": "listed"},
                "urls": [
                    {"url_status": "online", "threat": "malware_download", "tags": ["qakbot"]}
                ],
                "urlhaus_reference": "https://urlhaus.abuse.ch/host/bad.example/",
            },
        )

    cache = TTLCache()
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        u_hit = await urlhaus.lookup_indicator(
            "url", "http://bad.example/a.exe", auth_key="uh-key", cache=cache, client=client
        )
        h_hit = await urlhaus.lookup_indicator(
            "domain", "bad.example", auth_key="uh-key", cache=cache, client=client
        )
        h_miss = await urlhaus.lookup_indicator(
            "domain", "clean.example", auth_key="uh-key", cache=cache, client=client
        )
        u_429 = await urlhaus.lookup_indicator(
            "domain", "429.example", auth_key="uh-key", cache=cache, client=client
        )
        u_403 = await urlhaus.lookup_indicator(
            "domain", "403.example", auth_key="uh-key", cache=cache, client=client
        )
        u_to = await urlhaus.lookup_indicator(
            "domain", "timeout.example", auth_key="uh-key", cache=cache, client=client
        )

    assert u_hit["status"] == "ok" and u_hit["listed"] is True
    assert u_hit["url_status"] == "online" and u_hit["payload_count"] == 1
    assert h_hit["listed"] is True and h_hit["url_count"] == 2
    assert h_hit["blacklists"]["surbl"] == "listed"
    assert h_miss["status"] == "not_found" and h_miss["listed"] is False
    assert u_429["status"] == "quota_reached"
    assert u_403["status"] == "error" and "HTTP 403" in u_403["message"]
    assert u_to["status"] == "error"
