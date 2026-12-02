"""VirusTotal Public API v3 client — hash, URL, domain, and IP lookups only."""

import base64
import datetime
from typing import Any, Literal

import httpx
import structlog

from app.core.cache import TTLCache, intel_cache
from app.core.config import settings
from app.core.rate_limiting import QuotaLimiter, vt_quota_limiter

logger = structlog.get_logger(__name__)

VT_BASE_URL = "https://www.virustotal.com/api/v3"


def vt_url_id(url: str) -> str:
    """Compute VirusTotal URL identifier: unpadded URL-safe base64."""
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


def _iso_from_ts(ts: int | float | None) -> str | None:
    if not ts:
        return None
    try:
        return datetime.datetime.fromtimestamp(float(ts), tz=datetime.UTC).isoformat()
    except (ValueError, OSError, OverflowError):
        return None


def _dedupe_strs(items: list[Any], limit: int | None = None) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for raw in items:
        val = str(raw).strip()
        if val and val not in seen:
            seen.add(val)
            out.append(val)
            if limit is not None and len(out) >= limit:
                break
    return out


async def lookup_indicator(
    indicator_type: Literal["hash", "url", "domain", "ip"],
    value: str,
    *,
    api_key: str | None = None,
    cache: TTLCache | None = None,
    limiter: QuotaLimiter | None = None,
    client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Look up a hash, URL, domain, or IP on VirusTotal v3 (GET only, never submits)."""
    key = settings.VT_API_KEY if api_key is None else api_key
    active_cache = intel_cache if cache is None else cache
    active_limiter = vt_quota_limiter if limiter is None else limiter

    if not key:
        return {"status": "unconfigured", "message": "VT_API_KEY is not configured."}

    clean_val = value.strip() if indicator_type == "url" else value.strip().lower()
    if indicator_type == "hash":
        vt_path = f"/files/{clean_val}"
        cache_key = f"vt:hash:{clean_val}"
        default_link = (
            f"https://www.virustotal.com/gui/file/{clean_val}"
            if len(clean_val) == 64
            else None
        )
    elif indicator_type == "url":
        url_id = vt_url_id(clean_val)
        vt_path = f"/urls/{url_id}"
        cache_key = f"vt:url:{url_id}"
        default_link = f"https://www.virustotal.com/gui/url/{url_id}"
    elif indicator_type == "domain":
        vt_path = f"/domains/{clean_val}"
        cache_key = f"vt:domain:{clean_val}"
        default_link = f"https://www.virustotal.com/gui/domain/{clean_val}"
    else:
        vt_path = f"/ip_addresses/{clean_val}"
        cache_key = f"vt:ip:{clean_val}"
        default_link = f"https://www.virustotal.com/gui/ip-address/{clean_val}"

    cached = active_cache.get(cache_key)
    if cached is not None:
        cached["cached"] = True
        return cached

    allowed, retry_after = active_limiter.consume()
    if not allowed:
        logger.warning(
            "virustotal_quota_reached", indicator_type=indicator_type, retry_after=retry_after
        )
        return {
            "status": "quota_reached",
            "message": f"VirusTotal quota reached (4/min, 500/day). Retry in ~{retry_after}s.",
        }

    try:
        endpoint = f"{VT_BASE_URL}{vt_path}"
        if client is not None:
            response = await client.get(endpoint, headers={"x-apikey": key}, timeout=10.0)
        else:
            async with httpx.AsyncClient(timeout=10.0) as owned_client:
                response = await owned_client.get(endpoint, headers={"x-apikey": key})

        result: dict[str, Any]
        if response.status_code == 404:
            result = {
                "status": "not_found",
                "message": f"{indicator_type.upper()} not found on VirusTotal.",
                "vt_link": default_link,
            }
            active_cache.set(cache_key, result)
            return result

        if response.status_code == 429:
            logger.warning("virustotal_http_429", indicator_type=indicator_type)
            return {
                "status": "quota_reached",
                "message": "VirusTotal upstream rate limit reached (HTTP 429).",
            }

        response.raise_for_status()
        payload = response.json()
        attrs = payload.get("data", {}).get("attributes", {}) or {}
        stats = attrs.get("last_analysis_stats", {}) or {}
        results_map = attrs.get("last_analysis_results", {}) or {}

        detecting: list[tuple[int, str, str]] = []
        for engine_name, verdict_info in results_map.items():
            if not isinstance(verdict_info, dict):
                continue
            category = str(verdict_info.get("category", "")).lower()
            verdict_res = verdict_info.get("result")
            if category in {"malicious", "suspicious"} and verdict_res:
                priority = 0 if category == "malicious" else 1
                detecting.append((priority, str(engine_name), str(verdict_res)))

        detecting.sort(key=lambda item: (item[0], item[1].lower()))
        top_engines = [{"engine": e, "result": r} for _, e, r in detecting[:8]]

        behavior_tags = _dedupe_strs(list(attrs.get("tags") or []), limit=8)
        reputation = attrs.get("reputation")
        reputation_int = int(reputation) if reputation is not None else None

        if indicator_type == "hash":
            threat_class = attrs.get("popular_threat_classification") or {}
            threat_label = threat_class.get("suggested_threat_label")
            raw_cats = threat_class.get("popular_threat_category") or []
            categories = _dedupe_strs(
                [c.get("value") if isinstance(c, dict) else c for c in raw_cats]
            )
            raw_sandboxes = attrs.get("sandbox_verdicts") or {}
            sandbox_items: list[tuple[int, str, str]] = []
            if isinstance(raw_sandboxes, dict):
                for sb_key, sb_val in raw_sandboxes.items():
                    if not isinstance(sb_val, dict):
                        continue
                    cat = str(sb_val.get("category") or "unknown").lower()
                    eng = str(sb_val.get("sandbox_name") or sb_key)
                    rank = 0 if cat == "malicious" else 1 if cat == "suspicious" else 2
                    sandbox_items.append((rank, eng, cat))
            sandbox_items.sort(key=lambda x: (x[0], x[1].lower()))
            sandbox_verdicts = [{"engine": eng, "category": cat} for _, eng, cat in sandbox_items]
            raw_yara = attrs.get("crowdsourced_yara_results") or []
            crowdsourced_yara = _dedupe_strs(
                [
                    y.get("rule_name")
                    for y in raw_yara
                    if isinstance(y, dict) and y.get("rule_name")
                ],
                limit=5,
            )
            sha256_val = attrs.get("sha256") or (clean_val if len(clean_val) == 64 else None)
            vt_link = f"https://www.virustotal.com/gui/file/{sha256_val}" if sha256_val else None
            details: dict[str, Any] = {}
            meta = {
                "md5": attrs.get("md5"),
                "sha1": attrs.get("sha1"),
                "sha256": attrs.get("sha256"),
                "size": attrs.get("size"),
                "type_description": attrs.get("type_description"),
                "meaningful_name": attrs.get("meaningful_name"),
            }
        else:
            threat_label = None
            raw_vendor_cats = attrs.get("categories") or {}
            if isinstance(raw_vendor_cats, dict):
                categories = _dedupe_strs(list(raw_vendor_cats.values()), limit=8)
            elif isinstance(raw_vendor_cats, list):
                categories = _dedupe_strs(raw_vendor_cats, limit=8)
            else:
                categories = []
            sandbox_verdicts = []
            crowdsourced_yara = []
            vt_link = default_link
            meta = {}

            if indicator_type == "url":
                details = {
                    "final_url": attrs.get("last_final_url"),
                    "title": attrs.get("title"),
                    "http_status": attrs.get("last_http_response_code"),
                }
            elif indicator_type == "domain":
                raw_dns = attrs.get("last_dns_records") or []
                dns_records = [
                    {
                        "type": str(rec.get("type", "")),
                        "value": str(rec.get("value", "")),
                        "ttl": rec.get("ttl"),
                    }
                    for rec in raw_dns[:5]
                    if isinstance(rec, dict) and rec.get("value")
                ]
                details = {
                    "registrar": attrs.get("registrar"),
                    "creation_date": _iso_from_ts(attrs.get("creation_date")),
                    "dns_records": dns_records,
                }
            else:
                details = {
                    "asn": attrs.get("asn"),
                    "as_owner": attrs.get("as_owner"),
                    "country": attrs.get("country"),
                    "network": attrs.get("network"),
                }

        result = {
            "status": "ok",
            "malicious": int(stats.get("malicious", 0)),
            "suspicious": int(stats.get("suspicious", 0)),
            "harmless": int(stats.get("harmless", 0)),
            "undetected": int(stats.get("undetected", 0)),
            "reputation": reputation_int,
            "threat_label": str(threat_label) if threat_label else None,
            "top_engines": top_engines,
            "behavior_tags": behavior_tags,
            "threat_categories": categories,
            "sandbox_verdicts": sandbox_verdicts,
            "crowdsourced_yara": crowdsourced_yara,
            "vt_link": vt_link,
            "details": details,
            "first_seen": _iso_from_ts(
                attrs.get("first_submission_date") or attrs.get("creation_date")
            ),
            "last_analysis": _iso_from_ts(
                attrs.get("last_analysis_date") or attrs.get("last_modification_date")
            ),
            "cached": False,
            "_meta": meta,
        }
        active_cache.set(cache_key, result)
        return result

    except httpx.TimeoutException:
        logger.warning("virustotal_timeout", indicator_type=indicator_type)
        return {"status": "error", "message": "VirusTotal lookup timed out (10s)."}
    except (httpx.HTTPStatusError, httpx.RequestError, ValueError) as exc:
        logger.error("virustotal_request_failed", indicator_type=indicator_type, error=str(exc))
        return {"status": "error", "message": f"VirusTotal lookup failed: {exc}"}


async def lookup_hash(
    file_hash: str,
    *,
    api_key: str | None = None,
    cache: TTLCache | None = None,
    limiter: QuotaLimiter | None = None,
    client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Convenience wrapper preserving hash-lookup signature."""
    return await lookup_indicator(
        "hash",
        file_hash,
        api_key=api_key,
        cache=cache,
        limiter=limiter,
        client=client,
    )
