"""VirusTotal Public API v3 client — hash lookup only (never uploads files)."""

import datetime
from typing import Any

import httpx
import structlog

from app.core.cache import TTLCache, intel_cache
from app.core.config import settings
from app.core.rate_limiting import QuotaLimiter, vt_quota_limiter

logger = structlog.get_logger(__name__)

VT_BASE_URL = "https://www.virustotal.com/api/v3"


def _iso_from_ts(ts: int | float | None) -> str | None:
    if not ts:
        return None
    try:
        return datetime.datetime.fromtimestamp(float(ts), tz=datetime.UTC).isoformat()
    except (ValueError, OSError, OverflowError):
        return None


async def lookup_hash(
    file_hash: str,
    *,
    api_key: str | None = None,
    cache: TTLCache | None = None,
    limiter: QuotaLimiter | None = None,
    client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Look up MD5/SHA1/SHA256 hash on VirusTotal with caching & quota control."""
    clean_hash = file_hash.strip().lower()
    key = settings.VT_API_KEY if api_key is None else api_key
    active_cache = intel_cache if cache is None else cache
    active_limiter = vt_quota_limiter if limiter is None else limiter

    if not key:
        return {
            "status": "unconfigured",
            "message": "VT_API_KEY is not configured.",
        }

    cache_key = f"vt:{clean_hash}"
    cached = active_cache.get(cache_key)
    if cached is not None:
        cached["cached"] = True
        return cached

    allowed, retry_after = active_limiter.consume()
    if not allowed:
        logger.warning("virustotal_quota_reached", hash=clean_hash, retry_after=retry_after)
        return {
            "status": "quota_reached",
            "message": f"VirusTotal quota reached (4/min, 500/day). Retry in ~{retry_after}s.",
        }

    try:
        if client is not None:
            response = await client.get(
                f"{VT_BASE_URL}/files/{clean_hash}",
                headers={"x-apikey": key},
                timeout=10.0,
            )
        else:
            async with httpx.AsyncClient(timeout=10.0) as owned_client:
                response = await owned_client.get(
                    f"{VT_BASE_URL}/files/{clean_hash}",
                    headers={"x-apikey": key},
                )

        result: dict[str, Any]
        if response.status_code == 404:
            result = {"status": "not_found", "message": "Hash not found on VirusTotal."}
            active_cache.set(cache_key, result)
            return result

        if response.status_code == 429:
            logger.warning("virustotal_http_429", hash=clean_hash)
            return {
                "status": "quota_reached",
                "message": "VirusTotal upstream rate limit reached (HTTP 429).",
            }

        response.raise_for_status()
        payload = response.json()
        attrs = payload.get("data", {}).get("attributes", {})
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

        threat_class = attrs.get("popular_threat_classification") or {}
        threat_label = threat_class.get("suggested_threat_label")

        result = {
            "status": "ok",
            "malicious": int(stats.get("malicious", 0)),
            "suspicious": int(stats.get("suspicious", 0)),
            "harmless": int(stats.get("harmless", 0)),
            "undetected": int(stats.get("undetected", 0)),
            "threat_label": str(threat_label) if threat_label else None,
            "top_engines": top_engines,
            "first_seen": _iso_from_ts(attrs.get("first_submission_date")),
            "last_analysis": _iso_from_ts(attrs.get("last_analysis_date")),
            "cached": False,
            "_meta": {
                "md5": attrs.get("md5"),
                "sha1": attrs.get("sha1"),
                "sha256": attrs.get("sha256"),
                "size": attrs.get("size"),
                "type_description": attrs.get("type_description"),
                "meaningful_name": attrs.get("meaningful_name"),
            },
        }
        active_cache.set(cache_key, result)
        return result

    except httpx.TimeoutException:
        logger.warning("virustotal_timeout", hash=clean_hash)
        return {"status": "error", "message": "VirusTotal lookup timed out (10s)."}
    except (httpx.HTTPStatusError, httpx.RequestError, ValueError) as exc:
        logger.error("virustotal_request_failed", hash=clean_hash, error=str(exc))
        return {"status": "error", "message": f"VirusTotal lookup failed: {exc}"}
