"""URLhaus API (abuse.ch) client — URL and host (domain/IP) lookups only."""

from typing import Any, Literal

import httpx
import structlog

from app.core.cache import TTLCache, intel_cache
from app.core.config import settings

logger = structlog.get_logger(__name__)

URLHAUS_URL_ENDPOINT = "https://urlhaus-api.abuse.ch/v1/url/"
URLHAUS_HOST_ENDPOINT = "https://urlhaus-api.abuse.ch/v1/host/"


def _dedupe_strs(items: list[Any], limit: int = 8) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for raw in items:
        s = str(raw).strip()
        if s and s not in seen:
            seen.add(s)
            out.append(s)
            if len(out) >= limit:
                break
    return out


async def lookup_indicator(
    indicator_type: Literal["url", "domain", "ip"],
    value: str,
    *,
    auth_key: str | None = None,
    cache: TTLCache | None = None,
    client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Query URLhaus for URL or host (domain/IP) with 24h TTL cache."""
    key = settings.abusech_key if auth_key is None else auth_key
    active_cache = intel_cache if cache is None else cache

    if not key:
        return {
            "status": "unconfigured",
            "listed": False,
            "message": "ABUSECH_AUTH_KEY is not configured.",
        }

    is_url = indicator_type == "url"
    endpoint = URLHAUS_URL_ENDPOINT if is_url else URLHAUS_HOST_ENDPOINT
    form_data = {"url": value} if is_url else {"host": value}
    cache_key = f"uh:{indicator_type}:{value}"

    cached = active_cache.get(cache_key)
    if cached is not None:
        cached["cached"] = True
        return cached

    try:
        headers = {"Auth-Key": key}
        if client is not None:
            response = await client.post(endpoint, data=form_data, headers=headers, timeout=10.0)
        else:
            async with httpx.AsyncClient(timeout=10.0) as owned_client:
                response = await owned_client.post(endpoint, data=form_data, headers=headers)

        if response.status_code == 429:
            logger.warning("urlhaus_http_429", indicator=value)
            return {
                "status": "quota_reached",
                "listed": False,
                "message": "URLhaus rate limit reached (HTTP 429).",
            }

        if response.status_code in {401, 403}:
            logger.warning("urlhaus_auth_rejected", status_code=response.status_code)
            return {
                "status": "error",
                "listed": False,
                "message": (
                    f"ABUSECH_AUTH_KEY was rejected by URLhaus (HTTP {response.status_code})."
                ),
            }

        response.raise_for_status()
        payload = response.json()
        query_status = str(payload.get("query_status", "")).lower()

        result: dict[str, Any]
        if query_status in {"no_results", "not_found"}:
            gui_link = None if is_url else f"https://urlhaus.abuse.ch/host/{value}/"
            result = {
                "status": "not_found",
                "listed": False,
                "message": "Not listed on URLhaus.",
                "urlhaus_link": gui_link,
            }
            active_cache.set(cache_key, result)
            return result

        if query_status != "ok":
            return {
                "status": "error",
                "listed": False,
                "message": f"URLhaus returned status: {query_status or 'unknown'}",
            }

        if is_url:
            raw_payloads = payload.get("payloads") or []
            raw_tags = payload.get("tags") or []
            result = {
                "status": "ok",
                "listed": True,
                "url_status": payload.get("url_status"),
                "threat": payload.get("threat"),
                "tags": _dedupe_strs(list(raw_tags)),
                "date_added": payload.get("date_added"),
                "url_count": 1,
                "payload_count": len(raw_payloads) if isinstance(raw_payloads, list) else 0,
                "blacklists": {},
                "urlhaus_link": payload.get("urlhaus_reference"),
                "cached": False,
            }
        else:
            urls = payload.get("urls") or []
            url_list = urls if isinstance(urls, list) else []
            url_count = int(payload.get("url_count") or len(url_list))
            listed = url_count > 0 or bool(url_list)

            all_tags: list[Any] = []
            threat: str | None = None
            has_online = False
            first_status: str | None = None
            date_added = payload.get("firstseen")

            for u in url_list:
                if not isinstance(u, dict):
                    continue
                ustatus = str(u.get("url_status") or "").lower()
                if ustatus == "online":
                    has_online = True
                if not first_status and ustatus:
                    first_status = ustatus
                if not threat and u.get("threat"):
                    threat = str(u["threat"])
                if not date_added and u.get("date_added"):
                    date_added = u.get("date_added")
                u_tags = u.get("tags")
                if isinstance(u_tags, list):
                    all_tags.extend(u_tags)

            raw_bl = payload.get("blacklists") or {}
            blacklists = (
                {str(k): str(v) for k, v in raw_bl.items()} if isinstance(raw_bl, dict) else {}
            )

            result = {
                "status": "ok" if listed else "not_found",
                "listed": listed,
                "url_status": "online" if has_online else first_status,
                "threat": threat,
                "tags": _dedupe_strs(all_tags),
                "date_added": date_added,
                "url_count": url_count,
                "payload_count": 0,
                "blacklists": blacklists,
                "urlhaus_link": (
                    payload.get("urlhaus_reference") or f"https://urlhaus.abuse.ch/host/{value}/"
                ),
                "cached": False,
            }

        active_cache.set(cache_key, result)
        return result

    except httpx.TimeoutException:
        logger.warning("urlhaus_timeout", indicator=value)
        return {"status": "error", "listed": False, "message": "URLhaus lookup timed out (10s)."}
    except (httpx.HTTPStatusError, httpx.RequestError, ValueError) as exc:
        logger.error("urlhaus_request_failed", indicator=value, error=str(exc))
        return {"status": "error", "listed": False, "message": f"URLhaus lookup failed: {exc}"}
