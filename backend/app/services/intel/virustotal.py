"""VirusTotal API v3 — hash lookup only (no file upload)."""

from typing import Any

import httpx
import structlog

from app.core.config import settings
from app.core.rate_limiting import vt_rate_limiter

logger = structlog.get_logger(__name__)

VT_BASE_URL = "https://www.virustotal.com/api/v3"


async def lookup_hash(sha256: str) -> dict[str, Any]:
    """Look up a SHA256 hash on VirusTotal.

    Returns detection stats or an 'unavailable' status if the API
    key is missing, rate-limited, or the request fails.
    """
    if not settings.VIRUSTOTAL_API_KEY:
        return {"status": "unavailable", "reason": "API key not configured"}

    if not vt_rate_limiter.consume():
        logger.warning("virustotal_rate_limited", sha256=sha256)
        return {"status": "unavailable", "reason": "rate limit exceeded"}

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.get(
                f"{VT_BASE_URL}/files/{sha256}",
                headers={"x-apikey": settings.VIRUSTOTAL_API_KEY},
            )

        if response.status_code == 404:
            return {"status": "not_found"}

        response.raise_for_status()
        data = response.json()
        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})

        return {
            "status": "found",
            "stats": stats,
            "positives": stats.get("malicious", 0) + stats.get("suspicious", 0),
            "total": sum(stats.values()),
        }

    except Exception as exc:
        logger.error("virustotal_error", sha256=sha256, error=str(exc))
        return {"status": "unavailable", "reason": str(exc)}
