"""Ollama HTTP client for local LLM inference."""

from typing import Any

import httpx
import structlog

from app.core.config import settings

logger = structlog.get_logger(__name__)


async def generate(prompt: str, *, model: str | None = None) -> str:
    """Send a prompt to Ollama and return the generated text.

    Returns an error message string if the service is unavailable.
    """
    model = model or settings.OLLAMA_MODEL

    try:
        async with httpx.AsyncClient(timeout=120.0) as client:
            response = await client.post(
                f"{settings.OLLAMA_BASE_URL}/api/generate",
                json={"model": model, "prompt": prompt, "stream": False},
            )
        response.raise_for_status()
        return response.json().get("response", "")

    except Exception as exc:
        logger.error("ollama_error", error=str(exc))
        return f"[AI unavailable: {exc}]"
