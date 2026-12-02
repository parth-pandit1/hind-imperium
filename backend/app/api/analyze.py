"""Stateless streaming analysis API routes."""

import hashlib
import json
import tempfile
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, File, HTTPException, Request, UploadFile, status
from fastapi.responses import StreamingResponse

from app.core.config import settings
from app.core.rate_limiting import ip_rate_limiter
from app.schemas.scan import IndicatorLookupRequest
from app.services.analysis.classifier import (
    IndicatorType,
    IndicatorValidationError,
    PrivateIndicatorError,
    classify_indicator,
)
from app.services.pipeline import stream_file_analysis, stream_indicator_analysis

router = APIRouter(tags=["analyze"])

STREAM_HEADERS = {
    "X-Accel-Buffering": "no",
    "Cache-Control": "no-cache",
}


def _client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for")
    if xff:
        first = xff.split(",")[0].strip()
        if first:
            return first
    return request.client.host if request.client else "unknown"


def _enforce_ip_limit(request: Request, scope: str, limit: int) -> None:
    ip = _client_ip(request)
    allowed, retry_after = ip_rate_limiter.check(scope, ip, limit)
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Rate limit exceeded for {scope} analysis. Try again in {retry_after}s.",
            headers={"Retry-After": str(retry_after)},
        )


async def _private_address_stream(message: str) -> AsyncIterator[str]:
    yield json.dumps(
        {"type": "error", "code": "private_address", "message": message},
        separators=(",", ":"),
    ) + "\n"


def _handle_indicator_request(
    request: Request,
    value: str,
    expected_type: IndicatorType | None = None,
) -> StreamingResponse:
    """Enforce IP quota, classify indicator (with optional type lock), and stream NDJSON."""
    _enforce_ip_limit(request, "indicator", limit=20)
    try:
        classified = classify_indicator(value, expected_type=expected_type)
    except PrivateIndicatorError as exc:
        return StreamingResponse(
            _private_address_stream(str(exc)),
            media_type="application/x-ndjson",
            headers=STREAM_HEADERS,
        )
    except IndicatorValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    return StreamingResponse(
        stream_indicator_analysis(classified),
        media_type="application/x-ndjson",
        headers=STREAM_HEADERS,
    )


@router.post("/analyze/indicator")
async def analyze_indicator(
    request: Request,
    payload: IndicatorLookupRequest,
) -> StreamingResponse:
    """Validate/classify indicator (hash/URL/domain/IP) and stream stateless NDJSON."""
    return _handle_indicator_request(request, payload.value, expected_type=payload.expected_type)


@router.post("/analyze/hash")
async def analyze_hash(
    request: Request,
    payload: IndicatorLookupRequest,
) -> StreamingResponse:
    """Validate an MD5/SHA1/SHA256 hash and stream stateless NDJSON."""
    return _handle_indicator_request(request, payload.value, expected_type="hash")


@router.post("/analyze/ip")
async def analyze_ip(
    request: Request,
    payload: IndicatorLookupRequest,
) -> StreamingResponse:
    """Validate a public IPv4/IPv6 address and stream stateless NDJSON."""
    return _handle_indicator_request(request, payload.value, expected_type="ip")


@router.post("/analyze/domain")
async def analyze_domain(
    request: Request,
    payload: IndicatorLookupRequest,
) -> StreamingResponse:
    """Validate a public domain name and stream stateless NDJSON."""
    return _handle_indicator_request(request, payload.value, expected_type="domain")


@router.post("/analyze/url")
async def analyze_url(
    request: Request,
    payload: IndicatorLookupRequest,
) -> StreamingResponse:
    """Validate an http:// or https:// URL and stream stateless NDJSON."""
    return _handle_indicator_request(request, payload.value, expected_type="url")


@router.post("/analyze/file")
async def analyze_file(
    request: Request,
    file: Annotated[UploadFile, File()],
) -> StreamingResponse:
    """Stream upload to an isolated temp file (max 32MB), analyze statically, and purge."""
    _enforce_ip_limit(request, "file", limit=5)

    max_bytes = settings.MAX_UPLOAD_SIZE_MB * 1024 * 1024
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    size = 0
    temp_path: Path | None = None

    try:
        with tempfile.NamedTemporaryFile(delete=False, prefix="hind_", suffix=".sample") as tmp:
            temp_path = Path(tmp.name)
            while chunk := await file.read(65536):
                size += len(chunk)
                if size > max_bytes:
                    raise HTTPException(
                        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                        detail=f"File exceeds {settings.MAX_UPLOAD_SIZE_MB} MB limit.",
                    )
                md5.update(chunk)
                sha1.update(chunk)
                sha256.update(chunk)
                tmp.write(chunk)
    except HTTPException:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)
        raise
    except Exception as exc:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to ingest uploaded stream: {exc}",
        ) from exc

    if size == 0:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="File is empty (0 bytes).",
        )

    precomputed: dict[str, str | int] = {
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
        "size": size,
    }

    return StreamingResponse(
        stream_file_analysis(temp_path, file.filename or "sample", precomputed_hashes=precomputed),
        media_type="application/x-ndjson",
        headers=STREAM_HEADERS,
    )
