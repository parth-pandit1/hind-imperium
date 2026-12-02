"""Stateless streaming analysis API routes."""

import hashlib
import re
import tempfile
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, File, HTTPException, Request, UploadFile, status
from fastapi.responses import StreamingResponse

from app.core.config import settings
from app.core.rate_limiting import ip_rate_limiter
from app.schemas.scan import HashLookupRequest
from app.services.pipeline import stream_file_analysis, stream_hash_analysis

router = APIRouter(tags=["analyze"])

HEX_RE = re.compile(r"^[a-f0-9]+$")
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


def _validate_hash(raw_hash: str) -> str:
    clean = raw_hash.strip().lower()
    if len(clean) not in {32, 40, 64} or not HEX_RE.match(clean):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid hash. Enter a 32-char MD5, 40-char SHA1, or 64-char SHA256 hex string.",
        )
    return clean


@router.post("/analyze/hash")
async def analyze_hash(
    request: Request,
    payload: HashLookupRequest,
) -> StreamingResponse:
    """Validate hash and stream stateless threat-intel analysis over NDJSON."""
    _enforce_ip_limit(request, "hash", limit=20)
    clean_hash = _validate_hash(payload.hash)
    return StreamingResponse(
        stream_hash_analysis(clean_hash),
        media_type="application/x-ndjson",
        headers=STREAM_HEADERS,
    )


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
