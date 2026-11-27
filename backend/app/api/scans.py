"""Scans router — upload, hash lookup, and scan telemetry retrieval."""

import hashlib
import re
import uuid
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.core.config import settings
from app.db.session import get_db
from app.models.scan import Scan
from app.schemas.scan import (
    GlobalStats,
    HashLookupRequest,
    ScanListResponse,
    ScanResponse,
)
from app.workers.tasks import analyze_file

router = APIRouter(tags=["scans"])

HEX_RE = re.compile(r"^[a-fA-F0-9]+$")


def validate_hash_string(h: str) -> str:
    """Validate that a string is a valid SHA256, SHA1, or MD5 hex digest."""
    clean = h.strip().lower()
    if len(clean) not in {32, 40, 64} or not HEX_RE.match(clean):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid hash format. Enter a valid SHA256 (64 hex), SHA1 (40 hex), or MD5 (32 hex).",
        )
    return clean


# ── POST /scans (File Upload) ──────────────────────────────────────────────────
@router.post(
    "/scans",
    status_code=status.HTTP_202_ACCEPTED,
    response_model=dict[str, str],
)
async def upload_scan(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    """Upload a file sample for asynchronous static analysis (max 32 MB)."""
    max_bytes = settings.MAX_UPLOAD_SIZE_MB * 1024 * 1024
    upload_dir = Path(settings.UPLOAD_DIR)
    upload_dir.mkdir(parents=True, exist_ok=True)

    # Save to isolated directory with random UUID filename (never execute, .sample prevents host AV interference)
    stored_name = f"{uuid.uuid4().hex}.sample"
    stored_path = upload_dir / stored_name

    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    size = 0

    try:
        with open(stored_path, "wb") as f:
            while chunk := await file.read(65536):
                size += len(chunk)
                if size > max_bytes:
                    f.close()
                    stored_path.unlink(missing_ok=True)
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail=f"File exceeds maximum allowed size of {settings.MAX_UPLOAD_SIZE_MB} MB.",
                    )
                md5.update(chunk)
                sha1.update(chunk)
                sha256.update(chunk)
                f.write(chunk)
    except HTTPException:
        raise
    except Exception as e:
        stored_path.unlink(missing_ok=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to process file stream: {e}",
        ) from e

    if size == 0:
        stored_path.unlink(missing_ok=True)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="File is empty (0 bytes).",
        )

    # Create Scan database record
    scan = Scan(
        filename=file.filename or "uploaded_sample",
        size=size,
        sha256=sha256.hexdigest(),
        md5=md5.hexdigest(),
        sha1=sha1.hexdigest(),
        status="queued",
        progress_stage="queued",
        file_path=str(stored_path),
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

    # Enqueue background pipeline task
    analyze_file.delay(str(scan.id), str(stored_path), scan.filename)

    return {"id": str(scan.id)}


# ── POST /scans/hash (Hash Lookup) ─────────────────────────────────────────────
@router.post(
    "/scans/hash",
    status_code=status.HTTP_200_OK,
    response_model=dict[str, str],
)
async def lookup_hash(
    payload: HashLookupRequest,
    db: Session = Depends(get_db),
) -> dict[str, str]:
    """Look up an existing scan record by hash or create a local placeholder."""
    clean_hash = validate_hash_string(payload.hash)

    # Look up in database
    existing = (
        db.query(Scan)
        .filter(
            or_(
                Scan.sha256 == clean_hash,
                Scan.md5 == clean_hash,
                Scan.sha1 == clean_hash,
            )
        )
        .order_by(Scan.created_at.desc())
        .first()
    )

    if existing:
        return {"id": str(existing.id)}

    # If unknown locally, create a record with local info placeholder
    sha256_val = clean_hash if len(clean_hash) == 64 else ""
    md5_val = clean_hash if len(clean_hash) == 32 else ""
    sha1_val = clean_hash if len(clean_hash) == 40 else ""

    scan = Scan(
        filename=f"query_{clean_hash[:8]}",
        size=0,
        sha256=sha256_val,
        md5=md5_val,
        sha1=sha1_val,
        status="done",
        progress_stage="done",
        result={
            "size": 0,
            "md5": md5_val,
            "sha1": sha1_val,
            "filetype": {"detected": "Unknown (Hash Query)", "extension_mismatch": False},
            "score": {"value": 0, "severity": "clean", "factors": []},
            "entropy": {"overall": 0.0, "sections": []},
            "pe": None,
            "strings": [],
            "yara": [],
            "iocs": {"ips": [], "domains": [], "urls": [], "emails": [], "registry_keys": [], "file_paths": []},
            "intel": {
                "virustotal": {"status": "not_found"},
                "malwarebazaar": {"status": "not_found"},
            },
            "ai": {
                "status": "unavailable",
                "summary": "No historical telemetry or sample found for this hash query.",
                "behaviors": [],
                "why_suspicious": [],
                "likely_family": None,
                "recommended_actions": [],
            },
        },
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

    return {"id": str(scan.id)}


# ── GET /scans/{id} (Fetch Report) ─────────────────────────────────────────────
@router.get(
    "/scans/{scan_id}",
    response_model=ScanResponse,
)
async def get_scan_report(
    scan_id: str,
    db: Session = Depends(get_db),
) -> ScanResponse:
    """Fetch full scan report telemetry by UUID."""
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan report not found",
        )
    return ScanResponse.from_scan_model(scan)


# ── GET /scans (List Past Scans) ───────────────────────────────────────────────
@router.get(
    "/scans",
    response_model=ScanListResponse,
)
async def list_scans(
    severity: str | None = Query(None, description="Filter by severity level or 'all'"),
    page: int = Query(1, ge=1),
    limit: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db),
) -> ScanListResponse:
    """List recent scan telemetry with optional severity filtering and pagination."""
    all_scans = db.query(Scan).order_by(Scan.created_at.desc()).all()

    # Filter by severity if requested
    filtered = []
    for s in all_scans:
        if severity and severity != "all":
            scan_sev = (s.result or {}).get("score", {}).get("severity", "clean")
            if scan_sev.lower() != severity.lower():
                continue
        filtered.append(s)

    total = len(filtered)
    start = (page - 1) * limit
    paginated = filtered[start : start + limit]

    items = [ScanResponse.from_scan_model(s) for s in paginated]
    return ScanListResponse(items=items, total=total)


# ── GET /stats (Global Telemetry Stats) ─────────────────────────────────────────
@router.get(
    "/stats",
    response_model=GlobalStats,
)
async def get_global_stats(
    db: Session = Depends(get_db),
) -> GlobalStats:
    """Fetch platform aggregate metrics."""
    scans = db.query(Scan).all()
    total_scans = len(scans)

    threats = 0
    durations: list[float] = []

    for s in scans:
        score_val = (s.result or {}).get("score", {}).get("value", 0)
        if score_val >= 30:
            threats += 1

        if s.completed_at and s.created_at:
            duration = (s.completed_at - s.created_at).total_seconds()
            if duration > 0:
                durations.append(duration)

    avg_seconds = round(sum(durations) / len(durations), 1) if durations else 2.5

    return GlobalStats(
        total_scans=total_scans,
        threats_detected=threats,
        avg_seconds=avg_seconds,
    )
