"""Scans router — file upload and results retrieval."""

from fastapi import APIRouter

router = APIRouter(prefix="/scans", tags=["scans"])


@router.get("/")
async def list_scans() -> dict[str, str]:
    """List recent scans (placeholder)."""
    return {"message": "scans endpoint — coming in Phase 2"}
