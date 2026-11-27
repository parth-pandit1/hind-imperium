"""Tests for Celery analysis pipeline execution."""

from pathlib import Path
from app.db.session import SessionLocal
from app.models.scan import Scan
from app.workers.tasks import analyze_file


def test_analyze_file_pipeline_execution(eicar_file: Path):
    """Pipeline progresses through all stages and sets status to done."""
    db = SessionLocal()
    scan = Scan(
        filename="eicar.com",
        size=len(eicar_file.read_bytes()),
        sha256="",
        status="queued",
        progress_stage="queued",
        file_path=str(eicar_file),
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    scan_id = str(scan.id)
    db.close()

    # Run Celery pipeline task in eager mode
    result = analyze_file(scan_id, str(eicar_file), "eicar.com")
    assert result is not None
    assert result["score"]["severity"] == "critical"
    assert result["score"]["value"] >= 80

    # Verify database updates
    db2 = SessionLocal()
    updated = db2.query(Scan).filter(Scan.id == scan_id).first()
    assert updated is not None
    assert updated.status == "done"
    assert updated.progress_stage == "done"
    assert len(updated.sha256) == 64
    assert updated.result is not None
    db2.close()
