"""Celery task definitions — scan pipeline orchestration and file cleanup."""

import datetime
import time
from pathlib import Path
from typing import Any
import structlog

from app.core.config import settings
from app.db.session import SessionLocal
from app.models.scan import Scan
from app.services.analysis.entropy import analyze_entropy
from app.services.analysis.filetype import detect_filetype
from app.services.analysis.hashing import compute_hashes
from app.services.analysis.iocs import extract_iocs
from app.services.analysis.pe import analyze_pe
from app.services.analysis.scoring import calculate_threat_score
from app.services.analysis.strings import extract_strings
from app.services.analysis.yara import scan_with_yara
from app.workers.celery_app import celery

logger = structlog.get_logger(__name__)


def execute_pipeline_step(
    scan: Scan,
    db: Any,
    stage_name: str,
    func: Any,
    *args: Any,
    **kwargs: Any,
) -> tuple[Any, str | None]:
    """Execute a single pipeline step with error resilience and progress updates."""
    scan.progress_stage = stage_name
    db.commit()

    try:
        result = func(*args, **kwargs)
        return result, None
    except Exception as e:
        import traceback
        traceback.print_exc()
        logger.error(
            "pipeline_step_failed",
            stage=stage_name,
            scan_id=str(scan.id),
            error=str(e),
        )
        return None, f"{stage_name}: {e}"


@celery.task(bind=True, name="scan.analyze")
def analyze_file(
    self: Any,
    scan_id: str,
    file_path_str: str,
    original_filename: str,
) -> dict[str, Any]:
    """Run the complete deterministic analysis pipeline on an uploaded sample."""
    file_path = Path(file_path_str)
    logger.info("analysis_pipeline_started", scan_id=scan_id, file=original_filename)

    db = SessionLocal()
    try:
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if not scan:
            logger.error("scan_record_not_found", scan_id=scan_id)
            return {"error": "Scan record not found"}

        if not file_path.exists():
            scan.status = "failed"
            scan.progress_stage = "failed"
            scan.error = f"Payload missing at {file_path}"
            db.commit()
            return {"error": scan.error}

        scan.status = "running"
        step_errors: list[str] = []

        # 1. Hashing
        hashes, err = execute_pipeline_step(scan, db, "hashing", compute_hashes, file_path)
        if hashes:
            scan.sha256 = hashes["sha256"]
            scan.md5 = hashes["md5"]
            scan.sha1 = hashes["sha1"]
            scan.size = hashes["size"]
        elif scan.sha256 and scan.md5:
            # Fall back to stream hashes if disk hashing hit an OS lock
            hashes = {
                "sha256": scan.sha256,
                "md5": scan.md5,
                "sha1": scan.sha1,
                "size": scan.size or 0,
            }
        if err and not hashes:
            step_errors.append(err)

        # 2. Filetype detection
        filetype, err = execute_pipeline_step(
            scan, db, "filetype", detect_filetype, file_path, original_filename
        )
        if err:
            step_errors.append(err)
            filetype = {"detected": "unknown", "extension_mismatch": False}

        # 3. PE parsing
        pe, err = execute_pipeline_step(scan, db, "pe", analyze_pe, file_path)
        if err:
            step_errors.append(err)

        # 4. Entropy calculation
        entropy, err = execute_pipeline_step(
            scan, db, "entropy", analyze_entropy, file_path, pe.get("sections") if pe else None
        )
        if err:
            step_errors.append(err)
            entropy = {"overall": 0.0, "sections": []}

        # 5. Printable strings extraction
        strings, err = execute_pipeline_step(scan, db, "strings", extract_strings, file_path, 500)
        if err:
            step_errors.append(err)
            strings = []

        # 6. YARA scanning
        yara_matches, err = execute_pipeline_step(scan, db, "yara", scan_with_yara, file_path, 15)
        if err:
            step_errors.append(err)
            yara_matches = []

        # 7. IOC extraction
        iocs, err = execute_pipeline_step(scan, db, "iocs", extract_iocs, file_path)
        if err:
            step_errors.append(err)
            iocs = {
                "ips": [], "domains": [], "urls": [], "emails": [],
                "registry_keys": [], "file_paths": []
            }

        # 8. Threat scoring
        intermediate_analysis = {
            "yara": yara_matches,
            "pe": pe,
            "entropy": entropy,
            "iocs": iocs,
        }
        score, err = execute_pipeline_step(
            scan, db, "scoring", calculate_threat_score, intermediate_analysis
        )
        if err:
            step_errors.append(err)
            score = {"value": 0, "severity": "clean", "factors": []}

        # Assemble full result matching frontend contract
        final_result = {
            "size": scan.size,
            "md5": scan.md5,
            "sha1": scan.sha1,
            "filetype": {
                "detected": filetype.get("detected", "unknown"),
                "extension_mismatch": bool(filetype.get("extension_mismatch", False)),
            },
            "score": score,
            "entropy": entropy,
            "pe": pe,
            "strings": strings,
            "yara": yara_matches,
            "iocs": iocs,
            "intel": {
                "virustotal": {"status": "disabled"},
                "malwarebazaar": {"status": "disabled"},
            },
            "ai": {
                "status": "unavailable",
                "summary": "AI reasoning is pending or disabled.",
                "behaviors": [],
                "why_suspicious": [],
                "likely_family": None,
                "recommended_actions": [],
            },
            "error": "; ".join(step_errors) if step_errors else None,
        }

        scan.result = final_result
        scan.status = "done"
        scan.progress_stage = "done"
        scan.completed_at = datetime.datetime.now(datetime.timezone.utc)
        if step_errors:
            scan.error = "; ".join(step_errors)

        db.commit()
        logger.info(
            "analysis_pipeline_completed",
            scan_id=scan_id,
            score=score.get("value"),
            severity=score.get("severity"),
        )
        return final_result

    except Exception as e:
        logger.exception("pipeline_fatal_error", scan_id=scan_id, error=str(e))
        scan.status = "failed"
        scan.progress_stage = "failed"
        scan.error = f"Fatal pipeline failure: {e}"
        db.commit()
        return {"error": str(e)}
    finally:
        db.close()


@celery.task(name="scan.cleanup_old_uploads")
def cleanup_old_uploads() -> dict[str, int]:
    """Delete uploaded files older than 24 hours while keeping the database records."""
    upload_dir = Path(settings.UPLOAD_DIR)
    if not upload_dir.exists():
        return {"deleted_files": 0}

    now = time.time()
    max_age_seconds = settings.FILE_RETENTION_HOURS * 3600
    deleted_count = 0

    for file_path in upload_dir.iterdir():
        if file_path.is_file():
            try:
                age = now - file_path.stat().st_mtime
                if age > max_age_seconds:
                    file_path.unlink(missing_ok=True)
                    deleted_count += 1
            except Exception as e:
                logger.warning("cleanup_file_failed", file=str(file_path), error=str(e))

    logger.info("cleanup_sweep_completed", deleted_files=deleted_count)
    return {"deleted_files": deleted_count}
