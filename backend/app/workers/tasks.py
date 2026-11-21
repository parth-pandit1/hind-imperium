"""Celery task definitions — scan orchestration."""

import structlog

from app.workers.celery_app import celery

logger = structlog.get_logger(__name__)


@celery.task(bind=True, name="scan.analyze")
def analyze_file(self, scan_id: str) -> dict:
    """Run the full analysis pipeline on an uploaded file.

    Placeholder — full implementation in Phase 2.
    """
    logger.info("analyze_file_started", scan_id=scan_id, task_id=self.request.id)
    return {"scan_id": scan_id, "status": "completed"}
