"""Celery application configuration."""

from celery import Celery
from celery.schedules import crontab

from app.core.config import settings

celery = Celery(
    "hind_imperium",
    broker=settings.REDIS_URL,
    backend=settings.REDIS_URL,
)

celery.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    broker_connection_retry_on_startup=True,
    # Periodic tasks (Celery Beat)
    beat_schedule={
        "cleanup-old-uploads-every-hour": {
            "task": "scan.cleanup_old_uploads",
            "schedule": 3600.0,  # every hour
        },
    },
)

celery.autodiscover_tasks(["app.workers"])
