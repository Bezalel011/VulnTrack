"""Celery application configured with Redis broker/backend and JSON-only serialization."""

from celery import Celery

from app.utils.config import get_settings

settings = get_settings()

celery_app = Celery(
    "vulntrack",
    broker=settings.effective_celery_broker_url,
    backend=settings.effective_celery_result_backend,
    include=["app.workers.scan_tasks"],
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    worker_concurrency=max(1, settings.scan_max_concurrency),
    task_soft_time_limit=max(30, settings.scan_timeout_seconds),
    task_time_limit=max(60, settings.scan_timeout_seconds + 30),
    result_expires=3600,
    broker_connection_retry_on_startup=True,
)
