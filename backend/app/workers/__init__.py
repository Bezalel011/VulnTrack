"""Background workers (Celery app and OWASP ZAP scanning tasks)."""

from app.workers.celery_app import celery_app

__all__ = ["celery_app"]
