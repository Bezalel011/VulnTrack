"""Business logic for service health and database readiness checks."""

from datetime import datetime, timezone

from app.database.redis_client import check_redis_connection
from app.database.session import check_database_connection
from app.schemas.health import DatabaseHealth, HealthResponse, ReadinessResponse, RedisHealth
from app.utils.config import Settings


def get_liveness_status(settings: Settings) -> HealthResponse:
    """Return lightweight API liveness metadata."""
    return HealthResponse(
        status="ok",
        service=settings.app_name,
        version=settings.app_version,
        environment=settings.app_env,
        timestamp=datetime.now(timezone.utc),
    )


def get_readiness_status(settings: Settings) -> ReadinessResponse:
    """Probe backing PostgreSQL and Redis services and return readiness status."""
    db_result = check_database_connection()
    db_health = DatabaseHealth(**db_result)
    redis_result = check_redis_connection()
    redis_health = RedisHealth(**redis_result)
    # PostgreSQL is required for API readiness; Redis becomes mandatory in Phase 4 (Celery scans).
    overall_status = "ready" if db_health.status == "connected" else "degraded"
    return ReadinessResponse(
        status=overall_status,
        service=settings.app_name,
        version=settings.app_version,
        environment=settings.app_env,
        api_prefix=settings.api_v1_prefix,
        timestamp=datetime.now(timezone.utc),
        database=db_health,
        redis=redis_health,
    )
