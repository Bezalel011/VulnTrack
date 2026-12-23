"""Health and readiness API routes."""

from fastapi import APIRouter, Response, status

from app.schemas.health import HealthResponse, ReadinessResponse
from app.services.system_status import get_liveness_status, get_readiness_status
from app.utils.config import get_settings

router = APIRouter(prefix="/health", tags=["Health"])


@router.get(
    "",
    response_model=HealthResponse,
    summary="API liveness check",
    description="Confirms the VulnTrack FastAPI service is running and responding to requests.",
)
def liveness_check() -> HealthResponse:
    settings = get_settings()
    return get_liveness_status(settings)


@router.get(
    "/ready",
    response_model=ReadinessResponse,
    responses={
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "model": ReadinessResponse,
            "description": "Database dependency is unreachable",
        }
    },
    summary="API and PostgreSQL readiness check",
    description=(
        "Executes a live query against the configured PostgreSQL database. "
        "Returns HTTP 200 when connected, or HTTP 503 when degraded."
    ),
)
def readiness_check(response: Response) -> ReadinessResponse:
    settings = get_settings()
    readiness = get_readiness_status(settings)
    if readiness.status != "ready":
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return readiness
