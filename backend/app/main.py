"""VulnTrack FastAPI application entry point."""

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from app.database.session import check_database_connection
from app.routes import api_v1_router
from app.security.rate_limiter import limiter
from app.utils.config import get_settings
from app.utils.exceptions import register_exception_handlers
from app.utils.logging import configure_logging

settings = get_settings()
configure_logging(settings.log_level)
logger = logging.getLogger("vulntrack.main")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Startup and shutdown hooks."""
    if settings.is_production:
        violations = settings.validate_production_security()
        if violations:
            raise RuntimeError(
                "Insecure production configuration detected: " + "; ".join(violations)
            )
    logger.info(
        "Starting %s v%s (env=%s)",
        settings.app_name,
        settings.app_version,
        settings.app_env,
    )
    db_status = check_database_connection()
    if db_status["status"] == "connected":
        logger.info("Database connected (%s, %s ms)", db_status["dialect"], db_status["latency_ms"])
    else:
        logger.warning("Database not reachable on startup: %s", db_status["error"])
    yield
    logger.info("Shutting down %s", settings.app_name)


def create_app() -> FastAPI:
    """Application factory for testing and ASGI deployment."""
    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=(
            "VulnTrack – Intelligent Vulnerability Management Platform API (Phases 1–9). "
            "Covers health/readiness probes, Argon2id/JWT/RBAC authentication, asset management "
            "and target authorization, OWASP ZAP automated scanning via Celery/Redis, "
            "vulnerability normalization/deduplication/CVSS prioritization, dashboard analytics, "
            "remediation tracking and rescan verification, ReportLab PDF reporting, "
            "persistent notifications, and append-only audit logging."
        ),
        openapi_url=f"{settings.api_v1_prefix}/openapi.json",
        docs_url="/docs",
        redoc_url="/redoc",
        lifespan=lifespan,
    )

    app.state.limiter = limiter

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
    )

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if settings.is_production:
            response.headers.setdefault(
                "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
            )
        return response

    register_exception_handlers(app)

    @app.get("/", tags=["Root"], summary="Service welcome endpoint")
    def root() -> dict[str, str]:
        return {
            "service": settings.app_name,
            "version": settings.app_version,
            "status": "running",
            "docs": "/docs",
            "health": f"{settings.api_v1_prefix}/health",
            "readiness": f"{settings.api_v1_prefix}/health/ready",
        }

    app.include_router(api_v1_router, prefix=settings.api_v1_prefix)
    return app


app = create_app()
