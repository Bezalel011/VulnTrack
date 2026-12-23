"""VulnTrack FastAPI application entry point."""

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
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
            "VulnTrack – Intelligent Vulnerability Management Platform API. "
            "Includes health diagnostics (Phase 1), authentication/RBAC (Phase 2), "
            "asset management & target authorization (Phase 3), OWASP ZAP scanning (Phase 4), "
            "and vulnerability detection, classification, deduplication & CVSS risk assessment (Phase 5)."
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
