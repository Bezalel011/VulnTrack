"""API v1 router aggregation."""

from fastapi import APIRouter

from app.routes.assets import router as assets_router
from app.routes.audit_logs import router as audit_logs_router
from app.routes.auth import router as auth_router
from app.routes.dashboard import router as dashboard_router
from app.routes.health import router as health_router
from app.routes.notifications import router as notifications_router
from app.routes.remediation import router as remediation_router
from app.routes.reports import router as reports_router
from app.routes.scans import router as scans_router
from app.routes.users import router as users_router
from app.routes.vulnerabilities import router as vulnerabilities_router

api_v1_router = APIRouter()
api_v1_router.include_router(health_router)
api_v1_router.include_router(auth_router)
api_v1_router.include_router(users_router)
api_v1_router.include_router(assets_router)
api_v1_router.include_router(scans_router)
api_v1_router.include_router(vulnerabilities_router)
api_v1_router.include_router(dashboard_router)
api_v1_router.include_router(remediation_router)
api_v1_router.include_router(reports_router)
api_v1_router.include_router(notifications_router)
api_v1_router.include_router(audit_logs_router)
