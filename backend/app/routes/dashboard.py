"""Security dashboard analytics API routes (Phase 6)."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.user import User
from app.schemas.dashboard import (
    AssetRiskOverviewItem,
    DashboardRecentScanItem,
    DashboardRecentVulnerabilityItem,
    DashboardSummaryResponse,
    SeverityDistributionItem,
)
from app.security.dependencies import get_current_user
from app.services.dashboard_service import (
    get_asset_risk_overview,
    get_dashboard_summary,
    get_recent_scans,
    get_recent_vulnerabilities,
    get_severity_distribution,
)

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


@router.get(
    "/summary",
    response_model=DashboardSummaryResponse,
    summary="Get aggregated asset, scan, and vulnerability summary counts",
)
def dashboard_summary(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> DashboardSummaryResponse:
    return get_dashboard_summary(db, current_user)


@router.get(
    "/severity-distribution",
    response_model=list[SeverityDistributionItem],
    summary="Get SQL-aggregated vulnerability severity distribution",
)
def dashboard_severity_distribution(
    include_informational: bool = Query(default=False),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[SeverityDistributionItem]:
    return get_severity_distribution(
        db,
        current_user,
        include_informational=include_informational,
    )


@router.get(
    "/recent-scans",
    response_model=list[DashboardRecentScanItem],
    summary="Get recent vulnerability scans with deduplicated vulnerability counts",
)
def dashboard_recent_scans(
    limit: int = Query(default=5, ge=1, le=25),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[DashboardRecentScanItem]:
    return get_recent_scans(db, current_user, limit=limit)


@router.get(
    "/recent-vulnerabilities",
    response_model=list[DashboardRecentVulnerabilityItem],
    summary="Get most recently detected vulnerabilities",
)
def dashboard_recent_vulnerabilities(
    limit: int = Query(default=5, ge=1, le=25),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[DashboardRecentVulnerabilityItem]:
    return get_recent_vulnerabilities(db, current_user, limit=limit)


@router.get(
    "/asset-risk",
    response_model=list[AssetRiskOverviewItem],
    summary="Get asset-wise vulnerability breakdown and highest existing risk priority",
)
def dashboard_asset_risk(
    limit: int = Query(default=10, ge=1, le=50),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[AssetRiskOverviewItem]:
    return get_asset_risk_overview(db, current_user, limit=limit)
