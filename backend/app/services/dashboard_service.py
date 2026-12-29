"""Database-level dashboard analytics aggregations scoped by RBAC and ownership."""

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session, selectinload

from app.models.asset import Asset
from app.models.scan import Scan, ScanStatus
from app.models.user import User, UserRole
from app.models.vulnerability import (
    RiskPriority,
    Vulnerability,
    VulnerabilityDetection,
    VulnerabilitySeverity,
)
from app.schemas.dashboard import (
    AssetRiskOverviewItem,
    DashboardRecentScanItem,
    DashboardRecentVulnerabilityItem,
    DashboardSummaryResponse,
    SeverityDistributionItem,
)
from app.services.remediation_service import get_remediation_summary
from app.services.vuln_processing.cvss_risk import pick_effective_cvss

_SEVERITY_LABELS: dict[VulnerabilitySeverity, str] = {
    VulnerabilitySeverity.CRITICAL: "Critical",
    VulnerabilitySeverity.HIGH: "High",
    VulnerabilitySeverity.MEDIUM: "Medium",
    VulnerabilitySeverity.LOW: "Low",
    VulnerabilitySeverity.INFORMATIONAL: "Informational",
}

_PRIMARY_SEVERITIES: tuple[VulnerabilitySeverity, ...] = (
    VulnerabilitySeverity.CRITICAL,
    VulnerabilitySeverity.HIGH,
    VulnerabilitySeverity.MEDIUM,
    VulnerabilitySeverity.LOW,
)

_PRIORITY_RANK_MAP: dict[RiskPriority, int] = {
    RiskPriority.INFO: 0,
    RiskPriority.LOW: 1,
    RiskPriority.MEDIUM: 2,
    RiskPriority.HIGH: 3,
    RiskPriority.CRITICAL: 4,
}
_RANK_TO_PRIORITY: dict[int, RiskPriority] = {v: k for k, v in _PRIORITY_RANK_MAP.items()}


def _severity_count_exprs():
    """Shared SQL aggregation expressions for vulnerability severity counts."""
    return (
        func.count(Vulnerability.id).label("total"),
        func.coalesce(
            func.sum(case((Vulnerability.severity == VulnerabilitySeverity.CRITICAL, 1), else_=0)),
            0,
        ).label("critical"),
        func.coalesce(
            func.sum(case((Vulnerability.severity == VulnerabilitySeverity.HIGH, 1), else_=0)),
            0,
        ).label("high"),
        func.coalesce(
            func.sum(case((Vulnerability.severity == VulnerabilitySeverity.MEDIUM, 1), else_=0)),
            0,
        ).label("medium"),
        func.coalesce(
            func.sum(case((Vulnerability.severity == VulnerabilitySeverity.LOW, 1), else_=0)),
            0,
        ).label("low"),
        func.coalesce(
            func.sum(
                case((Vulnerability.severity == VulnerabilitySeverity.INFORMATIONAL, 1), else_=0)
            ),
            0,
        ).label("informational"),
    )


def _priority_rank_expr():
    """SQL CASE expression mapping stored RiskPriority enum to ordinal rank."""
    return case(
        *((Vulnerability.priority == prio, rank) for prio, rank in _PRIORITY_RANK_MAP.items()),
        else_=0,
    )


def _asset_scope_filters(current_user: User) -> list:
    if current_user.role == UserRole.ADMIN:
        return []
    return [Asset.owner_id == current_user.id]


def get_dashboard_summary(db: Session, current_user: User) -> DashboardSummaryResponse:
    """Aggregate asset, completed scan, and vulnerability severity counts in SQL."""
    scope = _asset_scope_filters(current_user)

    total_assets = db.scalar(select(func.count(Asset.id)).where(*scope)) or 0

    completed_scans = (
        db.scalar(
            select(func.count(Scan.id))
            .join(Asset, Scan.asset_id == Asset.id)
            .where(*scope, Scan.status == ScanStatus.COMPLETED)
        )
        or 0
    )

    vuln_row = db.execute(
        select(*_severity_count_exprs())
        .join(Asset, Vulnerability.asset_id == Asset.id)
        .where(*scope)
    ).one()

    rem_summary = get_remediation_summary(db, current_user)
    return DashboardSummaryResponse(
        total_assets=int(total_assets),
        completed_scans=int(completed_scans),
        total_vulnerabilities=int(vuln_row.total),
        critical_vulnerabilities=int(vuln_row.critical),
        high_vulnerabilities=int(vuln_row.high),
        medium_vulnerabilities=int(vuln_row.medium),
        low_vulnerabilities=int(vuln_row.low),
        informational_vulnerabilities=int(vuln_row.informational),
        remediation_available=True,
        remediation_note="Live remediation task tracking aggregated from PostgreSQL.",
        remediation=rem_summary,
    )


def get_severity_distribution(
    db: Session,
    current_user: User,
    *,
    include_informational: bool = False,
) -> list[SeverityDistributionItem]:
    """Return SQL-grouped vulnerability counts ordered from CRITICAL down."""
    scope = _asset_scope_filters(current_user)
    rows = db.execute(
        select(Vulnerability.severity, func.count(Vulnerability.id))
        .join(Asset, Vulnerability.asset_id == Asset.id)
        .where(*scope)
        .group_by(Vulnerability.severity)
    ).all()
    counts = {sev: int(cnt) for sev, cnt in rows}

    ordered = (
        (*_PRIMARY_SEVERITIES, VulnerabilitySeverity.INFORMATIONAL)
        if include_informational
        else _PRIMARY_SEVERITIES
    )
    return [
        SeverityDistributionItem(
            severity=sev,
            label=_SEVERITY_LABELS[sev],
            count=counts.get(sev, 0),
        )
        for sev in ordered
    ]


def get_recent_scans(
    db: Session,
    current_user: User,
    *,
    limit: int = 5,
) -> list[DashboardRecentScanItem]:
    """Return most recent scans with distinct deduplicated vulnerability counts."""
    scope = _asset_scope_filters(current_user)
    vuln_counts_subq = (
        select(
            VulnerabilityDetection.scan_id.label("scan_id"),
            func.count(func.distinct(VulnerabilityDetection.vulnerability_id)).label("vuln_count"),
        )
        .group_by(VulnerabilityDetection.scan_id)
        .subquery()
    )

    stmt = (
        select(
            Scan.id,
            Scan.asset_id,
            Asset.name.label("asset_name"),
            Scan.target_url_snapshot.label("target_url"),
            Scan.scan_type,
            Scan.status,
            Scan.progress,
            Scan.started_at,
            Scan.completed_at,
            Scan.alerts_count,
            func.coalesce(vuln_counts_subq.c.vuln_count, 0).label("vulnerabilities_found"),
        )
        .join(Asset, Scan.asset_id == Asset.id)
        .outerjoin(vuln_counts_subq, vuln_counts_subq.c.scan_id == Scan.id)
        .where(*scope)
        .order_by(Scan.created_at.desc())
        .limit(limit)
    )
    rows = db.execute(stmt).all()
    return [
        DashboardRecentScanItem(
            id=row.id,
            asset_id=row.asset_id,
            asset_name=row.asset_name,
            target_url=row.target_url,
            scan_type=row.scan_type,
            status=row.status,
            progress=row.progress,
            started_at=row.started_at,
            completed_at=row.completed_at,
            alerts_count=int(row.alerts_count),
            vulnerabilities_found=int(row.vulnerabilities_found),
        )
        for row in rows
    ]


def get_recent_vulnerabilities(
    db: Session,
    current_user: User,
    *,
    limit: int = 5,
) -> list[DashboardRecentVulnerabilityItem]:
    """Return most recently detected vulnerabilities scoped by ownership."""
    scope = _asset_scope_filters(current_user)
    stmt = (
        select(Vulnerability)
        .join(Asset, Vulnerability.asset_id == Asset.id)
        .options(
            selectinload(Vulnerability.asset),
            selectinload(Vulnerability.assessments),
        )
        .where(*scope)
        .order_by(Vulnerability.last_detected_at.desc(), Vulnerability.priority_score.desc())
        .limit(limit)
    )
    vulns = list(db.scalars(stmt))

    results: list[DashboardRecentVulnerabilityItem] = []
    for vuln in vulns:
        eff_score, _eff_vec, eff_source = pick_effective_cvss(
            scanner_score=vuln.cvss_score,
            scanner_vector=vuln.cvss_vector,
            scanner_source=vuln.cvss_source,
            assessments=vuln.assessments or [],
        )
        results.append(
            DashboardRecentVulnerabilityItem(
                id=vuln.id,
                title=vuln.title,
                asset_id=vuln.asset_id,
                asset_name=vuln.asset.name,
                severity=vuln.severity,
                category=vuln.category,
                cvss_score=vuln.cvss_score,
                cvss_source=vuln.cvss_source,
                effective_cvss_score=eff_score,
                effective_cvss_source=eff_source,
                priority=vuln.priority,
                priority_score=vuln.priority_score,
                verification_status=vuln.verification_status,
                last_detected_at=vuln.last_detected_at,
            )
        )
    return results


def get_asset_risk_overview(
    db: Session,
    current_user: User,
    *,
    limit: int = 10,
) -> list[AssetRiskOverviewItem]:
    """Aggregate vulnerability counts and highest existing Phase 5 priority per asset in SQL."""
    scope = _asset_scope_filters(current_user)

    total_expr, critical_expr, high_expr, medium_expr, low_expr, info_expr = (
        _severity_count_exprs()
    )
    max_score_expr = func.coalesce(func.max(Vulnerability.priority_score), 0)
    max_prio_rank_expr = func.coalesce(func.max(_priority_rank_expr()), 0)

    stmt = (
        select(
            Asset.id.label("asset_id"),
            Asset.name.label("asset_name"),
            Asset.target_url.label("target_url"),
            Asset.environment.label("environment"),
            Asset.criticality.label("asset_criticality"),
            total_expr.label("total_vulnerabilities"),
            critical_expr.label("critical_count"),
            high_expr.label("high_count"),
            medium_expr.label("medium_count"),
            low_expr.label("low_count"),
            info_expr.label("informational_count"),
            max_score_expr.label("highest_priority_score"),
            max_prio_rank_expr.label("highest_priority_rank"),
        )
        .outerjoin(Vulnerability, Vulnerability.asset_id == Asset.id)
        .where(*scope)
        .group_by(Asset.id, Asset.name, Asset.target_url, Asset.environment, Asset.criticality)
        .order_by(max_prio_rank_expr.desc(), max_score_expr.desc(), total_expr.desc(), Asset.name.asc())
        .limit(limit)
    )
    rows = db.execute(stmt).all()

    items: list[AssetRiskOverviewItem] = []
    for row in rows:
        total = int(row.total_vulnerabilities)
        max_score = int(row.highest_priority_score)
        highest_priority = (
            _RANK_TO_PRIORITY.get(int(row.highest_priority_rank), RiskPriority.INFO)
            if total > 0
            else RiskPriority.INFO
        )
        # Preserve overall risk strictly from stored Phase 5 Vulnerability.priority values
        items.append(
            AssetRiskOverviewItem(
                asset_id=row.asset_id,
                asset_name=row.asset_name,
                target_url=row.target_url,
                environment=row.environment,
                asset_criticality=row.asset_criticality,
                total_vulnerabilities=total,
                critical_count=int(row.critical_count),
                high_count=int(row.high_count),
                medium_count=int(row.medium_count),
                low_count=int(row.low_count),
                informational_count=int(row.informational_count),
                highest_priority=highest_priority,
                highest_priority_score=max_score,
                overall_risk=highest_priority,
            )
        )
    return items
