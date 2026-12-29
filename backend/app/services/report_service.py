"""Report generation orchestration, safe storage, authorization, and listing (Phase 8)."""

import logging
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, selectinload

from app.models.asset import Asset
from app.models.remediation import ACTIVE_REMEDIATION_STATUSES, RemediationStatus, RemediationTask
from app.models.report import Report, ReportStatus, ReportType
from app.models.scan import Scan
from app.models.user import User, UserRole
from app.models.vulnerability import Vulnerability, VulnerabilityCategory, VulnerabilityDetection
from app.schemas.report import ReportGenerateRequest
from app.services.asset_service import get_asset_for_user
from app.services.audit_service import record_audit_event
from app.services.report_pdf import build_security_report_pdf
from app.services.scan_service import get_scan_for_user
from app.services.vuln_processing.cvss_risk import pick_effective_cvss, to_utc
from app.utils.config import get_settings
from app.utils.exceptions import AppError

logger = logging.getLogger("vulntrack.reports")

_CATEGORY_RECOMMENDATIONS: dict[VulnerabilityCategory, str] = {
    VulnerabilityCategory.SQL_INJECTION: "Use parameterized queries / prepared statements and strict input validation.",
    VulnerabilityCategory.XSS: "Apply context-aware output encoding and enforce a strict Content-Security-Policy.",
    VulnerabilityCategory.MISSING_SECURITY_HEADERS: "Configure standard HTTP security headers (CSP, X-Content-Type-Options, X-Frame-Options, HSTS).",
    VulnerabilityCategory.SECURITY_MISCONFIGURATION: "Harden CORS, caching, error handling, and web-server configuration defaults.",
    VulnerabilityCategory.INFORMATION_DISCLOSURE: "Suppress version headers, verbose stack traces, and debug comments from responses.",
    VulnerabilityCategory.AUTHENTICATION: "Harden authentication controls and session cookies (HttpOnly, Secure, SameSite).",
}


def get_reports_root() -> Path:
    """Resolve and ensure the controlled local reports directory."""
    settings = get_settings()
    base = Path(settings.reports_dir)
    if not base.is_absolute():
        # backend/reports relative to backend/app/services/report_service.py
        base = Path(__file__).resolve().parents[2] / base
    resolved = base.resolve()
    resolved.mkdir(parents=True, exist_ok=True)
    return resolved


def resolve_safe_report_path(storage_filename: str | None) -> Path:
    """Prevent path traversal by resolving storage_filename strictly inside reports root."""
    if (
        not storage_filename
        or "\x00" in storage_filename
        or "/" in storage_filename
        or "\\" in storage_filename
        or ".." in storage_filename
        or Path(storage_filename).name != storage_filename
    ):
        raise AppError(message="Invalid report file identifier.", status_code=400, code="INVALID_REPORT_FILE")
    root = get_reports_root()
    candidate = (root / storage_filename).resolve()
    try:
        candidate.relative_to(root)
    except ValueError as exc:
        raise AppError(message="Invalid report file path.", status_code=400, code="INVALID_REPORT_FILE") from exc
    return candidate


def _load_report(db: Session, report_id: uuid.UUID) -> Report:
    report = db.scalar(
        select(Report)
        .options(
            selectinload(Report.requested_by),
            selectinload(Report.asset),
            selectinload(Report.scan),
        )
        .where(Report.id == report_id)
    )
    if report is None:
        raise AppError(message="Report not found.", status_code=404, code="REPORT_NOT_FOUND")
    return report


def get_report_for_user(db: Session, report_id: uuid.UUID, current_user: User) -> Report:
    report = _load_report(db, report_id)
    if current_user.role != UserRole.ADMIN:
        if report.requested_by_id != current_user.id:
            # Also permit if scoped to an asset owned by this user
            if report.asset is None or report.asset.owner_id != current_user.id:
                raise AppError(
                    message="You do not have permission to access this report.",
                    status_code=403,
                    code="FORBIDDEN",
                )
    return report


def list_reports(
    db: Session,
    current_user: User,
    *,
    report_type: ReportType | None = None,
    status: ReportStatus | None = None,
    page: int = 1,
    page_size: int = 15,
) -> tuple[list[Report], int]:
    filters = []
    if current_user.role != UserRole.ADMIN:
        filters.append(or_(Report.requested_by_id == current_user.id, Asset.owner_id == current_user.id))
    if report_type is not None:
        filters.append(Report.report_type == report_type)
    if status is not None:
        filters.append(Report.status == status)

    total = int(
        db.scalar(
            select(func.count(Report.id))
            .outerjoin(Asset, Report.asset_id == Asset.id)
            .where(*filters)
        )
        or 0
    )
    offset = (page - 1) * page_size
    items = list(
        db.scalars(
            select(Report)
            .outerjoin(Asset, Report.asset_id == Asset.id)
            .options(
                selectinload(Report.requested_by),
                selectinload(Report.asset),
                selectinload(Report.scan),
            )
            .where(*filters)
            .order_by(Report.created_at.desc())
            .offset(offset)
            .limit(page_size)
        )
    )
    return items, total


def _collect_report_data(
    db: Session,
    *,
    report: Report,
    current_user: User,
    asset: Asset | None,
    scan: Scan | None,
) -> dict[str, Any]:
    """Assemble live PostgreSQL dataset for OVERALL, ASSET, or SCAN report."""
    vuln_stmt = (
        select(Vulnerability)
        .join(Asset, Vulnerability.asset_id == Asset.id)
        .options(
            selectinload(Vulnerability.asset),
            selectinload(Vulnerability.assessments),
            selectinload(Vulnerability.remediation_tasks),
        )
    )
    if current_user.role != UserRole.ADMIN:
        vuln_stmt = vuln_stmt.where(Asset.owner_id == current_user.id)
    if report.report_type == ReportType.ASSET and asset is not None:
        vuln_stmt = vuln_stmt.where(Vulnerability.asset_id == asset.id)
    elif report.report_type == ReportType.SCAN and scan is not None:
        subq = (
            select(VulnerabilityDetection.vulnerability_id)
            .where(VulnerabilityDetection.scan_id == scan.id)
            .distinct()
        )
        vuln_stmt = vuln_stmt.where(Vulnerability.id.in_(subq))

    vuln_stmt = vuln_stmt.order_by(
        Vulnerability.priority_score.desc(),
        Vulnerability.last_detected_at.desc(),
    )
    vulns = list(db.scalars(vuln_stmt))

    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFORMATIONAL": 0, "total": len(vulns)}
    seen_categories: set[VulnerabilityCategory] = set()
    now = datetime.now(timezone.utc)
    rem_counts = {"total": 0, "open": 0, "in_progress": 0, "resolved": 0, "accepted_risk": 0, "overdue": 0}
    accepted_risk_items: list[dict[str, str]] = []
    serialized_vulns: list[dict[str, Any]] = []

    for v in vulns:
        sev_counts[v.severity.value] = sev_counts.get(v.severity.value, 0) + 1
        seen_categories.add(v.category)

        eff_score, _eff_vec, eff_source = pick_effective_cvss(
            scanner_score=v.cvss_score,
            scanner_vector=v.cvss_vector,
            scanner_source=v.cvss_source,
            assessments=v.assessments or [],
        )

        active_tasks = [t for t in (v.remediation_tasks or []) if t.deleted_at is None]
        rem_label = "None"
        if active_tasks:
            latest_task = max(active_tasks, key=lambda t: to_utc(t.updated_at))
            rem_label = latest_task.status.value
            for t in active_tasks:
                rem_counts["total"] += 1
                if t.status == RemediationStatus.OPEN:
                    rem_counts["open"] += 1
                elif t.status == RemediationStatus.IN_PROGRESS:
                    rem_counts["in_progress"] += 1
                elif t.status == RemediationStatus.RESOLVED:
                    rem_counts["resolved"] += 1
                elif t.status == RemediationStatus.ACCEPTED_RISK:
                    rem_counts["accepted_risk"] += 1
                    accepted_risk_items.append({
                        "title": v.title,
                        "reason": t.accepted_risk_reason or "Accepted risk documented.",
                    })
                if (
                    t.status in ACTIVE_REMEDIATION_STATUSES
                    and t.due_date is not None
                    and to_utc(t.due_date) < now
                ):
                    rem_counts["overdue"] += 1

        serialized_vulns.append({
            "title": v.title,
            "category": v.category.value,
            "severity": v.severity.value,
            "cvss_score": eff_score,
            "cvss_source": eff_source,
            "affected_url": v.affected_url,
            "description": v.description,
            "evidence": v.evidence,
            "remediation": v.remediation,
            "verification_status": v.verification_status.value,
            "remediation_status": rem_label,
        })

    recommendations = [
        _CATEGORY_RECOMMENDATIONS[cat]
        for cat in sorted(seen_categories, key=lambda c: c.value)
        if cat in _CATEGORY_RECOMMENDATIONS
    ]
    if not recommendations:
        recommendations = [
            "Maintain regular authorized scanning schedules across registered assets.",
            "Enforce timely verification rescans whenever vulnerabilities are patched.",
        ]

    return {
        "report_id": str(report.id),
        "title": report.title,
        "report_type": report.report_type.value,
        "generated_at": now.strftime("%Y-%m-%d %H:%M UTC"),
        "generated_by": f"{current_user.name} ({current_user.email})",
        "asset_name": asset.name if asset else "All Authorized Assets",
        "target_url": asset.target_url if asset else (scan.target_url_snapshot if scan else "Multiple Targets"),
        "scan_info": (
            {
                "id": str(scan.id),
                "scan_type": scan.scan_type.value,
                "status": scan.status.value,
            }
            if scan
            else None
        ),
        "severity_counts": sev_counts,
        "remediation_counts": rem_counts,
        "accepted_risk_items": accepted_risk_items,
        "vulnerabilities": serialized_vulns,
        "recommendations": recommendations,
    }


def generate_report(
    db: Session,
    payload: ReportGenerateRequest,
    current_user: User,
    *,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> Report:
    """Validate scope/RBAC, persist report metadata, render real PDF, and record audits."""
    asset: Asset | None = None
    scan: Scan | None = None

    if payload.report_type == ReportType.ASSET:
        if payload.asset_id is None:
            raise AppError(
                message="asset_id is required for ASSET reports.",
                status_code=400,
                code="ASSET_ID_REQUIRED",
            )
        asset = get_asset_for_user(db, payload.asset_id, current_user)
    elif payload.report_type == ReportType.SCAN:
        if payload.scan_id is None:
            raise AppError(
                message="scan_id is required for SCAN reports.",
                status_code=400,
                code="SCAN_ID_REQUIRED",
            )
        scan = get_scan_for_user(db, payload.scan_id, current_user)
        asset = get_asset_for_user(db, scan.asset_id, current_user)
        if payload.asset_id is not None and payload.asset_id != scan.asset_id:
            raise AppError(
                message="The specified scan does not belong to the specified asset.",
                status_code=400,
                code="SCAN_ASSET_MISMATCH",
            )
    else:
        if payload.asset_id is not None or payload.scan_id is not None:
            raise AppError(
                message="asset_id and scan_id cannot be specified for OVERALL reports. Use ASSET or SCAN report type.",
                status_code=400,
                code="INVALID_REPORT_SCOPE",
            )

    default_title = {
        ReportType.OVERALL: "VulnTrack Overall Security Assessment Report",
        ReportType.ASSET: f"Asset Security Report — {asset.name}" if asset else "Asset Security Report",
        ReportType.SCAN: f"Scan Assessment Report — {str(scan.id)[:8]}" if scan else "Scan Assessment Report",
    }[payload.report_type]

    report = Report(
        title=payload.title or default_title[:250],
        report_type=payload.report_type,
        status=ReportStatus.PENDING,
        requested_by_id=current_user.id,
        asset_id=asset.id if asset else None,
        scan_id=scan.id if scan else None,
    )
    db.add(report)
    db.commit()
    db.refresh(report)

    record_audit_event(
        db,
        action="REPORT_REQUESTED",
        entity_type="REPORT",
        entity_id=report.id,
        actor_user_id=current_user.id,
        description=f"Requested {report.report_type.value} PDF report '{report.title}'.",
        metadata={"report_type": report.report_type.value, "asset_id": str(report.asset_id) if report.asset_id else None, "scan_id": str(report.scan_id) if report.scan_id else None},
        ip_address=ip_address,
        user_agent=user_agent,
    )

    try:
        report.status = ReportStatus.PROCESSING
        db.add(report)
        db.commit()

        report_data = _collect_report_data(db, report=report, current_user=current_user, asset=asset, scan=scan)
        filename = f"report_{report.id.hex}.pdf"
        output_path = resolve_safe_report_path(filename)
        build_security_report_pdf(output_path, report_data)

        report.storage_filename = filename
        report.file_size_bytes = output_path.stat().st_size
        report.summary_snapshot = {
            "severity_counts": report_data["severity_counts"],
            "remediation_counts": report_data["remediation_counts"],
        }
        report.status = ReportStatus.COMPLETED
        report.generated_at = datetime.now(timezone.utc)
        report.error_message = None
        db.add(report)
        db.commit()

        record_audit_event(
            db,
            action="REPORT_COMPLETED",
            entity_type="REPORT",
            entity_id=report.id,
            actor_user_id=current_user.id,
            description=f"Generated PDF report '{report.title}' ({report.file_size_bytes} bytes).",
            metadata={"file_size_bytes": report.file_size_bytes, "total_vulnerabilities": report_data["severity_counts"]["total"]},
            ip_address=ip_address,
            user_agent=user_agent,
        )
    except Exception:
        logger.exception("PDF report generation failed for report_id=%s", report.id)
        db.rollback()
        failed = db.get(Report, report.id)
        if failed is not None:
            failed.status = ReportStatus.FAILED
            failed.error_message = "Unable to generate PDF report due to an internal rendering error."
            db.add(failed)
            db.commit()
        record_audit_event(
            db,
            action="REPORT_FAILED",
            entity_type="REPORT",
            entity_id=report.id,
            actor_user_id=current_user.id,
            description=f"PDF report generation failed for '{report.title}'.",
            ip_address=ip_address,
            user_agent=user_agent,
        )

    return _load_report(db, report.id)


def get_report_download_path(
    db: Session,
    report_id: uuid.UUID,
    current_user: User,
    *,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> tuple[Report, Path]:
    report = get_report_for_user(db, report_id, current_user)
    if report.status != ReportStatus.COMPLETED or not report.storage_filename:
        raise AppError(
            message="Report PDF is not ready for download.",
            status_code=409,
            code="REPORT_NOT_READY",
        )
    path = resolve_safe_report_path(report.storage_filename)
    if not path.is_file():
        raise AppError(
            message="Report PDF file is unavailable on storage.",
            status_code=404,
            code="REPORT_FILE_MISSING",
        )
    record_audit_event(
        db,
        action="REPORT_DOWNLOADED",
        entity_type="REPORT",
        entity_id=report.id,
        actor_user_id=current_user.id,
        description=f"Downloaded PDF report '{report.title}'.",
        ip_address=ip_address,
        user_agent=user_agent,
    )
    return report, path
