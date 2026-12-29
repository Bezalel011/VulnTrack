"""Idempotent transactional vulnerability processing engine consuming scan_alerts."""

import logging
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models.asset import Asset
from app.models.scan import Scan, ScanAlert
from app.models.vulnerability import (
    AssessmentSource,
    VerificationStatus,
    Vulnerability,
    VulnerabilityAssessment,
    VulnerabilityDetection,
    VulnerabilitySeverity,
)
from app.services.audit_service import record_audit_event
from app.services.notification_service import notify_critical_vulnerability
from app.services.vuln_processing.cvss_risk import (
    calculate_risk_priority,
    extract_scanner_cvss,
    to_utc,
)
from app.services.vuln_processing.normalizer import parse_raw_alert

logger = logging.getLogger("vulntrack.vuln_processor")

_SEVERITY_RANK = {
    "INFORMATIONAL": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


@dataclass(frozen=True)
class ProcessingSummary:
    scan_id: uuid.UUID
    alerts_processed: int
    vulnerabilities_created: int
    vulnerabilities_updated: int
    detections_recorded: int
    skipped_existing_detections: int


def _effective_cvss_for_priority(db: Session, vuln: Vulnerability) -> tuple[float | None, str | None]:
    """Use scanner CVSS if present; otherwise latest manual assessment (never overwriting scanner fields)."""
    if vuln.cvss_score is not None:
        return vuln.cvss_score, vuln.cvss_source.value if vuln.cvss_source else "SCANNER"
    latest_manual = db.scalar(
        select(VulnerabilityAssessment)
        .where(
            VulnerabilityAssessment.vulnerability_id == vuln.id,
            VulnerabilityAssessment.source == AssessmentSource.MANUAL,
        )
        .order_by(VulnerabilityAssessment.assessed_at.desc())
        .limit(1)
    )
    if latest_manual is not None:
        return latest_manual.cvss_score, AssessmentSource.MANUAL.value
    return None, None


def _get_or_create_vulnerability(
    db: Session,
    *,
    asset: Asset,
    parsed,
    detected_at: datetime,
    scanner_cvss,
) -> tuple[Vulnerability, bool]:
    """Find by fingerprint or create safely using a savepoint to handle concurrent inserts."""
    existing = db.scalar(
        select(Vulnerability).where(Vulnerability.fingerprint == parsed.fingerprint)
    )
    if existing is not None:
        return existing, False

    priority_res = calculate_risk_priority(
        severity=parsed.severity,
        cvss_score=scanner_cvss.score,
        cvss_source=AssessmentSource.SCANNER.value if scanner_cvss.score is not None else None,
        asset_criticality=asset.criticality,
        exploitability_info=None,
        business_impact=None,
    )
    vuln = Vulnerability(
        asset_id=asset.id,
        title=parsed.title,
        category=parsed.category,
        description=parsed.description,
        affected_url=parsed.affected_url,
        normalized_endpoint=parsed.normalized_endpoint,
        http_method=parsed.http_method,
        parameter=parsed.parameter,
        zap_plugin_id=parsed.zap_plugin_id,
        cwe_id=parsed.cwe_id,
        wasc_id=parsed.wasc_id,
        severity=parsed.severity,
        original_risk=parsed.original_risk,
        confidence=parsed.confidence,
        original_confidence=parsed.original_confidence,
        cvss_score=scanner_cvss.score,
        cvss_vector=scanner_cvss.vector,
        cvss_source=AssessmentSource.SCANNER if scanner_cvss.score is not None else None,
        exploitability_info=None,
        business_impact=None,
        priority=priority_res.priority,
        priority_score=priority_res.priority_score,
        priority_explanation=priority_res.explanation,
        evidence=parsed.evidence,
        remediation=parsed.remediation,
        reference_links=parsed.reference_links,
        fingerprint=parsed.fingerprint,
        verification_status=VerificationStatus.UNVERIFIED,
        first_detected_at=detected_at,
        last_detected_at=detected_at,
    )

    try:
        with db.begin_nested():
            db.add(vuln)
            db.flush()
        return vuln, True
    except IntegrityError:
        # Concurrent transaction inserted the same fingerprint first; fetch it cleanly.
        refetched = db.scalar(
            select(Vulnerability).where(Vulnerability.fingerprint == parsed.fingerprint)
        )
        if refetched is not None:
            return refetched, False
        raise


def process_scan_alerts(db: Session, scan_id: uuid.UUID) -> ProcessingSummary:
    """Idempotently parse, classify, deduplicate, and risk-score all ScanAlerts for a Scan."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise ValueError(f"Scan {scan_id} not found.")
    asset = db.get(Asset, scan.asset_id)
    if asset is None:
        raise ValueError(f"Asset {scan.asset_id} for scan {scan_id} not found.")

    alerts = list(
        db.scalars(
            select(ScanAlert)
            .where(ScanAlert.scan_id == scan.id)
            .order_by(ScanAlert.created_at.asc())
        )
    )

    created_count = 0
    updated_count = 0
    detections_recorded = 0
    skipped_detections = 0

    for alert in alerts:
        detected_at = to_utc(alert.created_at or scan.completed_at or datetime.now(timezone.utc))

        parsed = parse_raw_alert(
            asset_id=asset.id,
            fallback_url=scan.target_url_snapshot,
            alert_fields={
                "title": alert.title,
                "plugin_id": alert.plugin_id,
                "cwe_id": alert.cwe_id,
                "wasc_id": alert.wasc_id,
                "risk": alert.risk,
                "confidence": alert.confidence,
                "url": alert.url,
                "method": alert.method,
                "param": alert.param,
                "description": alert.description,
                "evidence": alert.evidence,
                "solution": alert.solution,
                "reference": alert.reference,
            },
            raw_payload=alert.raw_payload,
        )
        scanner_cvss = extract_scanner_cvss(parsed.raw_payload)

        vuln, is_new = _get_or_create_vulnerability(
            db,
            asset=asset,
            parsed=parsed,
            detected_at=detected_at,
            scanner_cvss=scanner_cvss,
        )

        changed = False
        if is_new:
            created_count += 1
            if parsed.severity == VulnerabilitySeverity.CRITICAL:
                notify_critical_vulnerability(db, asset=asset, vuln=vuln, scan_id=scan.id, commit=False)
            record_audit_event(
                db,
                action="VULNERABILITY_DISCOVERED",
                entity_type="VULNERABILITY",
                entity_id=vuln.id,
                actor_user_id=None,
                description=f"Discovered {parsed.severity.value} finding '{parsed.title}' on '{asset.name}'.",
                metadata={"severity": parsed.severity.value, "category": parsed.category.value, "scan_id": str(scan.id)},
                commit=False,
            )
            if scanner_cvss.score is not None:
                db.add(
                    VulnerabilityAssessment(
                        vulnerability_id=vuln.id,
                        source=AssessmentSource.SCANNER,
                        cvss_score=scanner_cvss.score,
                        cvss_vector=scanner_cvss.vector,
                        cvss_version=scanner_cvss.version,
                        justification="Imported from scanner-provided CVSS metadata.",
                        assessed_at=detected_at,
                    )
                )
        else:
            # Preserve first_detected_at; advance last_detected_at monotonically.
            first_dt = to_utc(vuln.first_detected_at)
            last_dt = to_utc(vuln.last_detected_at)
            if detected_at < first_dt:
                vuln.first_detected_at = detected_at
                changed = True
            if detected_at > last_dt:
                vuln.last_detected_at = detected_at
                changed = True

            # Preserve highest observed severity without erasing verification state
            if _SEVERITY_RANK[parsed.severity.value] > _SEVERITY_RANK[vuln.severity.value]:
                vuln.severity = parsed.severity
                vuln.original_risk = parsed.original_risk
                changed = True
            # Fill missing descriptive fields if newly observed
            if not vuln.evidence and parsed.evidence:
                vuln.evidence = parsed.evidence
                changed = True
            if not vuln.remediation and parsed.remediation:
                vuln.remediation = parsed.remediation
                changed = True
            if not vuln.description and parsed.description:
                vuln.description = parsed.description
                changed = True
            if not vuln.reference_links and parsed.reference_links:
                vuln.reference_links = parsed.reference_links
                changed = True
            # Record scanner CVSS if previously absent on the vulnerability
            if vuln.cvss_score is None and scanner_cvss.score is not None:
                vuln.cvss_score = scanner_cvss.score
                vuln.cvss_vector = scanner_cvss.vector
                vuln.cvss_source = AssessmentSource.SCANNER
                changed = True
                db.add(
                    VulnerabilityAssessment(
                        vulnerability_id=vuln.id,
                        source=AssessmentSource.SCANNER,
                        cvss_score=scanner_cvss.score,
                        cvss_vector=scanner_cvss.vector,
                        cvss_version=scanner_cvss.version,
                        justification="Imported from scanner-provided CVSS metadata.",
                        assessed_at=detected_at,
                    )
                )

            # Recompute explainable risk priority
            eff_score, eff_source = _effective_cvss_for_priority(db, vuln)
            priority_res = calculate_risk_priority(
                severity=vuln.severity,
                cvss_score=eff_score,
                cvss_source=eff_source,
                asset_criticality=asset.criticality,
                exploitability_info=vuln.exploitability_info,
                business_impact=vuln.business_impact,
            )
            if (
                vuln.priority != priority_res.priority
                or vuln.priority_score != priority_res.priority_score
                or vuln.priority_explanation != priority_res.explanation
            ):
                vuln.priority = priority_res.priority
                vuln.priority_score = priority_res.priority_score
                vuln.priority_explanation = priority_res.explanation
                changed = True

        # Idempotent detection history record (unique per vuln + scan + scan_alert)
        det_exists = db.scalar(
            select(VulnerabilityDetection.id).where(
                VulnerabilityDetection.vulnerability_id == vuln.id,
                VulnerabilityDetection.scan_id == scan.id,
                VulnerabilityDetection.scan_alert_id == alert.id,
            )
        )
        if det_exists is None:
            snapshot = {
                "title": parsed.title,
                "risk": parsed.original_risk,
                "confidence": parsed.original_confidence,
                "url": parsed.affected_url,
                "evidence": parsed.evidence,
            }
            try:
                with db.begin_nested():
                    db.add(
                        VulnerabilityDetection(
                            vulnerability_id=vuln.id,
                            scan_id=scan.id,
                            scan_alert_id=alert.id,
                            detected_at=detected_at,
                            alert_snapshot=snapshot,
                        )
                    )
                    db.flush()
                detections_recorded += 1
                if not is_new:
                    changed = True
            except IntegrityError:
                skipped_detections += 1
        else:
            skipped_detections += 1

        if not is_new and changed:
            updated_count += 1

    db.commit()
    summary = ProcessingSummary(
        scan_id=scan.id,
        alerts_processed=len(alerts),
        vulnerabilities_created=created_count,
        vulnerabilities_updated=updated_count,
        detections_recorded=detections_recorded,
        skipped_existing_detections=skipped_detections,
    )
    logger.info(
        "Processed scan_id=%s: alerts=%d created=%d updated=%d detections=%d skipped=%d",
        scan.id,
        summary.alerts_processed,
        summary.vulnerabilities_created,
        summary.vulnerabilities_updated,
        summary.detections_recorded,
        summary.skipped_existing_detections,
    )
    return summary
