"""Automated OWASP ZAP vulnerability scan management routes."""

import uuid
from typing import Optional

from fastapi import APIRouter, Depends, Query, Response, status
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.integrations.zap_client import ZapClient
from app.models.scan import ScanStatus, ScanType
from app.models.user import User
from app.models.vulnerability import (
    RiskPriority,
    ScannerConfidence,
    VerificationStatus,
    VulnerabilityCategory,
    VulnerabilitySeverity,
)
from app.schemas.scan import (
    ScanCreateRequest,
    ScanDetailResponse,
    ScanListResponse,
    ScanResponse,
    ScanStatusResponse,
    ZapHealthResponse,
)
from app.schemas.vulnerability import ScanProcessingResponse, VulnerabilityListResponse
from app.security.dependencies import get_current_user
from app.services.scan_service import (
    cancel_scan,
    create_and_queue_scan,
    get_scan_for_user,
    list_scans,
)
from app.services.vuln_processing import process_scan_alerts
from app.services.vulnerability_service import list_vulnerabilities
from app.utils.exceptions import AppError

router = APIRouter(prefix="/scans", tags=["Scans"])


@router.get(
    "/health",
    response_model=ZapHealthResponse,
    responses={
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "model": ZapHealthResponse,
            "description": "OWASP ZAP scanner daemon is unreachable",
        }
    },
    summary="Check OWASP ZAP scanner availability",
)
def zap_health_check(
    response: Response,
    _current_user: User = Depends(get_current_user),
) -> ZapHealthResponse:
    result = ZapClient().check_health()
    if result["status"] != "connected":
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return ZapHealthResponse(**result)


@router.post(
    "",
    response_model=ScanResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Queue an authorized passive or controlled active scan",
)
def start_scan(
    payload: ScanCreateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ScanResponse:
    scan = create_and_queue_scan(db, payload, current_user)
    return ScanResponse.model_validate(scan)


@router.get(
    "",
    response_model=ScanListResponse,
    summary="List scan history with filters and pagination",
)
def get_scans(
    asset_id: Optional[uuid.UUID] = Query(default=None),
    scan_type: Optional[ScanType] = Query(default=None),
    scan_status: Optional[ScanStatus] = Query(default=None, alias="status"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ScanListResponse:
    items, total = list_scans(
        db,
        current_user,
        asset_id=asset_id,
        scan_type=scan_type,
        status=scan_status,
        page=page,
        page_size=page_size,
    )
    return ScanListResponse(
        items=[ScanResponse.model_validate(s) for s in items],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get(
    "/{scan_id}",
    response_model=ScanDetailResponse,
    summary="Retrieve full scan details and preserved raw OWASP ZAP alerts",
)
def get_scan(
    scan_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ScanDetailResponse:
    scan = get_scan_for_user(db, scan_id, current_user, include_alerts=True)
    return ScanDetailResponse.model_validate(scan)


@router.get(
    "/{scan_id}/status",
    response_model=ScanStatusResponse,
    summary="Retrieve lightweight scan status and progress for polling",
)
def get_scan_status(
    scan_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ScanStatusResponse:
    scan = get_scan_for_user(db, scan_id, current_user, include_alerts=False)
    return ScanStatusResponse.model_validate(scan)


@router.post(
    "/{scan_id}/cancel",
    response_model=ScanResponse,
    summary="Cancel a queued or running vulnerability scan",
)
def stop_scan(
    scan_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ScanResponse:
    scan = cancel_scan(db, scan_id, current_user)
    return ScanResponse.model_validate(scan)


@router.get(
    "/{scan_id}/vulnerabilities",
    response_model=VulnerabilityListResponse,
    summary="List deduplicated vulnerabilities detected in a specific scan",
)
def get_scan_vulnerabilities(
    scan_id: uuid.UUID,
    severity: Optional[VulnerabilitySeverity] = Query(default=None),
    category: Optional[VulnerabilityCategory] = Query(default=None),
    verification_status: Optional[VerificationStatus] = Query(default=None),
    confidence: Optional[ScannerConfidence] = Query(default=None),
    priority: Optional[RiskPriority] = Query(default=None),
    search: Optional[str] = Query(default=None, max_length=200),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> VulnerabilityListResponse:
    # Enforce scan existence and ownership/ADMIN access
    get_scan_for_user(db, scan_id, current_user, include_alerts=False)
    items, total = list_vulnerabilities(
        db,
        current_user,
        scan_id=scan_id,
        severity=severity,
        category=category,
        verification_status=verification_status,
        confidence=confidence,
        priority=priority,
        search=search,
        page=page,
        page_size=page_size,
    )
    return VulnerabilityListResponse(items=items, total=total, page=page, page_size=page_size)


@router.post(
    "/{scan_id}/process",
    response_model=ScanProcessingResponse,
    summary="Idempotently process or reprocess stored scan_alerts into vulnerabilities",
)
def reprocess_scan_alerts(
    scan_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ScanProcessingResponse:
    scan = get_scan_for_user(db, scan_id, current_user, include_alerts=False)
    if scan.status != ScanStatus.COMPLETED:
        raise AppError(
            message="Only COMPLETED scans can be processed into vulnerabilities.",
            status_code=400,
            code="SCAN_NOT_COMPLETED",
        )
    summary = process_scan_alerts(db, scan.id)
    return ScanProcessingResponse(
        scan_id=summary.scan_id,
        alerts_processed=summary.alerts_processed,
        vulnerabilities_created=summary.vulnerabilities_created,
        vulnerabilities_updated=summary.vulnerabilities_updated,
        detections_recorded=summary.detections_recorded,
        skipped_existing_detections=summary.skipped_existing_detections,
    )
