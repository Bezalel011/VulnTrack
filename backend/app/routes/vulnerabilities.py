"""Vulnerability listing, detail, verification, and CVSS assessment API routes."""

import uuid
from typing import Optional

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.user import User
from app.models.vulnerability import (
    RiskPriority,
    ScannerConfidence,
    VerificationStatus,
    VulnerabilityCategory,
    VulnerabilitySeverity,
)
from app.schemas.vulnerability import (
    ManualAssessmentRequest,
    VerificationUpdateRequest,
    VulnerabilityAssessmentResponse,
    VulnerabilityDetailResponse,
    VulnerabilityListResponse,
)
from app.security.dependencies import get_current_user
from app.services.vulnerability_service import (
    create_manual_assessment,
    get_vulnerability_for_user,
    list_assessments,
    list_vulnerabilities,
    serialize_vulnerability_detail,
    update_verification_status,
)

router = APIRouter(prefix="/vulnerabilities", tags=["Vulnerabilities"])


@router.get(
    "",
    response_model=VulnerabilityListResponse,
    summary="List deduplicated vulnerabilities with search, filters, and pagination",
)
def get_vulnerabilities(
    asset_id: Optional[uuid.UUID] = Query(default=None),
    scan_id: Optional[uuid.UUID] = Query(default=None),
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
    items, total = list_vulnerabilities(
        db,
        current_user,
        asset_id=asset_id,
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


@router.get(
    "/{vulnerability_id}",
    response_model=VulnerabilityDetailResponse,
    summary="Get vulnerability details, risk explanation, detection/verification/assessment history",
)
def get_vulnerability(
    vulnerability_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> VulnerabilityDetailResponse:
    vuln = get_vulnerability_for_user(db, vulnerability_id, current_user, include_details=True)
    return serialize_vulnerability_detail(vuln)


@router.patch(
    "/{vulnerability_id}/verification",
    response_model=VulnerabilityDetailResponse,
    summary="Update vulnerability verification status (preserves original evidence & history)",
)
def change_verification_status(
    vulnerability_id: uuid.UUID,
    payload: VerificationUpdateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> VulnerabilityDetailResponse:
    updated = update_verification_status(db, vulnerability_id, payload, current_user)
    return serialize_vulnerability_detail(updated)


@router.post(
    "/{vulnerability_id}/assessments",
    response_model=VulnerabilityAssessmentResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Submit a validated manual CVSS assessment without overwriting scanner CVSS data",
)
def add_manual_assessment(
    vulnerability_id: uuid.UUID,
    payload: ManualAssessmentRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> VulnerabilityAssessmentResponse:
    return create_manual_assessment(db, vulnerability_id, payload, current_user)


@router.get(
    "/{vulnerability_id}/assessments",
    response_model=list[VulnerabilityAssessmentResponse],
    summary="Retrieve full CVSS assessment history (SCANNER and MANUAL)",
)
def get_vulnerability_assessments(
    vulnerability_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[VulnerabilityAssessmentResponse]:
    return list_assessments(db, vulnerability_id, current_user)
