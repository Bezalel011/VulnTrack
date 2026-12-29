"""PDF security report generation and authorized download routes (Phase 8)."""

import uuid
from typing import Optional

from fastapi import APIRouter, Depends, Query, Request, status
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.report import ReportStatus, ReportType
from app.models.user import User
from app.schemas.report import ReportGenerateRequest, ReportListResponse, ReportResponse
from app.security.dependencies import get_current_user
from app.services.report_service import (
    generate_report,
    get_report_download_path,
    get_report_for_user,
    list_reports,
)

router = APIRouter(prefix="/reports", tags=["Reports"])


@router.get(
    "",
    response_model=ReportListResponse,
    summary="List generated PDF security reports",
)
def get_reports(
    report_type: Optional[ReportType] = Query(default=None),
    report_status: Optional[ReportStatus] = Query(default=None, alias="status"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=15, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ReportListResponse:
    items, total = list_reports(
        db,
        current_user,
        report_type=report_type,
        status=report_status,
        page=page,
        page_size=page_size,
    )
    return ReportListResponse(
        items=[ReportResponse.model_validate(r) for r in items],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.post(
    "/generate",
    response_model=ReportResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Generate an OVERALL, ASSET, or SCAN PDF security report via ReportLab",
)
def create_report(
    request: Request,
    payload: ReportGenerateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ReportResponse:
    report = generate_report(
        db,
        payload,
        current_user,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    return ReportResponse.model_validate(report)


@router.get(
    "/{report_id}",
    response_model=ReportResponse,
    summary="Retrieve report metadata and generation status",
)
def get_report(
    report_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ReportResponse:
    report = get_report_for_user(db, report_id, current_user)
    return ReportResponse.model_validate(report)


@router.get(
    "/{report_id}/download",
    summary="Download a completed PDF security report (strictly authorized)",
)
def download_report(
    request: Request,
    report_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> FileResponse:
    report, path = get_report_download_path(
        db,
        report_id,
        current_user,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    safe_download_name = f"vulntrack-report-{str(report.id)[:8]}.pdf"
    return FileResponse(
        path=str(path),
        media_type="application/pdf",
        filename=safe_download_name,
        headers={"X-Content-Type-Options": "nosniff"},
    )
