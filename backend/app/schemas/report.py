"""Pydantic schemas for PDF security reports (Phase 8)."""

from datetime import datetime
from typing import Any, Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.models.report import ReportStatus, ReportType


class ReportUserSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    email: EmailStr


class ReportAssetSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    target_url: str


class ReportScanSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    scan_type: str
    status: str
    target_url_snapshot: str


class ReportGenerateRequest(BaseModel):
    report_type: ReportType = ReportType.OVERALL
    title: Optional[str] = Field(default=None, max_length=250)
    asset_id: Optional[UUID] = None
    scan_id: Optional[UUID] = None

    @field_validator("title")
    @classmethod
    def clean_title(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None


class ReportResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    title: str
    report_type: ReportType
    status: ReportStatus
    requested_by: Optional[ReportUserSummary] = None
    asset_id: Optional[UUID] = None
    asset: Optional[ReportAssetSummary] = None
    scan_id: Optional[UUID] = None
    scan: Optional[ReportScanSummary] = None
    file_size_bytes: Optional[int] = None
    error_message: Optional[str] = None
    summary_snapshot: Optional[dict[str, Any]] = None
    generated_at: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime


class ReportListResponse(BaseModel):
    items: list[ReportResponse]
    total: int
    page: int
    page_size: int
