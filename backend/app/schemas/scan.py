"""Pydantic schemas for automated OWASP ZAP scan jobs and raw alerts."""

from datetime import datetime
from typing import Any, Literal, Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, EmailStr, Field

from app.models.asset import AssetCriticality, AssetEnvironment
from app.models.scan import ScanStatus, ScanType


class ScanCreateRequest(BaseModel):
    """Request payload to queue an authorized vulnerability scan."""

    asset_id: UUID
    scan_type: ScanType = ScanType.PASSIVE


class ScanAssetSummary(BaseModel):
    """Compact asset metadata embedded in scan responses."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    target_url: str
    environment: AssetEnvironment
    criticality: AssetCriticality


class ScanUserSummary(BaseModel):
    """Compact user metadata for who initiated a scan."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    email: EmailStr


class ScanAlertResponse(BaseModel):
    """Raw scanner alert preserved for Phase 5 normalization and deduplication."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    plugin_id: Optional[str] = None
    alert_ref: Optional[str] = None
    title: str
    url: Optional[str] = None
    method: Optional[str] = None
    param: Optional[str] = None
    risk: Optional[str] = None
    confidence: Optional[str] = None
    cwe_id: Optional[str] = None
    wasc_id: Optional[str] = None
    description: Optional[str] = None
    evidence: Optional[str] = None
    solution: Optional[str] = None
    reference: Optional[str] = None
    raw_payload: dict[str, Any]
    created_at: datetime


class ScanResponse(BaseModel):
    """Summary representation of a vulnerability scan job."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    asset_id: UUID
    asset: ScanAssetSummary
    initiated_by: Optional[UUID] = None
    initiator: Optional[ScanUserSummary] = None
    scan_type: ScanType
    status: ScanStatus
    progress: int = Field(ge=0, le=100)
    celery_task_id: Optional[str] = None
    target_url_snapshot: str
    alerts_count: int = Field(ge=0)
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    error_message: Optional[str] = None
    created_at: datetime
    updated_at: datetime


class ScanDetailResponse(ScanResponse):
    """Detailed scan representation including preserved raw ZAP alerts."""

    alerts: list[ScanAlertResponse] = []


class ScanStatusResponse(BaseModel):
    """Lightweight status payload optimized for frontend progress polling."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    status: ScanStatus
    progress: int = Field(ge=0, le=100)
    alerts_count: int = Field(ge=0)
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    error_message: Optional[str] = None
    updated_at: datetime


class ScanListResponse(BaseModel):
    """Paginated scan history response."""

    items: list[ScanResponse]
    total: int
    page: int
    page_size: int


class ZapHealthResponse(BaseModel):
    """OWASP ZAP scanner daemon connectivity diagnostics."""

    status: Literal["connected", "disconnected"]
    version: Optional[str] = None
    latency_ms: float = Field(ge=0)
    error: Optional[str] = None
