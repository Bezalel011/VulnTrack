"""Pydantic schemas for remediation tasks, assignments, comments, history, and verification."""

from datetime import datetime
from typing import Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.models.asset import AssetCriticality, AssetEnvironment
from app.models.remediation import (
    RemediationPriority,
    RemediationStatus,
    RescanVerificationOutcome,
)
from app.models.scan import ScanStatus, ScanType
from app.models.user import UserRole
from app.models.vulnerability import (
    RiskPriority,
    VerificationStatus,
    VulnerabilityCategory,
    VulnerabilitySeverity,
)


class RemediationUserSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    email: EmailStr


class RemediationAssigneeOption(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    email: EmailStr
    role: UserRole


class RemediationAssetSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    target_url: str
    environment: AssetEnvironment
    criticality: AssetCriticality


class RemediationVulnerabilitySummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    title: str
    severity: VulnerabilitySeverity
    category: VulnerabilityCategory
    priority: RiskPriority
    priority_score: int = Field(ge=0, le=100)
    verification_status: VerificationStatus
    normalized_endpoint: str
    asset_id: UUID
    asset: RemediationAssetSummary


class RemediationScanSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    scan_type: ScanType
    status: ScanStatus
    progress: int = Field(ge=0, le=100)
    alerts_count: int = Field(ge=0)
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    error_message: Optional[str] = None


class RemediationCreateRequest(BaseModel):
    vulnerability_id: UUID
    title: str = Field(min_length=3, max_length=300)
    description: Optional[str] = Field(default=None, max_length=5000)
    priority: RemediationPriority = RemediationPriority.MEDIUM
    due_date: Optional[datetime] = None
    assigned_to_id: Optional[UUID] = None

    @field_validator("title")
    @classmethod
    def clean_title(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 3:
            raise ValueError("Title must be at least 3 characters.")
        return cleaned

    @field_validator("description")
    @classmethod
    def clean_desc(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None


class RemediationUpdateRequest(BaseModel):
    title: Optional[str] = Field(default=None, min_length=3, max_length=300)
    description: Optional[str] = Field(default=None, max_length=5000)
    priority: Optional[RemediationPriority] = None
    due_date: Optional[datetime] = None
    clear_due_date: bool = False
    status: Optional[RemediationStatus] = None
    manual_fix_recorded: bool = False
    manual_fix_note: Optional[str] = Field(default=None, max_length=2000)
    accepted_risk_reason: Optional[str] = Field(default=None, max_length=2000)
    change_reason: Optional[str] = Field(default=None, max_length=2000)

    @field_validator("title")
    @classmethod
    def clean_title(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        cleaned = value.strip()
        if len(cleaned) < 3:
            raise ValueError("Title must be at least 3 characters.")
        return cleaned

    @field_validator("description", "manual_fix_note", "accepted_risk_reason", "change_reason")
    @classmethod
    def clean_opt(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None


class RemediationAssignRequest(BaseModel):
    assigned_to_id: Optional[UUID] = None
    reason: Optional[str] = Field(default=None, max_length=1000)

    @field_validator("reason")
    @classmethod
    def clean_reason(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None


class RemediationCommentCreateRequest(BaseModel):
    comment: str = Field(min_length=1, max_length=4000)

    @field_validator("comment")
    @classmethod
    def clean_comment(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Comment cannot be empty.")
        return cleaned


class RemediationVerifyRequest(BaseModel):
    scan_type: ScanType = ScanType.PASSIVE


class RemediationCommentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    remediation_task_id: UUID
    author: Optional[RemediationUserSummary] = None
    comment: str
    created_at: datetime
    updated_at: datetime


class RemediationHistoryResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    remediation_task_id: UUID
    changed_by: Optional[RemediationUserSummary] = None
    event_type: str
    previous_status: Optional[RemediationStatus] = None
    new_status: Optional[RemediationStatus] = None
    change_reason: Optional[str] = None
    created_at: datetime


class RemediationVerificationResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    remediation_task_id: UUID
    scan_id: Optional[UUID] = None
    scan: Optional[RemediationScanSummary] = None
    initiated_by: Optional[RemediationUserSummary] = None
    outcome: RescanVerificationOutcome
    explanation: Optional[str] = None
    verified_at: Optional[datetime] = None
    created_at: datetime


class RemediationTaskResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    vulnerability_id: UUID
    vulnerability: RemediationVulnerabilitySummary
    title: str
    description: Optional[str] = None
    status: RemediationStatus
    priority: RemediationPriority
    assigned_to: Optional[RemediationUserSummary] = None
    assigned_by: Optional[RemediationUserSummary] = None
    created_by: Optional[RemediationUserSummary] = None
    due_date: Optional[datetime] = None
    is_overdue: bool = False
    resolved_at: Optional[datetime] = None
    manual_fix_recorded_at: Optional[datetime] = None
    manual_fix_note: Optional[str] = None
    accepted_risk_reason: Optional[str] = None
    deleted_at: Optional[datetime] = None
    is_archived: bool = False
    latest_verification_outcome: Optional[RescanVerificationOutcome] = None
    comments_count: int = 0
    created_at: datetime
    updated_at: datetime


class RemediationTaskDetailResponse(RemediationTaskResponse):
    comments: list[RemediationCommentResponse] = []
    history: list[RemediationHistoryResponse] = []
    verifications: list[RemediationVerificationResponse] = []


class RemediationListResponse(BaseModel):
    items: list[RemediationTaskResponse]
    total: int
    page: int
    page_size: int


class RemediationSummaryResponse(BaseModel):
    """Real PostgreSQL-aggregated remediation task counts."""

    total_tasks: int = Field(ge=0)
    open_tasks: int = Field(ge=0)
    in_progress_tasks: int = Field(ge=0)
    resolved_tasks: int = Field(ge=0)
    accepted_risk_tasks: int = Field(ge=0)
    overdue_tasks: int = Field(ge=0)
    completion_percentage: float = Field(ge=0.0, le=100.0)
