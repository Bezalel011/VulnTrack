"""Pydantic response schemas for Phase 6 security dashboard analytics."""

from datetime import datetime
from typing import Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.models.asset import AssetCriticality, AssetEnvironment
from app.models.scan import ScanStatus, ScanType
from app.models.vulnerability import (
    AssessmentSource,
    RiskPriority,
    VerificationStatus,
    VulnerabilityCategory,
    VulnerabilitySeverity,
)


from app.schemas.remediation import RemediationSummaryResponse


class DashboardSummaryResponse(BaseModel):
    """Aggregated security posture counts scoped to the requesting user/role."""

    total_assets: int = Field(ge=0)
    completed_scans: int = Field(ge=0)
    total_vulnerabilities: int = Field(ge=0)
    critical_vulnerabilities: int = Field(ge=0)
    high_vulnerabilities: int = Field(ge=0)
    medium_vulnerabilities: int = Field(ge=0)
    low_vulnerabilities: int = Field(ge=0)
    informational_vulnerabilities: int = Field(ge=0)
    remediation_available: bool = True
    remediation_note: str = "Live remediation task tracking aggregated from PostgreSQL."
    remediation: Optional[RemediationSummaryResponse] = None


class SeverityDistributionItem(BaseModel):
    """Single bucket in the severity distribution chart."""

    severity: VulnerabilitySeverity
    label: str
    count: int = Field(ge=0)


class DashboardRecentScanItem(BaseModel):
    """Compact recent scan row with deduplicated vulnerability count."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    asset_id: UUID
    asset_name: str
    target_url: str
    scan_type: ScanType
    status: ScanStatus
    progress: int = Field(ge=0, le=100)
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    alerts_count: int = Field(ge=0)
    vulnerabilities_found: int = Field(ge=0)


class DashboardRecentVulnerabilityItem(BaseModel):
    """Compact recent vulnerability row for dashboard drill-down."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    title: str
    asset_id: UUID
    asset_name: str
    severity: VulnerabilitySeverity
    category: VulnerabilityCategory
    cvss_score: Optional[float] = None
    cvss_source: Optional[AssessmentSource] = None
    effective_cvss_score: Optional[float] = None
    effective_cvss_source: Optional[str] = None
    priority: RiskPriority
    priority_score: int = Field(ge=0, le=100)
    verification_status: VerificationStatus
    last_detected_at: datetime


class AssetRiskOverviewItem(BaseModel):
    """Aggregated asset-wise vulnerability and highest existing risk priority summary."""

    asset_id: UUID
    asset_name: str
    target_url: str
    environment: AssetEnvironment
    asset_criticality: AssetCriticality
    total_vulnerabilities: int = Field(ge=0)
    critical_count: int = Field(ge=0)
    high_count: int = Field(ge=0)
    medium_count: int = Field(ge=0)
    low_count: int = Field(ge=0)
    informational_count: int = Field(ge=0)
    highest_priority: RiskPriority
    highest_priority_score: int = Field(ge=0, le=100)
    overall_risk: RiskPriority
