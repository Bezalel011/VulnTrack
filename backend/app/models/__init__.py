"""SQLAlchemy ORM models registered on Base.metadata for Alembic."""

from app.models.asset import (
    Asset,
    AssetCriticality,
    AssetEnvironment,
    AssetType,
    AuthorizationStatus,
)
from app.models.refresh_token import RefreshToken
from app.models.scan import Scan, ScanAlert, ScanStatus, ScanType, TERMINAL_SCAN_STATUSES
from app.models.user import User, UserRole
from app.models.vulnerability import (
    AssessmentSource,
    RiskPriority,
    ScannerConfidence,
    VerificationStatus,
    Vulnerability,
    VulnerabilityAssessment,
    VulnerabilityCategory,
    VulnerabilityDetection,
    VulnerabilitySeverity,
    VulnerabilityVerificationHistory,
)

__all__ = [
    "Asset",
    "AssetCriticality",
    "AssetEnvironment",
    "AssetType",
    "AssessmentSource",
    "AuthorizationStatus",
    "RefreshToken",
    "RiskPriority",
    "Scan",
    "ScanAlert",
    "ScanStatus",
    "ScanType",
    "ScannerConfidence",
    "TERMINAL_SCAN_STATUSES",
    "User",
    "UserRole",
    "VerificationStatus",
    "Vulnerability",
    "VulnerabilityAssessment",
    "VulnerabilityCategory",
    "VulnerabilityDetection",
    "VulnerabilitySeverity",
    "VulnerabilityVerificationHistory",
]
