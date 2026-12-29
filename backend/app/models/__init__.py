"""SQLAlchemy ORM models registered on Base.metadata for Alembic."""

from app.models.asset import (
    Asset,
    AssetCriticality,
    AssetEnvironment,
    AssetType,
    AuthorizationStatus,
)
from app.models.audit_log import AuditLog
from app.models.notification import Notification, NotificationType
from app.models.refresh_token import RefreshToken
from app.models.report import Report, ReportStatus, ReportType
from app.models.remediation import (
    ACTIVE_REMEDIATION_STATUSES,
    RemediationComment,
    RemediationHistory,
    RemediationPriority,
    RemediationStatus,
    RemediationTask,
    RemediationVerification,
    RescanVerificationOutcome,
)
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
    "ACTIVE_REMEDIATION_STATUSES",
    "Asset",
    "AssetCriticality",
    "AssetEnvironment",
    "AssetType",
    "AssessmentSource",
    "AuditLog",
    "AuthorizationStatus",
    "Notification",
    "NotificationType",
    "RefreshToken",
    "Report",
    "ReportStatus",
    "ReportType",
    "RemediationComment",
    "RemediationHistory",
    "RemediationPriority",
    "RemediationStatus",
    "RemediationTask",
    "RemediationVerification",
    "RescanVerificationOutcome",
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
