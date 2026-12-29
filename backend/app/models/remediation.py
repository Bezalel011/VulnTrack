"""Normalized remediation task, comment, history, and rescan verification models."""

import enum
import uuid
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Optional

from sqlalchemy import DateTime, Enum, ForeignKey, String, Text, Uuid
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base, TimestampMixin, UUIDPrimaryKeyMixin

if TYPE_CHECKING:
    from app.models.scan import Scan
    from app.models.user import User
    from app.models.vulnerability import Vulnerability


class RemediationStatus(str, enum.Enum):
    """Lifecycle workflow states for a remediation task."""

    OPEN = "OPEN"
    IN_PROGRESS = "IN_PROGRESS"
    RESOLVED = "RESOLVED"
    ACCEPTED_RISK = "ACCEPTED_RISK"


class RemediationPriority(str, enum.Enum):
    """Task-level remediation urgency."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class RescanVerificationOutcome(str, enum.Enum):
    """Outcome of a rescan-based remediation verification attempt."""

    PENDING = "PENDING"
    PASSED = "PASSED"
    FAILED = "FAILED"
    INCONCLUSIVE = "INCONCLUSIVE"
    SCAN_FAILED = "SCAN_FAILED"
    CANCELLED = "CANCELLED"


ACTIVE_REMEDIATION_STATUSES = frozenset({RemediationStatus.OPEN, RemediationStatus.IN_PROGRESS})


class RemediationTask(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Tracks remediation work for an identified Vulnerability (separate from scanner state)."""

    __tablename__ = "remediation_tasks"

    vulnerability_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("vulnerabilities.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    status: Mapped[RemediationStatus] = mapped_column(
        Enum(RemediationStatus, name="remediation_status", native_enum=True),
        default=RemediationStatus.OPEN,
        index=True,
        nullable=False,
    )
    priority: Mapped[RemediationPriority] = mapped_column(
        Enum(RemediationPriority, name="remediation_priority", native_enum=True),
        default=RemediationPriority.MEDIUM,
        index=True,
        nullable=False,
    )

    assigned_to_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        index=True,
        nullable=True,
    )
    assigned_by_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    created_by_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        index=True,
        nullable=True,
    )

    due_date: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        index=True,
        nullable=True,
    )
    resolved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    manual_fix_recorded_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    manual_fix_note: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    accepted_risk_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    deleted_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), index=True, nullable=True
    )

    latest_verification_outcome: Mapped[Optional[RescanVerificationOutcome]] = mapped_column(
        Enum(RescanVerificationOutcome, name="rescan_verification_outcome", native_enum=True),
        index=True,
        nullable=True,
    )

    vulnerability: Mapped["Vulnerability"] = relationship(
        "Vulnerability", back_populates="remediation_tasks"
    )
    assigned_to: Mapped[Optional["User"]] = relationship("User", foreign_keys=[assigned_to_id])
    assigned_by: Mapped[Optional["User"]] = relationship("User", foreign_keys=[assigned_by_id])
    created_by: Mapped[Optional["User"]] = relationship("User", foreign_keys=[created_by_id])

    comments: Mapped[list["RemediationComment"]] = relationship(
        "RemediationComment",
        back_populates="task",
        cascade="all, delete-orphan",
    )
    history: Mapped[list["RemediationHistory"]] = relationship(
        "RemediationHistory",
        back_populates="task",
        cascade="all, delete-orphan",
    )
    verifications: Mapped[list["RemediationVerification"]] = relationship(
        "RemediationVerification",
        back_populates="task",
        cascade="all, delete-orphan",
    )

    def __repr__(self) -> str:
        return (
            f"<RemediationTask id={self.id} vuln_id={self.vulnerability_id} "
            f"status={self.status.value} priority={self.priority.value}>"
        )


class RemediationComment(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Analyst/admin notes and discussion comments on a remediation task."""

    __tablename__ = "remediation_comments"

    remediation_task_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("remediation_tasks.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    author_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    comment: Mapped[str] = mapped_column(Text, nullable=False)

    task: Mapped["RemediationTask"] = relationship("RemediationTask", back_populates="comments")
    author: Mapped[Optional["User"]] = relationship("User", foreign_keys=[author_id])


class RemediationHistory(UUIDPrimaryKeyMixin, Base):
    """Immutable audit trail of status, assignment, field, and verification changes."""

    __tablename__ = "remediation_history"

    remediation_task_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("remediation_tasks.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    changed_by_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    event_type: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    previous_status: Mapped[Optional[RemediationStatus]] = mapped_column(
        Enum(RemediationStatus, name="remediation_status", native_enum=True),
        nullable=True,
    )
    new_status: Mapped[Optional[RemediationStatus]] = mapped_column(
        Enum(RemediationStatus, name="remediation_status", native_enum=True),
        nullable=True,
    )
    change_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    task: Mapped["RemediationTask"] = relationship("RemediationTask", back_populates="history")
    changed_by: Mapped[Optional["User"]] = relationship("User", foreign_keys=[changed_by_id])


class RemediationVerification(UUIDPrimaryKeyMixin, Base):
    """Links a RemediationTask to a Scan used for rescan-based resolution verification."""

    __tablename__ = "remediation_verifications"

    remediation_task_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("remediation_tasks.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    scan_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("scans.id", ondelete="SET NULL"),
        index=True,
        nullable=True,
    )
    initiated_by_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    outcome: Mapped[RescanVerificationOutcome] = mapped_column(
        Enum(RescanVerificationOutcome, name="rescan_verification_outcome", native_enum=True),
        default=RescanVerificationOutcome.PENDING,
        index=True,
        nullable=False,
    )
    explanation: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    verified_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    task: Mapped["RemediationTask"] = relationship("RemediationTask", back_populates="verifications")
    scan: Mapped[Optional["Scan"]] = relationship("Scan")
    initiated_by: Mapped[Optional["User"]] = relationship("User", foreign_keys=[initiated_by_id])
