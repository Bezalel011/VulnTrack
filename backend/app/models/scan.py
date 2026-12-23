"""Vulnerability scan job and raw scanner alert ORM models."""

import enum
import uuid
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Optional

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    Enum,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base, TimestampMixin, UUIDPrimaryKeyMixin

if TYPE_CHECKING:
    from app.models.asset import Asset
    from app.models.user import User


class ScanType(str, enum.Enum):
    """Supported OWASP ZAP scan modes."""

    PASSIVE = "PASSIVE"
    ACTIVE = "ACTIVE"


class ScanStatus(str, enum.Enum):
    """Lifecycle states of a background vulnerability scan."""

    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    TIMED_OUT = "TIMED_OUT"


TERMINAL_SCAN_STATUSES = frozenset(
    {
        ScanStatus.COMPLETED,
        ScanStatus.FAILED,
        ScanStatus.CANCELLED,
        ScanStatus.TIMED_OUT,
    }
)


class Scan(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Tracks an automated OWASP ZAP scan executed via Celery/Redis."""

    __tablename__ = "scans"
    __table_args__ = (
        CheckConstraint("progress >= 0 AND progress <= 100", name="progress_range"),
        CheckConstraint("alerts_count >= 0", name="alerts_count_nonneg"),
    )

    asset_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("assets.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    initiated_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        index=True,
        nullable=True,
    )

    scan_type: Mapped[ScanType] = mapped_column(
        Enum(ScanType, name="scan_type", native_enum=True),
        index=True,
        nullable=False,
    )
    status: Mapped[ScanStatus] = mapped_column(
        Enum(ScanStatus, name="scan_status", native_enum=True),
        default=ScanStatus.QUEUED,
        index=True,
        nullable=False,
    )
    progress: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    celery_task_id: Mapped[Optional[str]] = mapped_column(String(255), index=True, nullable=True)
    zap_spider_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    zap_ascan_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    zap_context_name: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)

    target_url_snapshot: Mapped[str] = mapped_column(String(2048), nullable=False)
    alerts_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    asset: Mapped["Asset"] = relationship("Asset", back_populates="scans")
    initiator: Mapped[Optional["User"]] = relationship("User", foreign_keys=[initiated_by])
    alerts: Mapped[list["ScanAlert"]] = relationship(
        "ScanAlert",
        back_populates="scan",
        cascade="all, delete-orphan",
    )

    def __repr__(self) -> str:
        return (
            f"<Scan id={self.id} asset_id={self.asset_id} type={self.scan_type.value} "
            f"status={self.status.value} progress={self.progress}>"
        )


class ScanAlert(UUIDPrimaryKeyMixin, Base):
    """Stores raw OWASP ZAP alerts linked to a Scan (input for Phase 5 processing)."""

    __tablename__ = "scan_alerts"

    scan_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("scans.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    plugin_id: Mapped[Optional[str]] = mapped_column(String(64), index=True, nullable=True)
    alert_ref: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    url: Mapped[Optional[str]] = mapped_column(String(2048), nullable=True)
    method: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    param: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    risk: Mapped[Optional[str]] = mapped_column(String(32), index=True, nullable=True)
    confidence: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    cwe_id: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    wasc_id: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    evidence: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    solution: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    reference: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    raw_payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    scan: Mapped["Scan"] = relationship("Scan", back_populates="alerts")
