"""PDF security report metadata ORM model (Phase 8)."""

import enum
import uuid
from datetime import datetime
from typing import TYPE_CHECKING, Any, Optional

from sqlalchemy import DateTime, Enum, ForeignKey, Integer, JSON, String, Text, Uuid
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base, TimestampMixin, UUIDPrimaryKeyMixin

if TYPE_CHECKING:
    from app.models.asset import Asset
    from app.models.scan import Scan
    from app.models.user import User


class ReportType(str, enum.Enum):
    """Supported PDF security report scopes."""

    OVERALL = "OVERALL"
    ASSET = "ASSET"
    SCAN = "SCAN"


class ReportStatus(str, enum.Enum):
    """Lifecycle status of a report generation job."""

    PENDING = "PENDING"
    PROCESSING = "PROCESSING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


class Report(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Persists metadata for generated ReportLab PDF security reports."""

    __tablename__ = "reports"

    title: Mapped[str] = mapped_column(String(250), nullable=False)
    report_type: Mapped[ReportType] = mapped_column(
        Enum(ReportType, name="report_type", native_enum=True),
        index=True,
        nullable=False,
    )
    status: Mapped[ReportStatus] = mapped_column(
        Enum(ReportStatus, name="report_status", native_enum=True),
        default=ReportStatus.PENDING,
        index=True,
        nullable=False,
    )

    requested_by_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        index=True,
        nullable=True,
    )
    asset_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("assets.id", ondelete="SET NULL"),
        index=True,
        nullable=True,
    )
    scan_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("scans.id", ondelete="SET NULL"),
        index=True,
        nullable=True,
    )

    # Safe internal filename only (never exposed as an arbitrary filesystem path)
    storage_filename: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    file_size_bytes: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    summary_snapshot: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON, nullable=True)
    generated_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    requested_by: Mapped[Optional["User"]] = relationship("User", foreign_keys=[requested_by_id])
    asset: Mapped[Optional["Asset"]] = relationship("Asset", foreign_keys=[asset_id])
    scan: Mapped[Optional["Scan"]] = relationship("Scan", foreign_keys=[scan_id])

    def __repr__(self) -> str:
        return f"<Report id={self.id} type={self.report_type.value} status={self.status.value}>"
