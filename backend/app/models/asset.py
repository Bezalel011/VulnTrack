"""Asset inventory and target authorization ORM model."""

import enum
import uuid
from datetime import datetime
from typing import TYPE_CHECKING, Optional

from sqlalchemy import Boolean, DateTime, Enum, ForeignKey, String, Text, UniqueConstraint, Uuid
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base, TimestampMixin, UUIDPrimaryKeyMixin

if TYPE_CHECKING:
    from app.models.scan import Scan
    from app.models.user import User
    from app.models.vulnerability import Vulnerability


class AssetEnvironment(str, enum.Enum):
    """Deployment environment classification for an asset."""

    DEVELOPMENT = "DEVELOPMENT"
    STAGING = "STAGING"
    PRODUCTION = "PRODUCTION"


class AssetType(str, enum.Enum):
    """Supported authorized target types."""

    WEB_APPLICATION = "WEB_APPLICATION"
    API = "API"


class AssetCriticality(str, enum.Enum):
    """Business criticality rating used later for risk prioritization."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class AuthorizationStatus(str, enum.Enum):
    """Explicit target scan-authorization state (separate from registration)."""

    PENDING = "PENDING"
    AUTHORIZED = "AUTHORIZED"
    REVOKED = "REVOKED"


class Asset(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Registered web application or API asset owned by a VulnTrack user."""

    __tablename__ = "assets"
    __table_args__ = (
        UniqueConstraint("owner_id", "target_url", name="uq_assets_owner_target_url"),
    )

    name: Mapped[str] = mapped_column(String(150), index=True, nullable=False)
    target_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    normalized_host: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    environment: Mapped[AssetEnvironment] = mapped_column(
        Enum(AssetEnvironment, name="asset_environment", native_enum=True),
        index=True,
        nullable=False,
    )
    asset_type: Mapped[AssetType] = mapped_column(
        Enum(AssetType, name="asset_type", native_enum=True),
        index=True,
        nullable=False,
    )
    criticality: Mapped[AssetCriticality] = mapped_column(
        Enum(AssetCriticality, name="asset_criticality", native_enum=True),
        index=True,
        nullable=False,
    )

    owner_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )

    authorization_status: Mapped[AuthorizationStatus] = mapped_column(
        Enum(AuthorizationStatus, name="authorization_status", native_enum=True),
        default=AuthorizationStatus.PENDING,
        index=True,
        nullable=False,
    )
    authorization_notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    authorized_by_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    authorized_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    is_active: Mapped[bool] = mapped_column(Boolean, default=True, index=True, nullable=False)

    owner: Mapped["User"] = relationship(
        "User",
        foreign_keys=[owner_id],
        back_populates="assets",
    )
    authorized_by: Mapped[Optional["User"]] = relationship(
        "User",
        foreign_keys=[authorized_by_id],
    )
    scans: Mapped[list["Scan"]] = relationship(
        "Scan",
        back_populates="asset",
        cascade="all, delete-orphan",
    )
    vulnerabilities: Mapped[list["Vulnerability"]] = relationship(
        "Vulnerability",
        back_populates="asset",
        cascade="all, delete-orphan",
    )

    def __repr__(self) -> str:
        return (
            f"<Asset id={self.id} name={self.name!r} url={self.target_url!r} "
            f"auth={self.authorization_status.value}>"
        )
