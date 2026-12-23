"""Pydantic request and response schemas for Asset Management and Target Authorization."""

from datetime import datetime
from typing import Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator, model_validator

from app.models.asset import (
    AssetCriticality,
    AssetEnvironment,
    AssetType,
    AuthorizationStatus,
)


class AssetOwnerSummary(BaseModel):
    """Minimal safe representation of an asset owner or authorizer."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    email: EmailStr


class AssetCreateRequest(BaseModel):
    """Payload to register a new asset.

    authorization_status, owner_id, and is_active are intentionally excluded
    to prevent mass-assignment or self-authorization.
    """

    name: str = Field(min_length=2, max_length=150)
    target_url: str = Field(min_length=8, max_length=2048)
    description: Optional[str] = Field(default=None, max_length=2000)
    environment: AssetEnvironment = AssetEnvironment.DEVELOPMENT
    asset_type: AssetType = AssetType.WEB_APPLICATION
    criticality: AssetCriticality = AssetCriticality.MEDIUM

    @field_validator("name")
    @classmethod
    def clean_name(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 2:
            raise ValueError("Asset name must be at least 2 characters long.")
        return cleaned

    @field_validator("target_url")
    @classmethod
    def strip_url(cls, value: str) -> str:
        return value.strip()

    @field_validator("description")
    @classmethod
    def clean_description(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None


class AssetUpdateRequest(BaseModel):
    """Payload to update editable asset metadata.

    Changing target_url automatically resets authorization_status to PENDING server-side.
    """

    name: Optional[str] = Field(default=None, min_length=2, max_length=150)
    target_url: Optional[str] = Field(default=None, min_length=8, max_length=2048)
    description: Optional[str] = Field(default=None, max_length=2000)
    environment: Optional[AssetEnvironment] = None
    asset_type: Optional[AssetType] = None
    criticality: Optional[AssetCriticality] = None

    @field_validator("name")
    @classmethod
    def clean_name(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        cleaned = value.strip()
        if len(cleaned) < 2:
            raise ValueError("Asset name must be at least 2 characters long.")
        return cleaned

    @field_validator("target_url")
    @classmethod
    def strip_url(cls, value: Optional[str]) -> Optional[str]:
        return value.strip() if value is not None else None

    @field_validator("description")
    @classmethod
    def clean_description(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None

    @model_validator(mode="after")
    def require_at_least_one_field(self) -> "AssetUpdateRequest":
        if not any(
            field_name in self.model_fields_set
            for field_name in ("name", "target_url", "description", "environment", "asset_type", "criticality")
        ):
            raise ValueError("Provide at least one field to update.")
        return self


class AssetStatusUpdateRequest(BaseModel):
    """Payload to toggle an asset's active/inactive state."""

    is_active: bool


class AssetAuthorizationUpdateRequest(BaseModel):
    """Admin-only payload to approve, revoke, or reset target scan authorization."""

    authorization_status: AuthorizationStatus
    authorization_notes: Optional[str] = Field(default=None, max_length=1000)

    @field_validator("authorization_notes")
    @classmethod
    def clean_notes(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None


class AssetResponse(BaseModel):
    """Public asset representation including ownership and authorization metadata."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    target_url: str
    normalized_host: str
    description: Optional[str]
    environment: AssetEnvironment
    asset_type: AssetType
    criticality: AssetCriticality
    owner_id: UUID
    owner: AssetOwnerSummary
    authorization_status: AuthorizationStatus
    authorization_notes: Optional[str]
    authorized_by: Optional[AssetOwnerSummary] = None
    authorized_at: Optional[datetime] = None
    allowlisted: bool = False
    is_active: bool
    created_at: datetime
    updated_at: datetime


class AssetListResponse(BaseModel):
    """Paginated asset listing response."""

    items: list[AssetResponse]
    total: int
    page: int
    page_size: int
