"""Pydantic schemas for authentication, tokens, and user profiles."""

from datetime import datetime
from typing import Literal, Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator, model_validator

from app.models.user import UserRole
from app.security.password import validate_password_strength


class UserRegisterRequest(BaseModel):
    """Self-registration payload (always assigned SECURITY_ANALYST role server-side)."""

    name: str = Field(min_length=2, max_length=120)
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)

    @field_validator("name")
    @classmethod
    def clean_name(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 2:
            raise ValueError("Name must be at least 2 characters long.")
        return cleaned

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        return str(value).strip().lower()

    @field_validator("password")
    @classmethod
    def check_password_strength(cls, value: str) -> str:
        return validate_password_strength(value)


class UserLoginRequest(BaseModel):
    """Login credentials payload."""

    email: EmailStr
    password: str = Field(min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        return str(value).strip().lower()


class UserUpdateRequest(BaseModel):
    """Self-service profile update payload (cannot escalate role or toggle is_active)."""

    name: Optional[str] = Field(default=None, min_length=2, max_length=120)
    current_password: Optional[str] = Field(default=None, min_length=1, max_length=128)
    new_password: Optional[str] = Field(default=None, min_length=8, max_length=128)

    @field_validator("name")
    @classmethod
    def clean_name(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        cleaned = value.strip()
        if len(cleaned) < 2:
            raise ValueError("Name must be at least 2 characters long.")
        return cleaned

    @field_validator("new_password")
    @classmethod
    def check_new_password(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        return validate_password_strength(value)

    @model_validator(mode="after")
    def validate_password_change(self) -> "UserUpdateRequest":
        if self.new_password and not self.current_password:
            raise ValueError("current_password is required when setting a new_password.")
        if self.current_password and not self.new_password:
            raise ValueError("new_password is required when current_password is provided.")
        if self.name is None and self.new_password is None:
            raise ValueError("Provide at least one field to update (name or new_password).")
        return self


class UserResponse(BaseModel):
    """Public user representation — never includes password_hash or secrets."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    email: EmailStr
    role: UserRole
    is_active: bool
    created_at: datetime
    updated_at: datetime


class TokenResponse(BaseModel):
    """Short-lived access token response; refresh token travels in an HttpOnly cookie."""

    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in: int = Field(gt=0)
    user: UserResponse


class MessageResponse(BaseModel):
    """Simple confirmation response payload."""

    message: str


class UserRoleUpdateRequest(BaseModel):
    """Admin-only payload to change a user's RBAC role."""

    role: UserRole


class UserStatusUpdateRequest(BaseModel):
    """Admin-only payload to activate or deactivate a user account."""

    is_active: bool


class UserListResponse(BaseModel):
    """Paginated user directory response (Admin only)."""

    items: list[UserResponse]
    total: int
    page: int
    page_size: int
