"""Pydantic schemas for persistent user notifications (Phase 8)."""

from datetime import datetime
from typing import Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict

from app.models.notification import NotificationType


class NotificationResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    user_id: UUID
    title: str
    message: str
    notification_type: NotificationType
    related_asset_id: Optional[UUID] = None
    related_scan_id: Optional[UUID] = None
    related_vulnerability_id: Optional[UUID] = None
    is_read: bool
    created_at: datetime
    read_at: Optional[datetime] = None


class NotificationListResponse(BaseModel):
    items: list[NotificationResponse]
    total: int
    unread_count: int
    page: int
    page_size: int


class NotificationUnreadActionResponse(BaseModel):
    updated_count: int
    unread_count: int
