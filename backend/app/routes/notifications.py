"""User-scoped persistent notification API routes (Phase 8)."""

import uuid
from typing import Optional

from fastapi import APIRouter, Depends, Query, Response, status
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.notification import NotificationType
from app.models.user import User
from app.schemas.notification import (
    NotificationListResponse,
    NotificationResponse,
    NotificationUnreadActionResponse,
)
from app.security.dependencies import get_current_user
from app.services.notification_service import (
    delete_notification,
    get_notification_for_user,
    list_notifications,
    mark_all_notifications_read,
    mark_notification_read,
)

router = APIRouter(prefix="/notifications", tags=["Notifications"])


@router.get(
    "",
    response_model=NotificationListResponse,
    summary="List authenticated user's notifications with unread count, filters, and pagination",
)
def get_notifications(
    is_read: Optional[bool] = Query(default=None),
    notification_type: Optional[NotificationType] = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> NotificationListResponse:
    items, total, unread = list_notifications(
        db,
        current_user,
        is_read=is_read,
        notification_type=notification_type,
        page=page,
        page_size=page_size,
    )
    return NotificationListResponse(
        items=[NotificationResponse.model_validate(n) for n in items],
        total=total,
        unread_count=unread,
        page=page,
        page_size=page_size,
    )


@router.patch(
    "/read-all",
    response_model=NotificationUnreadActionResponse,
    summary="Mark all of the authenticated user's notifications as read",
)
def read_all_notifications(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> NotificationUnreadActionResponse:
    updated, unread = mark_all_notifications_read(db, current_user)
    return NotificationUnreadActionResponse(updated_count=updated, unread_count=unread)


@router.get(
    "/{notification_id}",
    response_model=NotificationResponse,
    summary="Retrieve a single notification belonging to the current user",
)
def get_notification(
    notification_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> NotificationResponse:
    notif = get_notification_for_user(db, notification_id, current_user)
    return NotificationResponse.model_validate(notif)


@router.patch(
    "/{notification_id}/read",
    response_model=NotificationResponse,
    summary="Mark a single notification as read",
)
def read_notification(
    notification_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> NotificationResponse:
    notif = mark_notification_read(db, notification_id, current_user)
    return NotificationResponse.model_validate(notif)


@router.delete(
    "/{notification_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a notification belonging to the current user",
)
def remove_notification(
    notification_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    delete_notification(db, notification_id, current_user)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
