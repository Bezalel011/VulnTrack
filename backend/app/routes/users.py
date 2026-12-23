"""Admin-only RBAC user management routes."""

import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.user import User, UserRole
from app.schemas.auth import (
    UserListResponse,
    UserResponse,
    UserRoleUpdateRequest,
    UserStatusUpdateRequest,
)
from app.security.dependencies import require_roles
from app.services.user_service import list_users, update_user_role, update_user_status

router = APIRouter(prefix="/users", tags=["Users (Admin)"])


@router.get(
    "",
    response_model=UserListResponse,
    summary="List registered users (Admin only)",
)
def get_users(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    _admin: User = Depends(require_roles(UserRole.ADMIN)),
    db: Session = Depends(get_db),
) -> UserListResponse:
    items, total = list_users(db, page=page, page_size=page_size)
    return UserListResponse(
        items=[UserResponse.model_validate(u) for u in items],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.patch(
    "/{user_id}/role",
    response_model=UserResponse,
    summary="Update a user's RBAC role (Admin only)",
)
def change_user_role(
    user_id: uuid.UUID,
    payload: UserRoleUpdateRequest,
    admin: User = Depends(require_roles(UserRole.ADMIN)),
    db: Session = Depends(get_db),
) -> UserResponse:
    updated = update_user_role(db, target_user_id=user_id, new_role=payload.role, actor=admin)
    return UserResponse.model_validate(updated)


@router.patch(
    "/{user_id}/status",
    response_model=UserResponse,
    summary="Activate or deactivate a user account (Admin only)",
)
def change_user_status(
    user_id: uuid.UUID,
    payload: UserStatusUpdateRequest,
    admin: User = Depends(require_roles(UserRole.ADMIN)),
    db: Session = Depends(get_db),
) -> UserResponse:
    updated = update_user_status(
        db, target_user_id=user_id, is_active=payload.is_active, actor=admin
    )
    return UserResponse.model_validate(updated)
