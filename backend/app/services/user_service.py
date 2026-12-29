"""User profile and Admin RBAC user management business logic."""

import logging
import uuid

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.user import User, UserRole
from app.schemas.auth import UserUpdateRequest
from app.security.password import hash_password, verify_password
from app.services.audit_service import record_audit_event
from app.services.auth_service import revoke_all_user_sessions
from app.utils.exceptions import AppError

logger = logging.getLogger("vulntrack.users")


def update_own_profile(db: Session, user: User, payload: UserUpdateRequest) -> User:
    """Update the authenticated user's name and/or password."""
    if payload.name is not None:
        user.name = payload.name

    password_changed = False
    if payload.new_password is not None:
        if not payload.current_password or not verify_password(payload.current_password, user.password_hash):
            raise AppError(
                message="Current password is incorrect.",
                status_code=400,
                code="INVALID_CURRENT_PASSWORD",
            )
        user.password_hash = hash_password(payload.new_password)
        password_changed = True

    db.add(user)
    if password_changed:
        # Commit password change and session revocation atomically in a single transaction.
        revoke_all_user_sessions(db, user.id, commit=False)
    db.commit()
    db.refresh(user)

    if password_changed:
        logger.info("Password updated and active sessions revoked for user_id=%s", user.id)

    return user


def list_users(db: Session, *, page: int = 1, page_size: int = 20) -> tuple[list[User], int]:
    """Return paginated users ordered by creation time descending."""
    total = db.scalar(select(func.count(User.id))) or 0
    offset = (page - 1) * page_size
    items = list(
        db.scalars(
            select(User).order_by(User.created_at.desc()).offset(offset).limit(page_size)
        )
    )
    return items, int(total)


def update_user_role(db: Session, *, target_user_id: uuid.UUID, new_role: UserRole, actor: User) -> User:
    """Admin-only role update with safeguard against self-demotion."""
    target = db.get(User, target_user_id)
    if target is None:
        raise AppError(message="User not found.", status_code=404, code="USER_NOT_FOUND")

    if target.id == actor.id and new_role != UserRole.ADMIN:
        raise AppError(
            message="Administrators cannot remove their own ADMIN role.",
            status_code=400,
            code="SELF_DEMOTION_NOT_ALLOWED",
        )

    target.role = new_role
    db.commit()
    db.refresh(target)
    record_audit_event(
        db,
        action="ADMIN_USER_ROLE_CHANGED",
        entity_type="USER",
        entity_id=target.id,
        actor_user_id=actor.id,
        description=f"Admin {actor.email} changed role of {target.email} to {new_role.value}.",
        metadata={"new_role": new_role.value},
    )
    logger.info("Admin user_id=%s updated role of user_id=%s to %s", actor.id, target.id, new_role.value)
    return target


def update_user_status(db: Session, *, target_user_id: uuid.UUID, is_active: bool, actor: User) -> User:
    """Admin-only account activation/deactivation with session revocation on disable."""
    target = db.get(User, target_user_id)
    if target is None:
        raise AppError(message="User not found.", status_code=404, code="USER_NOT_FOUND")

    if target.id == actor.id and not is_active:
        raise AppError(
            message="Administrators cannot deactivate their own account.",
            status_code=400,
            code="SELF_DEACTIVATION_NOT_ALLOWED",
        )

    target.is_active = is_active
    if not is_active:
        revoke_all_user_sessions(db, target.id, commit=False)
    db.commit()
    db.refresh(target)
    record_audit_event(
        db,
        action="ADMIN_USER_STATUS_CHANGED",
        entity_type="USER",
        entity_id=target.id,
        actor_user_id=actor.id,
        description=f"Admin {actor.email} set account {target.email} active={is_active}.",
        metadata={"is_active": is_active},
    )

    logger.info(
        "Admin user_id=%s set is_active=%s for user_id=%s", actor.id, is_active, target.id
    )
    return target
