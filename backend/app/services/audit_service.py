"""Centralized append-only audit logging service with recursive metadata sanitization."""

import logging
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from app.models.audit_log import AuditLog
from app.models.user import User, UserRole
from app.utils.exceptions import AppError

logger = logging.getLogger("vulntrack.audit")

_SENSITIVE_KEY_TOKENS = (
    "password",
    "passwd",
    "secret",
    "token",
    "authorization",
    "cookie",
    "api_key",
    "apikey",
    "x-zap-api-key",
    "credential",
    "jwt",
)


def sanitize_metadata(value: Any) -> Any:
    """Recursively strip secrets, passwords, tokens, cookies, and auth headers."""
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            lower = key_str.lower()
            if any(tok in lower for tok in _SENSITIVE_KEY_TOKENS):
                cleaned[key_str] = "[REDACTED]"
            else:
                cleaned[key_str] = sanitize_metadata(v)
        return cleaned
    if isinstance(value, list):
        return [sanitize_metadata(item) for item in value[:50]]
    if isinstance(value, (str, int, float, bool)) or value is None:
        if isinstance(value, str) and len(value) > 500:
            return value[:500] + "..."
        return value
    return str(value)[:500]


def record_audit_event(
    db: Session,
    *,
    action: str,
    entity_type: str,
    description: str,
    actor_user_id: uuid.UUID | None = None,
    entity_id: str | uuid.UUID | None = None,
    metadata: dict[str, Any] | None = None,
    ip_address: str | None = None,
    user_agent: str | None = None,
    commit: bool = True,
) -> AuditLog | None:
    """Append a sanitized security audit record (never raises to break caller workflows)."""
    try:
        entry = AuditLog(
            actor_user_id=actor_user_id,
            action=action.strip().upper()[:80],
            entity_type=entity_type.strip().upper()[:60],
            entity_id=str(entity_id)[:64] if entity_id is not None else None,
            description=description.strip()[:2000],
            metadata_json=sanitize_metadata(metadata or {}),
            ip_address=ip_address[:64] if ip_address else None,
            user_agent=user_agent[:512] if user_agent else None,
            created_at=datetime.now(timezone.utc),
        )
        with db.begin_nested():
            db.add(entry)
            db.flush()
        if commit:
            db.commit()
        return entry
    except Exception:
        logger.exception("Failed to write audit log event action=%s entity_type=%s", action, entity_type)
        if commit:
            db.rollback()
        return None


def list_audit_logs(
    db: Session,
    current_user: User,
    *,
    action: str | None = None,
    entity_type: str | None = None,
    actor_user_id: uuid.UUID | None = None,
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    page: int = 1,
    page_size: int = 20,
) -> tuple[list[AuditLog], int]:
    """List append-only audit logs with strict RBAC (ADMIN global, analyst own events only)."""
    filters = []
    if current_user.role != UserRole.ADMIN:
        filters.append(AuditLog.actor_user_id == current_user.id)
    elif actor_user_id is not None:
        filters.append(AuditLog.actor_user_id == actor_user_id)

    if action and action.strip():
        filters.append(AuditLog.action == action.strip().upper())
    if entity_type and entity_type.strip():
        filters.append(AuditLog.entity_type == entity_type.strip().upper())
    if date_from is not None:
        filters.append(AuditLog.created_at >= date_from)
    if date_to is not None:
        filters.append(AuditLog.created_at <= date_to)

    total = db.scalar(select(func.count(AuditLog.id)).where(*filters)) or 0
    offset = (page - 1) * page_size
    stmt = (
        select(AuditLog)
        .options(selectinload(AuditLog.actor))
        .where(*filters)
        .order_by(AuditLog.created_at.desc())
        .offset(offset)
        .limit(page_size)
    )
    items = list(db.scalars(stmt))
    return items, int(total)


def get_audit_log_for_user(db: Session, log_id: uuid.UUID, current_user: User) -> AuditLog:
    """Retrieve a single audit entry enforcing ADMIN global or own-actor visibility."""
    entry = db.scalar(
        select(AuditLog).options(selectinload(AuditLog.actor)).where(AuditLog.id == log_id)
    )
    if entry is None:
        raise AppError(message="Audit log entry not found.", status_code=404, code="AUDIT_NOT_FOUND")
    if current_user.role != UserRole.ADMIN and entry.actor_user_id != current_user.id:
        raise AppError(
            message="You do not have permission to view this audit log entry.",
            status_code=403,
            code="FORBIDDEN",
        )
    return entry
