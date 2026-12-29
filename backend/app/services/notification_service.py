"""Persistent user-scoped notification service with deduplication (Phase 8)."""

import logging
import uuid
from datetime import datetime, timezone

from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models.asset import Asset
from app.models.notification import Notification, NotificationType
from app.models.scan import Scan
from app.models.user import User, UserRole
from app.models.vulnerability import Vulnerability
from app.utils.exceptions import AppError

logger = logging.getLogger("vulntrack.notifications")


def create_notification(
    db: Session,
    *,
    user_id: uuid.UUID,
    title: str,
    message: str,
    notification_type: NotificationType,
    related_asset_id: uuid.UUID | None = None,
    related_scan_id: uuid.UUID | None = None,
    related_vulnerability_id: uuid.UUID | None = None,
    dedup_key: str | None = None,
    commit: bool = True,
) -> Notification | None:
    """Create a notification safely, skipping duplicates matched on (user_id, dedup_key)."""
    if dedup_key:
        existing = db.scalar(
            select(Notification.id).where(
                Notification.user_id == user_id,
                Notification.dedup_key == dedup_key,
            )
        )
        if existing is not None:
            return None

    notif = Notification(
        user_id=user_id,
        title=title.strip()[:250],
        message=message.strip()[:2000],
        notification_type=notification_type,
        related_asset_id=related_asset_id,
        related_scan_id=related_scan_id,
        related_vulnerability_id=related_vulnerability_id,
        dedup_key=dedup_key[:128] if dedup_key else None,
        is_read=False,
        created_at=datetime.now(timezone.utc),
    )
    try:
        with db.begin_nested():
            db.add(notif)
            db.flush()
        if commit:
            db.commit()
        return notif
    except IntegrityError:
        # Duplicate notification race; ignore cleanly.
        return None
    except Exception:
        logger.exception("Failed to create notification type=%s user_id=%s", notification_type, user_id)
        if commit:
            db.rollback()
        return None


def _critical_recipients(db: Session, asset: Asset) -> set[uuid.UUID]:
    """Return active asset owner plus active ADMIN users for CRITICAL findings."""
    recipients: set[uuid.UUID] = set()
    owner = db.get(User, asset.owner_id)
    if owner is not None and owner.is_active:
        recipients.add(owner.id)
    admins = list(
        db.scalars(
            select(User.id).where(User.role == UserRole.ADMIN, User.is_active.is_(True))
        )
    )
    recipients.update(admins)
    return recipients


def notify_critical_vulnerability(
    db: Session,
    *,
    asset: Asset,
    vuln: Vulnerability,
    scan_id: uuid.UUID | None = None,
    commit: bool = False,
) -> int:
    """Notify asset owner and active admins once per CRITICAL vulnerability discovery."""
    created = 0
    for uid in _critical_recipients(db, asset):
        res = create_notification(
            db,
            user_id=uid,
            title=f"Critical Finding: {vuln.title[:160]}",
            message=(
                f"A CRITICAL vulnerability was detected on asset '{asset.name}' "
                f"at {vuln.normalized_endpoint}."
            ),
            notification_type=NotificationType.CRITICAL_VULNERABILITY,
            related_asset_id=asset.id,
            related_scan_id=scan_id,
            related_vulnerability_id=vuln.id,
            dedup_key=f"crit_vuln:{vuln.id}",
            commit=commit,
        )
        if res is not None:
            created += 1
    return created


def notify_scan_completed(db: Session, scan: Scan, *, commit: bool = True) -> None:
    """Notify the initiating user when a scan completes cleanly."""
    if scan.initiated_by is None:
        return
    asset = db.get(Asset, scan.asset_id)
    asset_label = asset.name if asset else str(scan.asset_id)[:8]
    create_notification(
        db,
        user_id=scan.initiated_by,
        title=f"Scan Completed: {asset_label}",
        message=(
            f"{scan.scan_type.value} scan {str(scan.id)[:8]} on '{asset_label}' finished "
            f"with {scan.alerts_count} raw alert(s)."
        ),
        notification_type=NotificationType.SCAN_COMPLETED,
        related_asset_id=scan.asset_id,
        related_scan_id=scan.id,
        dedup_key=f"scan_done:{scan.id}",
        commit=commit,
    )


def notify_scan_failed(db: Session, scan: Scan, safe_reason: str, *, commit: bool = True) -> None:
    """Notify the initiating user on scan failure or timeout without leaking stack traces."""
    if scan.initiated_by is None:
        return
    asset = db.get(Asset, scan.asset_id)
    asset_label = asset.name if asset else str(scan.asset_id)[:8]
    sanitized_reason = (safe_reason or "Scanner encountered an error.").strip()[:300]
    create_notification(
        db,
        user_id=scan.initiated_by,
        title=f"Scan Failed: {asset_label}",
        message=(
            f"{scan.scan_type.value} scan {str(scan.id)[:8]} on '{asset_label}' "
            f"ended with status {scan.status.value}: {sanitized_reason}"
        ),
        notification_type=NotificationType.SCAN_FAILED,
        related_asset_id=scan.asset_id,
        related_scan_id=scan.id,
        dedup_key=f"scan_fail:{scan.id}",
        commit=commit,
    )


def get_unread_count(db: Session, user_id: uuid.UUID) -> int:
    return int(
        db.scalar(
            select(func.count(Notification.id)).where(
                Notification.user_id == user_id,
                Notification.is_read.is_(False),
            )
        )
        or 0
    )


def list_notifications(
    db: Session,
    current_user: User,
    *,
    is_read: bool | None = None,
    notification_type: NotificationType | None = None,
    page: int = 1,
    page_size: int = 20,
) -> tuple[list[Notification], int, int]:
    filters = [Notification.user_id == current_user.id]
    if is_read is not None:
        filters.append(Notification.is_read.is_(is_read))
    if notification_type is not None:
        filters.append(Notification.notification_type == notification_type)

    total = int(db.scalar(select(func.count(Notification.id)).where(*filters)) or 0)
    unread = get_unread_count(db, current_user.id)
    offset = (page - 1) * page_size
    items = list(
        db.scalars(
            select(Notification)
            .where(*filters)
            .order_by(Notification.created_at.desc())
            .offset(offset)
            .limit(page_size)
        )
    )
    return items, total, unread


def get_notification_for_user(
    db: Session, notification_id: uuid.UUID, current_user: User
) -> Notification:
    notif = db.get(Notification, notification_id)
    if notif is None:
        raise AppError(
            message="Notification not found.",
            status_code=404,
            code="NOTIFICATION_NOT_FOUND",
        )
    if notif.user_id != current_user.id:
        raise AppError(
            message="You do not have permission to access this notification.",
            status_code=403,
            code="FORBIDDEN",
        )
    return notif


def mark_notification_read(
    db: Session, notification_id: uuid.UUID, current_user: User
) -> Notification:
    notif = get_notification_for_user(db, notification_id, current_user)
    if not notif.is_read:
        notif.is_read = True
        notif.read_at = datetime.now(timezone.utc)
        db.add(notif)
        db.commit()
        db.refresh(notif)
    return notif


def mark_all_notifications_read(db: Session, current_user: User) -> tuple[int, int]:
    now = datetime.now(timezone.utc)
    result = db.execute(
        update(Notification)
        .where(Notification.user_id == current_user.id, Notification.is_read.is_(False))
        .values(is_read=True, read_at=now)
    )
    db.commit()
    return int(result.rowcount or 0), 0


def delete_notification(
    db: Session, notification_id: uuid.UUID, current_user: User
) -> None:
    notif = get_notification_for_user(db, notification_id, current_user)
    db.delete(notif)
    db.commit()
