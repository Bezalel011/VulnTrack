"""Scan lifecycle orchestration, authorization enforcement, queueing, and cancellation."""

import logging
import uuid
from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from app.integrations.zap_client import ZapClient
from app.models.asset import Asset, AuthorizationStatus
from app.models.scan import Scan, ScanStatus, ScanType, TERMINAL_SCAN_STATUSES
from app.models.user import User, UserRole
from app.schemas.scan import ScanCreateRequest
from app.security.target_validator import revalidate_target_before_scan
from app.services.asset_service import get_asset_for_user
from app.services.audit_service import record_audit_event
from app.utils.config import get_settings
from app.utils.exceptions import AppError
from app.workers.celery_app import celery_app
from app.workers.scan_tasks import run_scan_task

logger = logging.getLogger("vulntrack.scans")


def _load_scan(db: Session, scan_id: uuid.UUID, *, include_alerts: bool = False) -> Scan:
    options = [selectinload(Scan.asset), selectinload(Scan.initiator)]
    if include_alerts:
        options.append(selectinload(Scan.alerts))
    stmt = select(Scan).options(*options).where(Scan.id == scan_id)
    scan = db.scalar(stmt)
    if scan is None:
        raise AppError(message="Scan not found.", status_code=404, code="SCAN_NOT_FOUND")
    return scan


def get_scan_for_user(
    db: Session,
    scan_id: uuid.UUID,
    current_user: User,
    *,
    include_alerts: bool = False,
) -> Scan:
    """Retrieve a scan enforcing asset-owner or ADMIN authorization."""
    scan = _load_scan(db, scan_id, include_alerts=include_alerts)
    if current_user.role != UserRole.ADMIN and scan.asset.owner_id != current_user.id:
        raise AppError(
            message="You do not have permission to access this scan.",
            status_code=403,
            code="FORBIDDEN",
        )
    return scan


def create_and_queue_scan(
    db: Session,
    payload: ScanCreateRequest,
    current_user: User,
) -> Scan:
    """Validate ownership/authorization/allowlist and enqueue a Celery scan job."""
    settings = get_settings()
    asset = get_asset_for_user(db, payload.asset_id, current_user)

    if not asset.is_active:
        raise AppError(
            message="Asset is inactive and cannot be scanned.",
            status_code=400,
            code="ASSET_INACTIVE",
        )

    if asset.authorization_status != AuthorizationStatus.AUTHORIZED:
        raise AppError(
            message="Asset must be AUTHORIZED by an administrator before initiating a scan.",
            status_code=403,
            code="TARGET_NOT_AUTHORIZED",
        )

    # Mandatory target & allowlist/SSRF/DNS revalidation at scan initiation
    validated = revalidate_target_before_scan(
        asset.target_url,
        is_authorized=True,
        is_active=True,
        settings=settings,
    )

    # Prevent duplicate concurrent scans against the same asset unless explicitly allowed
    if not settings.scan_allow_concurrent_per_asset:
        active_scan = db.scalar(
            select(Scan.id).where(
                Scan.asset_id == asset.id,
                Scan.status.in_([ScanStatus.QUEUED, ScanStatus.RUNNING]),
            )
        )
        if active_scan is not None:
            raise AppError(
                message="A scan is already queued or running for this asset.",
                status_code=409,
                code="CONCURRENT_SCAN_EXISTS",
            )

    scan = Scan(
        asset_id=asset.id,
        initiated_by=current_user.id,
        scan_type=payload.scan_type,
        status=ScanStatus.QUEUED,
        progress=0,
        target_url_snapshot=validated.normalized_url,
        alerts_count=0,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

    try:
        async_result = run_scan_task.delay(str(scan.id))
        scan.celery_task_id = str(async_result.id)
        db.add(scan)
        db.commit()
    except Exception as exc:
        logger.exception("Failed to enqueue Celery scan task for scan_id=%s", scan.id)
        scan.status = ScanStatus.FAILED
        scan.completed_at = datetime.now(timezone.utc)
        scan.error_message = "Unable to queue scan job. Ensure Redis and the Celery worker are running."
        db.add(scan)
        db.commit()
        raise AppError(
            message=scan.error_message,
            status_code=503,
            code="SCAN_QUEUE_UNAVAILABLE",
        ) from exc

    record_audit_event(
        db,
        action="SCAN_STARTED",
        entity_type="SCAN",
        entity_id=scan.id,
        actor_user_id=current_user.id,
        description=f"Queued {payload.scan_type.value} scan on asset '{asset.name}'.",
        metadata={"asset_id": str(asset.id), "scan_type": payload.scan_type.value},
    )
    logger.info(
        "Queued scan id=%s asset_id=%s type=%s task_id=%s user_id=%s",
        scan.id,
        asset.id,
        payload.scan_type.value,
        scan.celery_task_id,
        current_user.id,
    )
    return _load_scan(db, scan.id)


def list_scans(
    db: Session,
    current_user: User,
    *,
    asset_id: uuid.UUID | None = None,
    scan_type: ScanType | None = None,
    status: ScanStatus | None = None,
    page: int = 1,
    page_size: int = 10,
) -> tuple[list[Scan], int]:
    """List scan jobs scoped by asset ownership (global for ADMIN)."""
    stmt_filters = []
    if current_user.role != UserRole.ADMIN:
        stmt_filters.append(Asset.owner_id == current_user.id)
    if asset_id is not None:
        stmt_filters.append(Scan.asset_id == asset_id)
    if scan_type is not None:
        stmt_filters.append(Scan.scan_type == scan_type)
    if status is not None:
        stmt_filters.append(Scan.status == status)

    count_stmt = (
        select(func.count(Scan.id))
        .join(Asset, Scan.asset_id == Asset.id)
        .where(*stmt_filters)
    )
    total = db.scalar(count_stmt) or 0

    offset = (page - 1) * page_size
    list_stmt = (
        select(Scan)
        .join(Asset, Scan.asset_id == Asset.id)
        .options(selectinload(Scan.asset), selectinload(Scan.initiator))
        .where(*stmt_filters)
        .order_by(Scan.created_at.desc())
        .offset(offset)
        .limit(page_size)
    )
    items = list(db.scalars(list_stmt))
    return items, int(total)


def cancel_scan(db: Session, scan_id: uuid.UUID, current_user: User) -> Scan:
    """Cancel a QUEUED or RUNNING scan and signal OWASP ZAP / Celery to stop."""
    scan = get_scan_for_user(db, scan_id, current_user)
    if scan.status in TERMINAL_SCAN_STATUSES:
        raise AppError(
            message=f"Cannot cancel a scan in terminal state ({scan.status.value}).",
            status_code=409,
            code="SCAN_ALREADY_FINISHED",
        )

    spider_id = scan.zap_spider_id
    ascan_id = scan.zap_ascan_id
    task_id = scan.celery_task_id
    was_queued = scan.status == ScanStatus.QUEUED

    scan.status = ScanStatus.CANCELLED
    scan.completed_at = datetime.now(timezone.utc)
    scan.error_message = f"Cancelled by {current_user.email}."
    db.add(scan)
    db.commit()

    # Reconcile any pending remediation rescan verifications referencing this scan
    try:
        from app.services.remediation_service import reconcile_verifications_for_scan

        reconcile_verifications_for_scan(db, scan.id)
    except Exception:
        db.rollback()
        logger.exception("Failed to reconcile remediation verifications for cancelled scan_id=%s", scan.id)

    # Best-effort stop signals to ZAP and Celery
    zap = ZapClient()
    if spider_id:
        zap.stop_spider(spider_id)
    if ascan_id:
        zap.stop_active_scan(ascan_id)
    if was_queued and task_id:
        try:
            celery_app.control.revoke(task_id, terminate=False)
        except Exception as exc:
            logger.warning("Failed to revoke queued Celery task %s: %s", task_id, exc)

    record_audit_event(
        db,
        action="SCAN_CANCELLED",
        entity_type="SCAN",
        entity_id=scan.id,
        actor_user_id=current_user.id,
        description=f"Cancelled scan {str(scan.id)[:8]}.",
        metadata={"asset_id": str(scan.asset_id)},
    )
    logger.info("Scan id=%s cancelled by user_id=%s", scan.id, current_user.id)
    return _load_scan(db, scan.id)
