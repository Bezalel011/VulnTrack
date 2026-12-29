"""Remediation workflow, assignment, comment, history, and rescan verification service."""

import logging
import uuid
from datetime import datetime, timezone

from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session, selectinload

from app.models.asset import Asset
from app.models.remediation import (
    ACTIVE_REMEDIATION_STATUSES,
    RemediationComment,
    RemediationHistory,
    RemediationPriority,
    RemediationStatus,
    RemediationTask,
    RemediationVerification,
    RescanVerificationOutcome,
)
from app.models.scan import Scan, ScanAlert, ScanStatus, ScanType, TERMINAL_SCAN_STATUSES
from app.models.user import User, UserRole
from app.models.vulnerability import Vulnerability, VulnerabilityDetection
from app.schemas.remediation import (
    RemediationAssignRequest,
    RemediationCommentCreateRequest,
    RemediationCreateRequest,
    RemediationSummaryResponse,
    RemediationTaskDetailResponse,
    RemediationTaskResponse,
    RemediationUpdateRequest,
    RemediationVerifyRequest,
)
from app.schemas.scan import ScanCreateRequest
from app.services.audit_service import record_audit_event
from app.services.scan_service import create_and_queue_scan
from app.services.vuln_processing.cvss_risk import to_utc
from app.services.vuln_processing.normalizer import normalize_endpoint
from app.services.vulnerability_service import get_vulnerability_for_user
from app.utils.exceptions import AppError

logger = logging.getLogger("vulntrack.remediation")

# Allowed manual transitions via PATCH /remediation/{id}.
# Note: RESOLVED can ONLY be set automatically by completed rescan verification!
ALLOWED_MANUAL_TRANSITIONS: dict[RemediationStatus, frozenset[RemediationStatus]] = {
    RemediationStatus.OPEN: frozenset({RemediationStatus.IN_PROGRESS, RemediationStatus.ACCEPTED_RISK}),
    RemediationStatus.IN_PROGRESS: frozenset({RemediationStatus.OPEN, RemediationStatus.ACCEPTED_RISK}),
    RemediationStatus.RESOLVED: frozenset({RemediationStatus.IN_PROGRESS}),
    RemediationStatus.ACCEPTED_RISK: frozenset({RemediationStatus.OPEN, RemediationStatus.IN_PROGRESS}),
}


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _is_overdue(task: RemediationTask, now: datetime | None = None) -> bool:
    if task.due_date is None or task.status not in ACTIVE_REMEDIATION_STATUSES:
        return False
    ref = now or _utc_now()
    return to_utc(task.due_date) < ref


def _load_task(db: Session, task_id: uuid.UUID, *, include_details: bool = False) -> RemediationTask:
    options = [
        selectinload(RemediationTask.vulnerability).selectinload(Vulnerability.asset),
        selectinload(RemediationTask.assigned_to),
        selectinload(RemediationTask.assigned_by),
        selectinload(RemediationTask.created_by),
    ]
    if include_details:
        options.extend(
            [
                selectinload(RemediationTask.comments).selectinload(RemediationComment.author),
                selectinload(RemediationTask.history).selectinload(RemediationHistory.changed_by),
                selectinload(RemediationTask.verifications).selectinload(
                    RemediationVerification.scan
                ),
                selectinload(RemediationTask.verifications).selectinload(
                    RemediationVerification.initiated_by
                ),
            ]
        )
    stmt = select(RemediationTask).options(*options).where(RemediationTask.id == task_id)
    task = db.scalar(stmt)
    if task is None:
        raise AppError(
            message="Remediation task not found.",
            status_code=404,
            code="REMEDIATION_NOT_FOUND",
        )
    return task


def get_task_for_user(
    db: Session,
    task_id: uuid.UUID,
    current_user: User,
    *,
    include_details: bool = False,
) -> RemediationTask:
    """Retrieve a remediation task enforcing asset-owner or ADMIN authorization."""
    task = _load_task(db, task_id, include_details=include_details)
    if current_user.role != UserRole.ADMIN and task.vulnerability.asset.owner_id != current_user.id:
        raise AppError(
            message="You do not have permission to access this remediation task.",
            status_code=403,
            code="FORBIDDEN",
        )
    return task


def _validate_assignee(db: Session, assignee_id: uuid.UUID | None) -> User | None:
    if assignee_id is None:
        return None
    user = db.get(User, assignee_id)
    if user is None:
        raise AppError(
            message="Assigned user does not exist.",
            status_code=404,
            code="ASSIGNEE_NOT_FOUND",
        )
    if not user.is_active:
        raise AppError(
            message="Cannot assign a remediation task to an inactive user.",
            status_code=400,
            code="ASSIGNEE_INACTIVE",
        )
    if user.role not in {UserRole.ADMIN, UserRole.SECURITY_ANALYST}:
        raise AppError(
            message="User is not eligible to receive remediation assignments.",
            status_code=400,
            code="ASSIGNEE_INELIGIBLE",
        )
    return user


def _record_history(
    db: Session,
    *,
    task_id: uuid.UUID,
    changed_by_id: uuid.UUID | None,
    event_type: str,
    previous_status: RemediationStatus | None = None,
    new_status: RemediationStatus | None = None,
    change_reason: str | None = None,
) -> None:
    db.add(
        RemediationHistory(
            remediation_task_id=task_id,
            changed_by_id=changed_by_id,
            event_type=event_type,
            previous_status=previous_status,
            new_status=new_status,
            change_reason=change_reason,
            created_at=_utc_now(),
        )
    )


def _ensure_not_archived(task: RemediationTask) -> None:
    if task.deleted_at is not None:
        raise AppError(
            message="This remediation task is archived and cannot be modified.",
            status_code=409,
            code="TASK_ARCHIVED",
        )


def serialize_task(task: RemediationTask, *, comments_count: int = 0) -> RemediationTaskResponse:
    now = _utc_now()
    data = RemediationTaskResponse.model_validate(task)
    data.is_archived = task.deleted_at is not None
    data.is_overdue = False if task.deleted_at is not None else _is_overdue(task, now)
    data.comments_count = comments_count
    return data


def serialize_task_detail(task: RemediationTask) -> RemediationTaskDetailResponse:
    base = serialize_task(task, comments_count=len(task.comments or []))
    comments_sorted = sorted(task.comments or [], key=lambda c: to_utc(c.created_at))
    history_sorted = sorted(task.history or [], key=lambda h: to_utc(h.created_at), reverse=True)
    verifications_sorted = sorted(
        task.verifications or [], key=lambda v: to_utc(v.created_at), reverse=True
    )
    return RemediationTaskDetailResponse(
        **base.model_dump(),
        comments=comments_sorted,
        history=history_sorted,
        verifications=verifications_sorted,
    )


def list_eligible_assignees(db: Session) -> list[User]:
    """Return active eligible users (ADMIN or SECURITY_ANALYST) for task assignment."""
    stmt = (
        select(User)
        .where(
            User.is_active.is_(True),
            User.role.in_([UserRole.ADMIN, UserRole.SECURITY_ANALYST]),
        )
        .order_by(User.name.asc(), User.email.asc())
    )
    return list(db.scalars(stmt))


def get_remediation_summary(db: Session, current_user: User) -> RemediationSummaryResponse:
    """Compute real SQL-aggregated remediation task counts scoped by RBAC/ownership."""
    now = _utc_now()
    filters = [RemediationTask.deleted_at.is_(None)]
    if current_user.role != UserRole.ADMIN:
        filters.append(Asset.owner_id == current_user.id)

    row = db.execute(
        select(
            func.count(RemediationTask.id).label("total"),
            func.coalesce(
                func.sum(case((RemediationTask.status == RemediationStatus.OPEN, 1), else_=0)), 0
            ).label("open_cnt"),
            func.coalesce(
                func.sum(
                    case((RemediationTask.status == RemediationStatus.IN_PROGRESS, 1), else_=0)
                ),
                0,
            ).label("in_prog"),
            func.coalesce(
                func.sum(case((RemediationTask.status == RemediationStatus.RESOLVED, 1), else_=0)),
                0,
            ).label("resolved"),
            func.coalesce(
                func.sum(
                    case((RemediationTask.status == RemediationStatus.ACCEPTED_RISK, 1), else_=0)
                ),
                0,
            ).label("accepted"),
            func.coalesce(
                func.sum(
                    case(
                        (
                            (RemediationTask.status.in_(list(ACTIVE_REMEDIATION_STATUSES)))
                            & (RemediationTask.due_date.is_not(None))
                            & (RemediationTask.due_date < now),
                            1,
                        ),
                        else_=0,
                    )
                ),
                0,
            ).label("overdue"),
        )
        .join(Vulnerability, RemediationTask.vulnerability_id == Vulnerability.id)
        .join(Asset, Vulnerability.asset_id == Asset.id)
        .where(*filters)
    ).one()

    total = int(row.total)
    resolved = int(row.resolved)
    accepted = int(row.accepted)
    completion = round(((resolved + accepted) / total) * 100.0, 1) if total > 0 else 0.0

    return RemediationSummaryResponse(
        total_tasks=total,
        open_tasks=int(row.open_cnt),
        in_progress_tasks=int(row.in_prog),
        resolved_tasks=resolved,
        accepted_risk_tasks=accepted,
        overdue_tasks=int(row.overdue),
        completion_percentage=completion,
    )


def create_remediation_task(
    db: Session,
    payload: RemediationCreateRequest,
    current_user: User,
) -> RemediationTask:
    """Create a remediation task linked to an accessible vulnerability."""
    vuln = get_vulnerability_for_user(db, payload.vulnerability_id, current_user)
    assignee = _validate_assignee(db, payload.assigned_to_id)

    # Enforce at most one active (OPEN or IN_PROGRESS) non-archived task per vulnerability
    existing_active = db.scalar(
        select(RemediationTask.id).where(
            RemediationTask.vulnerability_id == vuln.id,
            RemediationTask.deleted_at.is_(None),
            RemediationTask.status.in_(list(ACTIVE_REMEDIATION_STATUSES)),
        )
    )
    if existing_active is not None:
        raise AppError(
            message="An active remediation task (OPEN or IN_PROGRESS) already exists for this vulnerability.",
            status_code=409,
            code="ACTIVE_REMEDIATION_EXISTS",
        )

    due_date = to_utc(payload.due_date) if payload.due_date is not None else None
    task = RemediationTask(
        vulnerability_id=vuln.id,
        title=payload.title,
        description=payload.description,
        status=RemediationStatus.OPEN,
        priority=payload.priority,
        assigned_to_id=assignee.id if assignee else None,
        assigned_by_id=current_user.id if assignee else None,
        created_by_id=current_user.id,
        due_date=due_date,
    )
    db.add(task)
    db.flush()

    reason = (
        f"Task created and assigned to {assignee.name} ({assignee.email})."
        if assignee
        else "Task created (unassigned)."
    )
    _record_history(
        db,
        task_id=task.id,
        changed_by_id=current_user.id,
        event_type="CREATED",
        previous_status=None,
        new_status=RemediationStatus.OPEN,
        change_reason=reason,
    )
    db.commit()
    record_audit_event(
        db,
        action="REMEDIATION_CREATED",
        entity_type="REMEDIATION",
        entity_id=task.id,
        actor_user_id=current_user.id,
        description=f"Created remediation task '{task.title}'.",
        metadata={"vulnerability_id": str(vuln.id), "priority": task.priority.value},
    )
    logger.info("Created remediation task id=%s vuln_id=%s by user_id=%s", task.id, vuln.id, current_user.id)
    return _load_task(db, task.id, include_details=True)


def list_remediation_tasks(
    db: Session,
    current_user: User,
    *,
    status: RemediationStatus | None = None,
    priority: RemediationPriority | None = None,
    assigned_to_id: uuid.UUID | None = None,
    asset_id: uuid.UUID | None = None,
    vulnerability_id: uuid.UUID | None = None,
    overdue: bool | None = None,
    search: str | None = None,
    page: int = 1,
    page_size: int = 15,
) -> tuple[list[RemediationTaskResponse], int]:
    """List active (non-archived) remediation tasks with combined server-side filters."""
    now = _utc_now()
    filters = [RemediationTask.deleted_at.is_(None)]
    if current_user.role != UserRole.ADMIN:
        filters.append(Asset.owner_id == current_user.id)
    if status is not None:
        filters.append(RemediationTask.status == status)
    if priority is not None:
        filters.append(RemediationTask.priority == priority)
    if assigned_to_id is not None:
        filters.append(RemediationTask.assigned_to_id == assigned_to_id)
    if asset_id is not None:
        filters.append(Vulnerability.asset_id == asset_id)
    if vulnerability_id is not None:
        filters.append(RemediationTask.vulnerability_id == vulnerability_id)
    if overdue is True:
        filters.append(RemediationTask.status.in_(list(ACTIVE_REMEDIATION_STATUSES)))
        filters.append(RemediationTask.due_date.is_not(None))
        filters.append(RemediationTask.due_date < now)
    elif overdue is False:
        filters.append(
            or_(
                ~RemediationTask.status.in_(list(ACTIVE_REMEDIATION_STATUSES)),
                RemediationTask.due_date.is_(None),
                RemediationTask.due_date >= now,
            )
        )
    if search:
        raw_term = search.strip()
        if raw_term:
            escaped = raw_term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            term = f"%{escaped}%"
            filters.append(
                or_(
                    RemediationTask.title.ilike(term, escape="\\"),
                    Vulnerability.title.ilike(term, escape="\\"),
                    Asset.name.ilike(term, escape="\\"),
                )
            )

    count_stmt = (
        select(func.count(RemediationTask.id))
        .join(Vulnerability, RemediationTask.vulnerability_id == Vulnerability.id)
        .join(Asset, Vulnerability.asset_id == Asset.id)
        .where(*filters)
    )
    total = db.scalar(count_stmt) or 0

    offset = (page - 1) * page_size
    list_stmt = (
        select(RemediationTask)
        .join(Vulnerability, RemediationTask.vulnerability_id == Vulnerability.id)
        .join(Asset, Vulnerability.asset_id == Asset.id)
        .options(
            selectinload(RemediationTask.vulnerability).selectinload(Vulnerability.asset),
            selectinload(RemediationTask.assigned_to),
            selectinload(RemediationTask.assigned_by),
            selectinload(RemediationTask.created_by),
        )
        .where(*filters)
        .order_by(RemediationTask.created_at.desc())
        .offset(offset)
        .limit(page_size)
    )
    tasks = list(db.scalars(list_stmt))

    counts_map: dict[uuid.UUID, int] = {}
    if tasks:
        task_ids = [t.id for t in tasks]
        rows = db.execute(
            select(
                RemediationComment.remediation_task_id,
                func.count(RemediationComment.id),
            )
            .where(RemediationComment.remediation_task_id.in_(task_ids))
            .group_by(RemediationComment.remediation_task_id)
        ).all()
        counts_map = {tid: int(cnt) for tid, cnt in rows}

    return [serialize_task(t, comments_count=counts_map.get(t.id, 0)) for t in tasks], int(total)


def update_remediation_task(
    db: Session,
    task_id: uuid.UUID,
    payload: RemediationUpdateRequest,
    current_user: User,
) -> RemediationTask:
    """Update task metadata and validate strict status workflow transitions."""
    task = get_task_for_user(db, task_id, current_user)
    _ensure_not_archived(task)
    changes: list[str] = []

    if payload.title is not None and payload.title != task.title:
        task.title = payload.title
        changes.append("Title updated")
    if payload.description is not None and payload.description != task.description:
        task.description = payload.description
        changes.append("Description updated")
    if payload.priority is not None and payload.priority != task.priority:
        old_p = task.priority.value
        task.priority = payload.priority
        changes.append(f"Priority changed from {old_p} to {payload.priority.value}")
    if payload.clear_due_date and task.due_date is not None:
        task.due_date = None
        changes.append("Due date cleared")
    elif payload.due_date is not None:
        new_due = to_utc(payload.due_date)
        if task.due_date is None or to_utc(task.due_date) != new_due:
            task.due_date = new_due
            changes.append(f"Due date updated to {new_due.date().isoformat()}")

    if payload.accepted_risk_reason is not None and payload.status is None:
        task.accepted_risk_reason = payload.accepted_risk_reason
        changes.append("Accepted risk rationale updated")

    if payload.manual_fix_recorded:
        if task.status == RemediationStatus.RESOLVED:
            raise AppError(
                message="Task is already verified and RESOLVED.",
                status_code=400,
                code="ALREADY_RESOLVED",
            )
        prev_status = task.status
        task.manual_fix_recorded_at = _utc_now()
        task.manual_fix_note = payload.manual_fix_note or payload.change_reason or "Fix reported manually; awaiting rescan verification."
        # Keep verification strictly pending — never mark RESOLVED from manual fix claim.
        if task.status == RemediationStatus.OPEN:
            task.status = RemediationStatus.IN_PROGRESS
        _record_history(
            db,
            task_id=task.id,
            changed_by_id=current_user.id,
            event_type="MANUAL_FIX_RECORDED",
            previous_status=prev_status,
            new_status=task.status,
            change_reason=task.manual_fix_note,
        )

    if payload.status is not None and payload.status != task.status:
        current_status = task.status
        target_status = payload.status

        if target_status == RemediationStatus.RESOLVED:
            raise AppError(
                message=(
                    "Remediation tasks cannot be marked RESOLVED manually. "
                    "Initiate a rescan verification so OWASP ZAP confirms the vulnerability is no longer detected."
                ),
                status_code=400,
                code="RESOLUTION_REQUIRES_VERIFICATION",
            )

        allowed = ALLOWED_MANUAL_TRANSITIONS.get(current_status, frozenset())
        if target_status not in allowed:
            raise AppError(
                message=f"Invalid status transition from {current_status.value} to {target_status.value}.",
                status_code=400,
                code="INVALID_STATUS_TRANSITION",
            )

        if target_status == RemediationStatus.ACCEPTED_RISK:
            reason_text = payload.accepted_risk_reason or payload.change_reason or task.accepted_risk_reason
            if not reason_text:
                raise AppError(
                    message="Provide an accepted_risk_reason when moving a task to ACCEPTED_RISK.",
                    status_code=400,
                    code="ACCEPTED_RISK_REASON_REQUIRED",
                )
            task.accepted_risk_reason = reason_text
        elif current_status == RemediationStatus.ACCEPTED_RISK:
            task.accepted_risk_reason = None
        elif current_status == RemediationStatus.RESOLVED:
            task.resolved_at = None

        task.status = target_status
        _record_history(
            db,
            task_id=task.id,
            changed_by_id=current_user.id,
            event_type="STATUS_CHANGE",
            previous_status=current_status,
            new_status=target_status,
            change_reason=payload.change_reason or payload.accepted_risk_reason,
        )

    if changes:
        reason_str = "; ".join(changes)
        if payload.change_reason and payload.status is None:
            reason_str = f"{reason_str} ({payload.change_reason})"
        _record_history(
            db,
            task_id=task.id,
            changed_by_id=current_user.id,
            event_type="UPDATED",
            previous_status=task.status,
            new_status=task.status,
            change_reason=reason_str,
        )

    db.add(task)
    db.commit()
    record_audit_event(
        db,
        action="REMEDIATION_UPDATED",
        entity_type="REMEDIATION",
        entity_id=task.id,
        actor_user_id=current_user.id,
        description=f"Updated remediation task '{task.title}' (status={task.status.value}).",
        metadata={"status": task.status.value, "manual_fix_recorded": bool(payload.manual_fix_recorded)},
    )
    return _load_task(db, task.id, include_details=True)


def delete_remediation_task(db: Session, task_id: uuid.UUID, current_user: User) -> None:
    """Soft-delete (archive) a remediation task while preserving all historical records."""
    task = get_task_for_user(db, task_id, current_user)
    if task.deleted_at is not None:
        # Idempotent repeated DELETE: preserve original deleted_at and avoid duplicate history.
        return
    task.deleted_at = _utc_now()
    _record_history(
        db,
        task_id=task.id,
        changed_by_id=current_user.id,
        event_type="ARCHIVED",
        previous_status=task.status,
        new_status=task.status,
        change_reason="Task archived (soft-deleted); comments, history, and verifications preserved.",
    )
    db.add(task)
    db.commit()
    record_audit_event(
        db,
        action="REMEDIATION_ARCHIVED",
        entity_type="REMEDIATION",
        entity_id=task.id,
        actor_user_id=current_user.id,
        description=f"Archived (soft-deleted) remediation task '{task.title}'.",
    )
    logger.info("Archived (soft-deleted) remediation task id=%s by user_id=%s", task_id, current_user.id)


def assign_remediation_task(
    db: Session,
    task_id: uuid.UUID,
    payload: RemediationAssignRequest,
    current_user: User,
) -> RemediationTask:
    """Assign, reassign, or unassign a remediation task to an active eligible user."""
    task = get_task_for_user(db, task_id, current_user)
    _ensure_not_archived(task)
    new_assignee = _validate_assignee(db, payload.assigned_to_id)
    prev_assignee_id = task.assigned_to_id
    new_assignee_id = new_assignee.id if new_assignee else None
    if prev_assignee_id == new_assignee_id:
        return _load_task(db, task.id, include_details=True)

    prev_name = task.assigned_to.name if task.assigned_to else "Unassigned"

    if new_assignee is None:
        task.assigned_to_id = None
        task.assigned_by_id = current_user.id
        desc = f"Unassigned (previously {prev_name})."
    else:
        task.assigned_to_id = new_assignee.id
        task.assigned_by_id = current_user.id
        verb = "Assigned" if prev_assignee_id is None else f"Reassigned from {prev_name}"
        desc = f"{verb} to {new_assignee.name} ({new_assignee.email})."

    if payload.reason:
        desc = f"{desc} Note: {payload.reason}"

    _record_history(
        db,
        task_id=task.id,
        changed_by_id=current_user.id,
        event_type="ASSIGNMENT_CHANGE",
        previous_status=task.status,
        new_status=task.status,
        change_reason=desc,
    )
    db.add(task)
    db.commit()
    record_audit_event(
        db,
        action="REMEDIATION_ASSIGNED",
        entity_type="REMEDIATION",
        entity_id=task.id,
        actor_user_id=current_user.id,
        description=desc,
        metadata={"assigned_to_id": str(new_assignee_id) if new_assignee_id else None},
    )
    return _load_task(db, task.id, include_details=True)


def add_remediation_comment(
    db: Session,
    task_id: uuid.UUID,
    payload: RemediationCommentCreateRequest,
    current_user: User,
) -> RemediationComment:
    task = get_task_for_user(db, task_id, current_user)
    _ensure_not_archived(task)
    comment = RemediationComment(
        remediation_task_id=task.id,
        author_id=current_user.id,
        comment=payload.comment,
    )
    db.add(comment)
    db.commit()
    return db.scalar(
        select(RemediationComment)
        .options(selectinload(RemediationComment.author))
        .where(RemediationComment.id == comment.id)
    )


def list_remediation_comments(
    db: Session, task_id: uuid.UUID, current_user: User
) -> list[RemediationComment]:
    task = get_task_for_user(db, task_id, current_user, include_details=True)
    return sorted(task.comments or [], key=lambda c: to_utc(c.created_at))


def list_remediation_history(
    db: Session, task_id: uuid.UUID, current_user: User
) -> list[RemediationHistory]:
    task = get_task_for_user(db, task_id, current_user, include_details=True)
    return sorted(task.history or [], key=lambda h: to_utc(h.created_at), reverse=True)


def initiate_rescan_verification(
    db: Session,
    task_id: uuid.UUID,
    payload: RemediationVerifyRequest,
    current_user: User,
) -> RemediationVerification:
    """Queue a genuine OWASP ZAP rescan using the existing Phase 4 scanning pipeline."""
    task = get_task_for_user(db, task_id, current_user)
    _ensure_not_archived(task)

    if task.status == RemediationStatus.RESOLVED:
        raise AppError(
            message="This remediation task is already marked RESOLVED.",
            status_code=409,
            code="ALREADY_RESOLVED",
        )

    pending = db.scalar(
        select(RemediationVerification.id).where(
            RemediationVerification.remediation_task_id == task.id,
            RemediationVerification.outcome == RescanVerificationOutcome.PENDING,
        )
    )
    if pending is not None:
        raise AppError(
            message="A rescan verification is already pending for this remediation task.",
            status_code=409,
            code="VERIFICATION_ALREADY_PENDING",
        )

    # Reuse Phase 4 scan creation (enforces ownership, active state, AUTHORIZED, allowlist, SSRF, concurrency)
    scan = create_and_queue_scan(
        db,
        ScanCreateRequest(asset_id=task.vulnerability.asset_id, scan_type=payload.scan_type),
        current_user,
    )

    verification = RemediationVerification(
        remediation_task_id=task.id,
        scan_id=scan.id,
        initiated_by_id=current_user.id,
        outcome=RescanVerificationOutcome.PENDING,
        explanation=f"Queued {payload.scan_type.value} rescan ({str(scan.id)[:8]}) to verify remediation.",
    )
    task.latest_verification_outcome = RescanVerificationOutcome.PENDING
    db.add(verification)
    db.add(task)
    _record_history(
        db,
        task_id=task.id,
        changed_by_id=current_user.id,
        event_type="VERIFICATION_STARTED",
        previous_status=task.status,
        new_status=task.status,
        change_reason=verification.explanation,
    )
    db.commit()
    record_audit_event(
        db,
        action="REMEDIATION_VERIFICATION_STARTED",
        entity_type="REMEDIATION",
        entity_id=task.id,
        actor_user_id=current_user.id,
        description=verification.explanation or "Verification rescan initiated.",
        metadata={"scan_id": str(scan.id), "scan_type": payload.scan_type.value},
    )

    return db.scalar(
        select(RemediationVerification)
        .options(
            selectinload(RemediationVerification.scan),
            selectinload(RemediationVerification.initiated_by),
        )
        .where(RemediationVerification.id == verification.id)
    )


def _check_verification_coverage(
    db: Session,
    *,
    scan: Scan,
    vuln: Vulnerability,
    endpoint_results: dict[str, dict[str, str]] | None,
) -> tuple[bool, str | None]:
    """Return (is_sufficient, inconclusive_reason) before allowing PASSED/RESOLVED.

    Prevents false resolution when a rescan did not adequately check the original endpoint.
    """
    # 1. Active-only finding cannot be proven fixed by a PASSIVE-only rescan.
    prior_scan_types = set(
        db.scalars(
            select(Scan.scan_type)
            .join(VulnerabilityDetection, VulnerabilityDetection.scan_id == Scan.id)
            .where(
                VulnerabilityDetection.vulnerability_id == vuln.id,
                Scan.id != scan.id,
            )
            .distinct()
        )
    )
    if (
        ScanType.ACTIVE in prior_scan_types
        and ScanType.PASSIVE not in prior_scan_types
        and scan.scan_type == ScanType.PASSIVE
    ):
        return (
            False,
            f"Completed PASSIVE scan {str(scan.id)[:8]} cannot verify a finding originally "
            "detected only by an ACTIVE scan. Run an ACTIVE verification scan.",
        )

    # 2. Non-GET/HEAD endpoints cannot be proven clean via GET-only URL seeding.
    if vuln.http_method and vuln.http_method.strip().upper() not in {"GET", "HEAD"}:
        return (
            False,
            f"Completed scan {str(scan.id)[:8]} cannot confirm resolution for HTTP "
            f"{vuln.http_method.upper()} endpoint via automated GET seeding.",
        )

    # 3. Direct worker seeding outcome (when invoked from Celery task).
    if endpoint_results is not None:
        target_res = (
            endpoint_results.get(vuln.affected_url)
            or endpoint_results.get(vuln.normalized_endpoint)
        )
        if target_res is not None and target_res.get("status") != "accessed":
            detail = target_res.get("detail") or "endpoint could not be requested"
            return (
                False,
                f"Verification scan {str(scan.id)[:8]} did not successfully access "
                f"{vuln.normalized_endpoint} ({detail}). Task was not resolved.",
            )
        if target_res is None:
            return (
                False,
                f"Verification scan {str(scan.id)[:8]} did not record direct access coverage "
                f"for {vuln.normalized_endpoint}. Task was not resolved.",
            )
        return True, None

    # 4. Fallback when reconciling an older scan outside the worker: if alerts were
    # collected on other endpoints but none touched this endpoint, coverage is inconclusive.
    if scan.alerts_count > 0:
        alert_urls = list(
            db.scalars(select(ScanAlert.url).where(ScanAlert.scan_id == scan.id))
        )
        observed_endpoints = {normalize_endpoint(u) for u in alert_urls if u}
        if vuln.normalized_endpoint not in observed_endpoints:
            return (
                False,
                f"Completed scan {str(scan.id)[:8]} collected {scan.alerts_count} alert(s) "
                f"on other endpoints but did not observe {vuln.normalized_endpoint}. "
                "Coverage is insufficient to mark this task RESOLVED.",
            )

    return True, None


def reconcile_verifications_for_scan(
    db: Session,
    scan_id: uuid.UUID,
    *,
    endpoint_results: dict[str, dict[str, str]] | None = None,
) -> int:
    """Reconcile pending remediation verifications (and detect regressions) when a scan finishes.

    Never resolves a task unless scan.status == COMPLETED, the vulnerability fingerprint
    has no detection recorded in that scan, AND endpoint verification coverage is sufficient.
    """
    scan = db.get(Scan, scan_id)
    if scan is None or scan.status not in TERMINAL_SCAN_STATUSES:
        return 0

    now = _utc_now()
    updated_count = 0

    pending_verifications = list(
        db.scalars(
            select(RemediationVerification).where(
                RemediationVerification.scan_id == scan.id,
                RemediationVerification.outcome == RescanVerificationOutcome.PENDING,
            )
        )
    )

    detected_vuln_ids: set[uuid.UUID] = set()
    if scan.status == ScanStatus.COMPLETED:
        detected_vuln_ids = set(
            db.scalars(
                select(VulnerabilityDetection.vulnerability_id)
                .where(VulnerabilityDetection.scan_id == scan.id)
                .distinct()
            )
        )

    reconciled_task_ids: set[uuid.UUID] = set()
    for ver in pending_verifications:
        task = db.get(RemediationTask, ver.remediation_task_id)
        if task is None or task.deleted_at is not None:
            continue
        reconciled_task_ids.add(task.id)
        prev_status = task.status

        if scan.status == ScanStatus.COMPLETED:
            if task.vulnerability_id in detected_vuln_ids:
                ver.outcome = RescanVerificationOutcome.FAILED
                ver.explanation = (
                    f"Completed scan {str(scan.id)[:8]} still detected the vulnerability fingerprint. "
                    "Task was not resolved."
                )
                task.latest_verification_outcome = RescanVerificationOutcome.FAILED
                if task.status == RemediationStatus.RESOLVED:
                    task.status = RemediationStatus.IN_PROGRESS
                    task.resolved_at = None
            else:
                vuln = db.get(Vulnerability, task.vulnerability_id)
                if vuln is None:
                    ver.outcome = RescanVerificationOutcome.INCONCLUSIVE
                    ver.explanation = (
                        f"Completed scan {str(scan.id)[:8]} could not verify because the linked "
                        "vulnerability record is missing. Task was not resolved."
                    )
                    task.latest_verification_outcome = RescanVerificationOutcome.INCONCLUSIVE
                else:
                    sufficient, reason = _check_verification_coverage(
                        db,
                        scan=scan,
                        vuln=vuln,
                        endpoint_results=endpoint_results,
                    )
                    if sufficient:
                        ver.outcome = RescanVerificationOutcome.PASSED
                        ver.explanation = (
                            f"Completed scan {str(scan.id)[:8]} checked {vuln.normalized_endpoint} "
                            "and did not detect the vulnerability fingerprint. Task marked RESOLVED."
                        )
                        task.latest_verification_outcome = RescanVerificationOutcome.PASSED
                        task.status = RemediationStatus.RESOLVED
                        task.resolved_at = now
                    else:
                        ver.outcome = RescanVerificationOutcome.INCONCLUSIVE
                        ver.explanation = reason
                        task.latest_verification_outcome = RescanVerificationOutcome.INCONCLUSIVE
        elif scan.status == ScanStatus.CANCELLED:
            ver.outcome = RescanVerificationOutcome.CANCELLED
            ver.explanation = (
                f"Verification scan {str(scan.id)[:8]} was cancelled. "
                "Task status was left unchanged."
            )
            task.latest_verification_outcome = RescanVerificationOutcome.CANCELLED
        else:
            # FAILED or TIMED_OUT
            reason = scan.error_message or f"Scan ended with status {scan.status.value}."
            ver.outcome = RescanVerificationOutcome.SCAN_FAILED
            ver.explanation = (
                f"Verification scan {str(scan.id)[:8]} failed ({scan.status.value}): {reason} "
                "Task status was left unchanged."
            )
            task.latest_verification_outcome = RescanVerificationOutcome.SCAN_FAILED

        ver.verified_at = now
        db.add(ver)
        db.add(task)
        _record_history(
            db,
            task_id=task.id,
            changed_by_id=ver.initiated_by_id,
            event_type="VERIFICATION_RESULT",
            previous_status=prev_status,
            new_status=task.status,
            change_reason=ver.explanation,
        )
        record_audit_event(
            db,
            action="REMEDIATION_VERIFICATION_RESULT",
            entity_type="REMEDIATION",
            entity_id=task.id,
            actor_user_id=ver.initiated_by_id,
            description=ver.explanation or f"Verification outcome: {ver.outcome.value}",
            metadata={"outcome": ver.outcome.value, "scan_id": str(scan.id), "new_status": task.status.value},
            commit=False,
        )
        updated_count += 1

    # Detect regressions: if a COMPLETED scan re-detects a vulnerability whose task was RESOLVED
    if scan.status == ScanStatus.COMPLETED and detected_vuln_ids:
        regressed_tasks = list(
            db.scalars(
                select(RemediationTask).where(
                    RemediationTask.vulnerability_id.in_(list(detected_vuln_ids)),
                    RemediationTask.deleted_at.is_(None),
                    RemediationTask.status == RemediationStatus.RESOLVED,
                )
            )
        )
        for task in regressed_tasks:
            if task.id in reconciled_task_ids:
                continue
            task.status = RemediationStatus.IN_PROGRESS
            task.resolved_at = None
            task.latest_verification_outcome = RescanVerificationOutcome.FAILED
            db.add(task)
            _record_history(
                db,
                task_id=task.id,
                changed_by_id=None,
                event_type="STATUS_CHANGE",
                previous_status=RemediationStatus.RESOLVED,
                new_status=RemediationStatus.IN_PROGRESS,
                change_reason=(
                    f"Automatically reopened because completed scan {str(scan.id)[:8]} "
                    "detected this vulnerability fingerprint again."
                ),
            )
            updated_count += 1

    if updated_count > 0:
        db.commit()
        logger.info("Reconciled %d remediation verification(s) for scan_id=%s", updated_count, scan.id)
    return updated_count


def get_task_verifications(
    db: Session, task_id: uuid.UUID, current_user: User
) -> list[RemediationVerification]:
    """Return verification history for a task, reconciling any finished linked scans first."""
    task = get_task_detail_reconciled(db, task_id, current_user)
    return sorted(task.verifications or [], key=lambda v: to_utc(v.created_at), reverse=True)


def get_task_detail_reconciled(
    db: Session, task_id: uuid.UUID, current_user: User
) -> RemediationTask:
    """Load task detail once, reconciling finished pending verifications only when present."""
    task = get_task_for_user(db, task_id, current_user, include_details=True)
    pending_scan_ids = {
        v.scan_id
        for v in (task.verifications or [])
        if v.outcome == RescanVerificationOutcome.PENDING and v.scan_id is not None
    }
    reconciled_any = False
    for sid in pending_scan_ids:
        if reconcile_verifications_for_scan(db, sid) > 0:
            reconciled_any = True

    if reconciled_any:
        task = _load_task(db, task.id, include_details=True)
    return task
