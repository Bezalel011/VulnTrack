"""Remediation management, assignment, comments, history, and rescan verification routes."""

import uuid
from typing import Optional

from fastapi import APIRouter, Depends, Query, Response, status
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.remediation import RemediationPriority, RemediationStatus
from app.models.user import User
from app.schemas.remediation import (
    RemediationAssigneeOption,
    RemediationAssignRequest,
    RemediationCommentCreateRequest,
    RemediationCommentResponse,
    RemediationCreateRequest,
    RemediationHistoryResponse,
    RemediationListResponse,
    RemediationSummaryResponse,
    RemediationTaskDetailResponse,
    RemediationUpdateRequest,
    RemediationVerificationResponse,
    RemediationVerifyRequest,
)
from app.security.dependencies import get_current_user
from app.services.remediation_service import (
    add_remediation_comment,
    assign_remediation_task,
    create_remediation_task,
    delete_remediation_task,
    get_remediation_summary,
    get_task_detail_reconciled,
    get_task_verifications,
    initiate_rescan_verification,
    list_eligible_assignees,
    list_remediation_comments,
    list_remediation_history,
    list_remediation_tasks,
    serialize_task_detail,
    update_remediation_task,
)

router = APIRouter(prefix="/remediation", tags=["Remediation"])


@router.get(
    "/summary",
    response_model=RemediationSummaryResponse,
    summary="Get SQL-aggregated remediation task summary metrics",
)
def remediation_summary(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> RemediationSummaryResponse:
    return get_remediation_summary(db, current_user)


@router.get(
    "/assignees",
    response_model=list[RemediationAssigneeOption],
    summary="List active eligible users for remediation assignment",
)
def get_assignees(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[RemediationAssigneeOption]:
    users = list_eligible_assignees(db)
    return [RemediationAssigneeOption.model_validate(u) for u in users]


@router.post(
    "",
    response_model=RemediationTaskDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a remediation task from an existing vulnerability",
)
def create_task(
    payload: RemediationCreateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> RemediationTaskDetailResponse:
    task = create_remediation_task(db, payload, current_user)
    return serialize_task_detail(task)


@router.get(
    "",
    response_model=RemediationListResponse,
    summary="List remediation tasks with combined server-side filters and pagination",
)
def list_tasks(
    task_status: Optional[RemediationStatus] = Query(default=None, alias="status"),
    priority: Optional[RemediationPriority] = Query(default=None),
    assigned_to_id: Optional[uuid.UUID] = Query(default=None),
    asset_id: Optional[uuid.UUID] = Query(default=None),
    vulnerability_id: Optional[uuid.UUID] = Query(default=None),
    overdue: Optional[bool] = Query(default=None),
    search: Optional[str] = Query(default=None, max_length=200),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=15, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> RemediationListResponse:
    items, total = list_remediation_tasks(
        db,
        current_user,
        status=task_status,
        priority=priority,
        assigned_to_id=assigned_to_id,
        asset_id=asset_id,
        vulnerability_id=vulnerability_id,
        overdue=overdue,
        search=search,
        page=page,
        page_size=page_size,
    )
    return RemediationListResponse(items=items, total=total, page=page, page_size=page_size)


@router.get(
    "/{task_id}",
    response_model=RemediationTaskDetailResponse,
    summary="Get remediation task details, comments, history, and verification attempts",
)
def get_task(
    task_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> RemediationTaskDetailResponse:
    task = get_task_detail_reconciled(db, task_id, current_user)
    return serialize_task_detail(task)


@router.patch(
    "/{task_id}",
    response_model=RemediationTaskDetailResponse,
    summary="Update task fields or perform a validated status transition",
)
def patch_task(
    task_id: uuid.UUID,
    payload: RemediationUpdateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> RemediationTaskDetailResponse:
    task = update_remediation_task(db, task_id, payload, current_user)
    return serialize_task_detail(task)


@router.delete(
    "/{task_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Archive (soft-delete) a remediation task while preserving all history",
)
def remove_task(
    task_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    delete_remediation_task(db, task_id, current_user)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/{task_id}/assign",
    response_model=RemediationTaskDetailResponse,
    summary="Assign, reassign, or unassign a remediation task",
)
def assign_task(
    task_id: uuid.UUID,
    payload: RemediationAssignRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> RemediationTaskDetailResponse:
    task = assign_remediation_task(db, task_id, payload, current_user)
    return serialize_task_detail(task)


@router.post(
    "/{task_id}/comments",
    response_model=RemediationCommentResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Add a comment or remediation note to a task",
)
def create_comment(
    task_id: uuid.UUID,
    payload: RemediationCommentCreateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> RemediationCommentResponse:
    comment = add_remediation_comment(db, task_id, payload, current_user)
    return RemediationCommentResponse.model_validate(comment)


@router.get(
    "/{task_id}/comments",
    response_model=list[RemediationCommentResponse],
    summary="List comments on a remediation task",
)
def get_comments(
    task_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[RemediationCommentResponse]:
    comments = list_remediation_comments(db, task_id, current_user)
    return [RemediationCommentResponse.model_validate(c) for c in comments]


@router.get(
    "/{task_id}/history",
    response_model=list[RemediationHistoryResponse],
    summary="Retrieve immutable change history for a remediation task",
)
def get_history(
    task_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[RemediationHistoryResponse]:
    items = list_remediation_history(db, task_id, current_user)
    return [RemediationHistoryResponse.model_validate(h) for h in items]


@router.post(
    "/{task_id}/verify",
    response_model=RemediationVerificationResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Initiate an authorized OWASP ZAP rescan to verify remediation",
)
def verify_task(
    task_id: uuid.UUID,
    payload: RemediationVerifyRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> RemediationVerificationResponse:
    verification = initiate_rescan_verification(db, task_id, payload, current_user)
    return RemediationVerificationResponse.model_validate(verification)


@router.get(
    "/{task_id}/verification",
    response_model=list[RemediationVerificationResponse],
    summary="List rescan verification attempts (reconciles finished scans)",
)
def get_verification(
    task_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[RemediationVerificationResponse]:
    items = get_task_verifications(db, task_id, current_user)
    return [RemediationVerificationResponse.model_validate(v) for v in items]
