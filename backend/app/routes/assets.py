"""Asset Management and Target Authorization API routes."""

import uuid
from typing import Optional

from fastapi import APIRouter, Depends, Query, Response, status
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.asset import (
    AssetCriticality,
    AssetEnvironment,
    AssetType,
    AuthorizationStatus,
)
from app.models.user import User, UserRole
from app.schemas.asset import (
    AssetAuthorizationUpdateRequest,
    AssetCreateRequest,
    AssetListResponse,
    AssetResponse,
    AssetStatusUpdateRequest,
    AssetUpdateRequest,
)
from app.security.dependencies import get_current_user, require_roles
from app.services.asset_service import (
    create_asset,
    delete_asset,
    get_asset_for_user,
    list_assets,
    serialize_asset,
    update_asset,
    update_asset_authorization,
    update_asset_status,
)

router = APIRouter(prefix="/assets", tags=["Assets"])


@router.post(
    "",
    response_model=AssetResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new web application or API asset (starts as PENDING)",
)
def register_asset(
    payload: AssetCreateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AssetResponse:
    asset = create_asset(db, payload, current_user)
    return serialize_asset(asset)


@router.get(
    "",
    response_model=AssetListResponse,
    summary="List registered assets with search, filters, and pagination",
)
def get_assets(
    search: Optional[str] = Query(default=None, max_length=200),
    environment: Optional[AssetEnvironment] = Query(default=None),
    asset_type: Optional[AssetType] = Query(default=None),
    criticality: Optional[AssetCriticality] = Query(default=None),
    authorization_status: Optional[AuthorizationStatus] = Query(default=None),
    is_active: Optional[bool] = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AssetListResponse:
    items, total = list_assets(
        db,
        current_user,
        search=search,
        environment=environment,
        asset_type=asset_type,
        criticality=criticality,
        authorization_status=authorization_status,
        is_active=is_active,
        page=page,
        page_size=page_size,
    )
    return AssetListResponse(
        items=[serialize_asset(a) for a in items],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get(
    "/{asset_id}",
    response_model=AssetResponse,
    summary="Retrieve a single asset by ID",
)
def get_asset(
    asset_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AssetResponse:
    asset = get_asset_for_user(db, asset_id, current_user)
    return serialize_asset(asset)


@router.put(
    "/{asset_id}",
    response_model=AssetResponse,
    summary="Update asset metadata (changing target_url resets authorization to PENDING)",
)
def edit_asset(
    asset_id: uuid.UUID,
    payload: AssetUpdateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AssetResponse:
    asset = update_asset(db, asset_id, payload, current_user)
    return serialize_asset(asset)


@router.delete(
    "/{asset_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete an asset",
)
def remove_asset(
    asset_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    delete_asset(db, asset_id, current_user)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.patch(
    "/{asset_id}/status",
    response_model=AssetResponse,
    summary="Activate or deactivate an asset",
)
def toggle_asset_status(
    asset_id: uuid.UUID,
    payload: AssetStatusUpdateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AssetResponse:
    asset = update_asset_status(db, asset_id, payload.is_active, current_user)
    return serialize_asset(asset)


@router.patch(
    "/{asset_id}/authorization",
    response_model=AssetResponse,
    summary="Authorize, revoke, or reset target scan authorization (Admin only)",
)
def change_asset_authorization(
    asset_id: uuid.UUID,
    payload: AssetAuthorizationUpdateRequest,
    admin_user: User = Depends(require_roles(UserRole.ADMIN)),
    db: Session = Depends(get_db),
) -> AssetResponse:
    asset = update_asset_authorization(db, asset_id, payload, admin_user)
    return serialize_asset(asset)
