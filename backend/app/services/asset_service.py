"""Asset CRUD, ownership authorization, filtering, and target authorization logic."""

import logging
import uuid
from datetime import datetime, timezone

from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, selectinload

from app.models.asset import (
    Asset,
    AssetCriticality,
    AssetEnvironment,
    AssetType,
    AuthorizationStatus,
)
from app.models.user import User, UserRole
from app.schemas.asset import (
    AssetAuthorizationUpdateRequest,
    AssetCreateRequest,
    AssetResponse,
    AssetUpdateRequest,
)
from app.security.target_validator import (
    ensure_target_can_be_authorized,
    validate_target_for_registration,
)
from app.services.audit_service import record_audit_event
from app.utils.exceptions import AppError

logger = logging.getLogger("vulntrack.assets")


def serialize_asset(asset: Asset) -> AssetResponse:
    """Serialize an Asset ORM instance with live allowlist status derived from config."""
    try:
        validated = validate_target_for_registration(asset.target_url)
        allowlisted = validated.is_allowlisted
    except AppError:
        # If target fails current validation (e.g., removed from ALLOW_SCAN_TARGETS), it is not allowlisted.
        allowlisted = False

    response = AssetResponse.model_validate(asset)
    response.allowlisted = allowlisted
    return response


def _load_asset(db: Session, asset_id: uuid.UUID) -> Asset:
    stmt = (
        select(Asset)
        .options(selectinload(Asset.owner), selectinload(Asset.authorized_by))
        .where(Asset.id == asset_id)
    )
    asset = db.scalar(stmt)
    if asset is None:
        raise AppError(message="Asset not found.", status_code=404, code="ASSET_NOT_FOUND")
    return asset


def get_asset_for_user(db: Session, asset_id: uuid.UUID, current_user: User) -> Asset:
    """Retrieve an asset enforcing owner-or-ADMIN authorization."""
    asset = _load_asset(db, asset_id)
    if current_user.role != UserRole.ADMIN and asset.owner_id != current_user.id:
        raise AppError(
            message="You do not have permission to access this asset.",
            status_code=403,
            code="FORBIDDEN",
        )
    return asset


def create_asset(db: Session, payload: AssetCreateRequest, current_user: User) -> Asset:
    """Register a new asset. Always starts with authorization_status=PENDING."""
    validated = validate_target_for_registration(payload.target_url)

    existing = db.scalar(
        select(Asset).where(
            Asset.owner_id == current_user.id,
            Asset.target_url == validated.normalized_url,
        )
    )
    if existing is not None:
        raise AppError(
            message="You have already registered an asset with this target URL.",
            status_code=409,
            code="ASSET_ALREADY_EXISTS",
        )

    asset = Asset(
        name=payload.name,
        target_url=validated.normalized_url,
        normalized_host=validated.normalized_host,
        description=payload.description,
        environment=payload.environment,
        asset_type=payload.asset_type,
        criticality=payload.criticality,
        owner_id=current_user.id,
        authorization_status=AuthorizationStatus.PENDING,
        authorization_notes=None,
        authorized_by_id=None,
        authorized_at=None,
        is_active=True,
    )
    db.add(asset)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise AppError(
            message="You have already registered an asset with this target URL.",
            status_code=409,
            code="ASSET_ALREADY_EXISTS",
        ) from exc

    record_audit_event(
        db,
        action="ASSET_CREATED",
        entity_type="ASSET",
        entity_id=asset.id,
        actor_user_id=current_user.id,
        description=f"Registered asset '{asset.name}' ({asset.target_url}).",
        metadata={"environment": asset.environment.value, "criticality": asset.criticality.value},
    )
    logger.info(
        "Asset registered id=%s owner_id=%s url=%s auth=PENDING",
        asset.id,
        current_user.id,
        asset.target_url,
    )
    return _load_asset(db, asset.id)


def list_assets(
    db: Session,
    current_user: User,
    *,
    search: str | None = None,
    environment: AssetEnvironment | None = None,
    asset_type: AssetType | None = None,
    criticality: AssetCriticality | None = None,
    authorization_status: AuthorizationStatus | None = None,
    is_active: bool | None = None,
    page: int = 1,
    page_size: int = 10,
) -> tuple[list[Asset], int]:
    """List assets scoped by role (owner-only for analysts, all assets for admins)."""
    filters = []
    if current_user.role != UserRole.ADMIN:
        filters.append(Asset.owner_id == current_user.id)

    if search:
        term = f"%{search.strip()}%"
        filters.append(
            or_(
                Asset.name.ilike(term),
                Asset.target_url.ilike(term),
                Asset.normalized_host.ilike(term),
                Asset.description.ilike(term),
            )
        )
    if environment is not None:
        filters.append(Asset.environment == environment)
    if asset_type is not None:
        filters.append(Asset.asset_type == asset_type)
    if criticality is not None:
        filters.append(Asset.criticality == criticality)
    if authorization_status is not None:
        filters.append(Asset.authorization_status == authorization_status)
    if is_active is not None:
        filters.append(Asset.is_active == is_active)

    count_stmt = select(func.count(Asset.id)).where(*filters)
    total = db.scalar(count_stmt) or 0

    offset = (page - 1) * page_size
    list_stmt = (
        select(Asset)
        .options(selectinload(Asset.owner), selectinload(Asset.authorized_by))
        .where(*filters)
        .order_by(Asset.created_at.desc())
        .offset(offset)
        .limit(page_size)
    )
    items = list(db.scalars(list_stmt))
    return items, int(total)


def update_asset(
    db: Session,
    asset_id: uuid.UUID,
    payload: AssetUpdateRequest,
    current_user: User,
) -> Asset:
    """Update asset details. Changing target_url resets authorization back to PENDING."""
    asset = get_asset_for_user(db, asset_id, current_user)
    fields = payload.model_fields_set

    if "name" in fields and payload.name is not None:
        asset.name = payload.name
    if "description" in fields:
        asset.description = payload.description
    if "environment" in fields and payload.environment is not None:
        asset.environment = payload.environment
    if "asset_type" in fields and payload.asset_type is not None:
        asset.asset_type = payload.asset_type
    if "criticality" in fields and payload.criticality is not None:
        asset.criticality = payload.criticality

    if "target_url" in fields and payload.target_url is not None:
        validated = validate_target_for_registration(payload.target_url)
        if validated.normalized_url != asset.target_url:
            dup = db.scalar(
                select(Asset).where(
                    Asset.owner_id == asset.owner_id,
                    Asset.target_url == validated.normalized_url,
                    Asset.id != asset.id,
                )
            )
            if dup is not None:
                raise AppError(
                    message="An asset with this target URL already exists for this owner.",
                    status_code=409,
                    code="ASSET_ALREADY_EXISTS",
                )
            asset.target_url = validated.normalized_url
            asset.normalized_host = validated.normalized_host
            # Security invariant: changing the destination revokes prior authorization.
            asset.authorization_status = AuthorizationStatus.PENDING
            asset.authorized_by_id = None
            asset.authorized_at = None
            asset.authorization_notes = "Authorization reset to PENDING after target URL changed."

    db.add(asset)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise AppError(
            message="An asset with this target URL already exists for this owner.",
            status_code=409,
            code="ASSET_ALREADY_EXISTS",
        ) from exc

    record_audit_event(
        db,
        action="ASSET_UPDATED",
        entity_type="ASSET",
        entity_id=asset.id,
        actor_user_id=current_user.id,
        description=f"Updated asset '{asset.name}'.",
        metadata={"fields_updated": sorted(fields), "authorization_status": asset.authorization_status.value},
    )
    logger.info("Asset updated id=%s by user_id=%s", asset.id, current_user.id)
    return _load_asset(db, asset.id)


def update_asset_status(
    db: Session,
    asset_id: uuid.UUID,
    is_active: bool,
    current_user: User,
) -> Asset:
    """Activate or deactivate an asset (enforcing ownership or ADMIN role)."""
    asset = get_asset_for_user(db, asset_id, current_user)
    asset.is_active = is_active
    db.add(asset)
    db.commit()
    record_audit_event(
        db,
        action="ASSET_STATUS_CHANGED",
        entity_type="ASSET",
        entity_id=asset.id,
        actor_user_id=current_user.id,
        description=f"Set asset '{asset.name}' active={is_active}.",
        metadata={"is_active": is_active},
    )
    logger.info(
        "Asset status updated id=%s is_active=%s by user_id=%s",
        asset.id,
        is_active,
        current_user.id,
    )
    return _load_asset(db, asset.id)


def update_asset_authorization(
    db: Session,
    asset_id: uuid.UUID,
    payload: AssetAuthorizationUpdateRequest,
    admin_user: User,
) -> Asset:
    """Admin-only authorization transition, strictly separate from asset registration."""
    asset = _load_asset(db, asset_id)

    if payload.authorization_status == AuthorizationStatus.AUTHORIZED:
        ensure_target_can_be_authorized(asset.target_url)
        asset.authorization_status = AuthorizationStatus.AUTHORIZED
        asset.authorized_by_id = admin_user.id
        asset.authorized_at = datetime.now(timezone.utc)
        asset.authorization_notes = payload.authorization_notes
    elif payload.authorization_status == AuthorizationStatus.REVOKED:
        asset.authorization_status = AuthorizationStatus.REVOKED
        asset.authorized_by_id = admin_user.id
        asset.authorized_at = datetime.now(timezone.utc)
        asset.authorization_notes = payload.authorization_notes
    else:
        asset.authorization_status = AuthorizationStatus.PENDING
        asset.authorized_by_id = None
        asset.authorized_at = None
        asset.authorization_notes = payload.authorization_notes

    db.add(asset)
    db.commit()
    record_audit_event(
        db,
        action="ASSET_AUTHORIZATION_CHANGED",
        entity_type="ASSET",
        entity_id=asset.id,
        actor_user_id=admin_user.id,
        description=f"Set authorization for asset '{asset.name}' to {asset.authorization_status.value}.",
        metadata={"authorization_status": asset.authorization_status.value},
    )
    logger.info(
        "Asset authorization updated id=%s status=%s by admin_id=%s",
        asset.id,
        asset.authorization_status.value,
        admin_user.id,
    )
    return _load_asset(db, asset.id)


def delete_asset(db: Session, asset_id: uuid.UUID, current_user: User) -> None:
    """Delete an asset after verifying ownership or ADMIN role."""
    asset = get_asset_for_user(db, asset_id, current_user)
    asset_name = asset.name
    db.delete(asset)
    db.commit()
    record_audit_event(
        db,
        action="ASSET_DELETED",
        entity_type="ASSET",
        entity_id=asset_id,
        actor_user_id=current_user.id,
        description=f"Deleted asset '{asset_name}'.",
    )
    logger.info("Asset deleted id=%s by user_id=%s", asset_id, current_user.id)
