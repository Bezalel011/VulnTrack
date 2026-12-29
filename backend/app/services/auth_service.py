"""Authentication and refresh-token session lifecycle business logic."""

import logging
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models.refresh_token import RefreshToken
from app.models.user import User, UserRole
from app.schemas.auth import UserRegisterRequest
from app.security.jwt import create_access_token, generate_refresh_token, hash_refresh_token
from app.security.password import (
    hash_password,
    needs_rehash,
    verify_dummy_password,
    verify_password,
)
from app.utils.config import get_settings
from app.utils.exceptions import AppError

logger = logging.getLogger("vulntrack.auth")


def register_user(db: Session, payload: UserRegisterRequest) -> User:
    """Create a new user account with Argon2id hashing and SECURITY_ANALYST role."""
    existing = db.scalar(select(User).where(User.email == payload.email))
    if existing is not None:
        raise AppError(
            message="An account with this email already exists.",
            status_code=409,
            code="EMAIL_ALREADY_EXISTS",
        )

    user = User(
        name=payload.name,
        email=payload.email,
        password_hash=hash_password(payload.password),
        role=UserRole.SECURITY_ANALYST,
        is_active=True,
    )
    db.add(user)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise AppError(
            message="An account with this email already exists.",
            status_code=409,
            code="EMAIL_ALREADY_EXISTS",
        ) from exc

    db.refresh(user)
    logger.info("Registered new user id=%s role=%s", user.id, user.role.value)
    return user


def authenticate_user(db: Session, email: str, password: str) -> User:
    """Verify credentials using Argon2id and ensure account is active."""
    normalized_email = email.strip().lower()
    user = db.scalar(select(User).where(User.email == normalized_email))
    if user is None:
        verify_dummy_password(password)
        raise AppError(
            message="Invalid email or password.",
            status_code=401,
            code="INVALID_CREDENTIALS",
        )

    if not verify_password(password, user.password_hash):
        raise AppError(
            message="Invalid email or password.",
            status_code=401,
            code="INVALID_CREDENTIALS",
        )

    if not user.is_active:
        raise AppError(
            message="This account has been deactivated.",
            status_code=403,
            code="ACCOUNT_INACTIVE",
        )

    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)
        db.commit()
        db.refresh(user)

    return user


def _build_refresh_token_record(
    *,
    user_id: uuid.UUID,
    family_id: uuid.UUID,
    user_agent: str | None = None,
    ip_address: str | None = None,
    now: datetime | None = None,
) -> tuple[RefreshToken, str, str]:
    """Build a RefreshToken ORM record along with (raw_refresh_token, jti)."""
    settings = get_settings()
    timestamp = now or datetime.now(timezone.utc)
    raw_refresh, jti, token_hash = generate_refresh_token()
    record = RefreshToken(
        user_id=user_id,
        token_hash=token_hash,
        jti=jti,
        family_id=family_id,
        expires_at=timestamp + timedelta(days=settings.refresh_token_expire_days),
        user_agent=user_agent[:512] if user_agent else None,
        ip_address=ip_address[:64] if ip_address else None,
        created_at=timestamp,
    )
    return record, raw_refresh, jti


def issue_session_tokens(
    db: Session,
    user: User,
    *,
    user_agent: str | None = None,
    ip_address: str | None = None,
    family_id: uuid.UUID | None = None,
) -> tuple[str, int, str, str]:
    """Issue a new access JWT and persist a hashed opaque refresh token.

    Returns (access_token, expires_in_seconds, raw_refresh_token, refresh_jti).
    """
    settings = get_settings()
    access_token, expires_in = create_access_token(user.id, user.role.value, settings)
    record, raw_refresh, jti = _build_refresh_token_record(
        user_id=user.id,
        family_id=family_id or uuid.uuid4(),
        user_agent=user_agent,
        ip_address=ip_address,
    )
    db.add(record)
    db.commit()
    return access_token, expires_in, raw_refresh, jti


def rotate_refresh_token(
    db: Session,
    raw_refresh_token: str | None,
    *,
    user_agent: str | None = None,
    ip_address: str | None = None,
) -> tuple[User, str, int, str]:
    """Validate, rotate, and guard against reuse of a refresh token.

    If a previously revoked token is presented, the entire token family is revoked.
    """
    if not raw_refresh_token:
        raise AppError(
            message="Refresh token is missing.",
            status_code=401,
            code="REFRESH_TOKEN_MISSING",
        )

    token_hash = hash_refresh_token(raw_refresh_token)
    stored = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == token_hash))
    if stored is None:
        raise AppError(
            message="Invalid refresh token.",
            status_code=401,
            code="INVALID_REFRESH_TOKEN",
        )

    now = datetime.now(timezone.utc)

    # Reuse detection: if an already-revoked token is replayed, revoke the whole family.
    if stored.is_revoked:
        logger.warning("Refresh token reuse detected for user_id=%s family_id=%s", stored.user_id, stored.family_id)
        revoke_token_family(db, stored.family_id, now=now)
        raise AppError(
            message="Refresh token has been revoked. Please sign in again.",
            status_code=401,
            code="REFRESH_TOKEN_REVOKED",
        )

    if stored.is_expired:
        stored.revoked_at = now
        db.commit()
        raise AppError(
            message="Refresh token has expired. Please sign in again.",
            status_code=401,
            code="REFRESH_TOKEN_EXPIRED",
        )

    user = db.get(User, stored.user_id)
    if user is None:
        revoke_token_family(db, stored.family_id, now=now)
        raise AppError(
            message="User account no longer exists.",
            status_code=401,
            code="USER_NOT_FOUND",
        )

    if not user.is_active:
        revoke_all_user_sessions(db, user.id, now=now)
        raise AppError(
            message="This account has been deactivated.",
            status_code=403,
            code="ACCOUNT_INACTIVE",
        )

    # Rotate: revoke old token and issue a new one in the same family atomically.
    settings = get_settings()
    access_token, expires_in = create_access_token(user.id, user.role.value, settings)
    new_record, new_raw_refresh, new_jti = _build_refresh_token_record(
        user_id=user.id,
        family_id=stored.family_id,
        user_agent=user_agent,
        ip_address=ip_address,
        now=now,
    )

    stored.revoked_at = now
    stored.replaced_by_jti = new_jti
    db.add(new_record)
    db.commit()

    return user, access_token, expires_in, new_raw_refresh


def revoke_refresh_token(db: Session, raw_refresh_token: str | None) -> uuid.UUID | None:
    """Revoke a single refresh token on logout (idempotent) and return its user_id if found."""
    if not raw_refresh_token:
        return None
    token_hash = hash_refresh_token(raw_refresh_token)
    stored = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == token_hash))
    if stored is None:
        return None
    if not stored.is_revoked:
        stored.revoked_at = datetime.now(timezone.utc)
        db.commit()
    return stored.user_id


def revoke_token_family(db: Session, family_id: uuid.UUID, *, now: datetime | None = None) -> None:
    """Revoke every active token belonging to a rotation family."""
    timestamp = now or datetime.now(timezone.utc)
    db.execute(
        update(RefreshToken)
        .where(RefreshToken.family_id == family_id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=timestamp)
    )
    db.commit()


def revoke_all_user_sessions(
    db: Session,
    user_id: uuid.UUID,
    *,
    now: datetime | None = None,
    commit: bool = True,
) -> None:
    """Revoke every active refresh token for a given user."""
    timestamp = now or datetime.now(timezone.utc)
    db.execute(
        update(RefreshToken)
        .where(RefreshToken.user_id == user_id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=timestamp)
    )
    if commit:
        db.commit()
