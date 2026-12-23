"""JWT access tokens, opaque hashed refresh tokens, and HttpOnly cookie helpers."""

import hashlib
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
from fastapi import Response
from jwt import InvalidTokenError

from app.utils.config import Settings, get_settings
from app.utils.exceptions import AppError


def create_access_token(user_id: uuid.UUID, role: str, settings: Settings | None = None) -> tuple[str, int]:
    """Generate a signed, short-lived JWT access token and return (token, expires_in_seconds)."""
    cfg = settings or get_settings()
    secret = cfg.require_jwt_secret()
    now = datetime.now(timezone.utc)
    expires_delta = timedelta(minutes=cfg.access_token_expire_minutes)
    exp = now + expires_delta

    payload: dict[str, Any] = {
        "sub": str(user_id),
        "role": role,
        "type": "access",
        "jti": secrets.token_hex(16),
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    token = jwt.encode(payload, secret, algorithm=cfg.jwt_algorithm)
    return token, int(expires_delta.total_seconds())


def decode_access_token(token: str, settings: Settings | None = None) -> dict[str, Any]:
    """Validate signature, expiry, algorithm allowlist, and token type."""
    cfg = settings or get_settings()
    secret = cfg.require_jwt_secret()

    try:
        payload = jwt.decode(
            token,
            secret,
            algorithms=[cfg.jwt_algorithm],
            options={"require": ["sub", "role", "type", "jti", "iat", "exp"]},
        )
    except InvalidTokenError as exc:
        raise AppError(
            message="Invalid or expired access token.",
            status_code=401,
            code="INVALID_TOKEN",
        ) from exc

    if payload.get("type") != "access":
        raise AppError(
            message="Invalid token type.",
            status_code=401,
            code="INVALID_TOKEN_TYPE",
        )
    return payload


def generate_refresh_token() -> tuple[str, str, str]:
    """Generate a cryptographically random opaque refresh token.

    Returns (raw_token, jti, sha256_token_hash).
    Only the SHA-256 hash is persisted in PostgreSQL.
    """
    raw_token = secrets.token_urlsafe(48)
    jti = secrets.token_hex(16)
    token_hash = hash_refresh_token(raw_token)
    return raw_token, jti, token_hash


def hash_refresh_token(raw_token: str) -> str:
    """Compute SHA-256 hex digest of an opaque refresh token."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def set_refresh_cookie(response: Response, raw_token: str, settings: Settings | None = None) -> None:
    """Store the refresh token in an HttpOnly, SameSite cookie scoped to auth endpoints."""
    cfg = settings or get_settings()
    response.set_cookie(
        key=cfg.refresh_cookie_name,
        value=raw_token,
        max_age=cfg.refresh_token_expire_days * 86400,
        httponly=True,
        secure=cfg.cookie_secure,
        samesite=cfg.cookie_samesite,
        domain=cfg.cookie_domain,
        path=f"{cfg.api_v1_prefix}/auth",
    )


def clear_refresh_cookie(response: Response, settings: Settings | None = None) -> None:
    """Clear the refresh token cookie on logout or failed refresh."""
    cfg = settings or get_settings()
    response.delete_cookie(
        key=cfg.refresh_cookie_name,
        httponly=True,
        secure=cfg.cookie_secure,
        samesite=cfg.cookie_samesite,
        domain=cfg.cookie_domain,
        path=f"{cfg.api_v1_prefix}/auth",
    )
