"""FastAPI authentication and role-based authorization dependencies."""

import uuid
from collections.abc import Callable

from fastapi import Depends
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.user import User, UserRole
from app.security.jwt import decode_access_token
from app.utils.exceptions import AppError

bearer_scheme = HTTPBearer(auto_error=False)


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    """Authenticate request via Bearer JWT access token and ensure user is active."""
    if credentials is None or credentials.scheme.lower() != "bearer" or not credentials.credentials:
        raise AppError(
            message="Authentication credentials were not provided.",
            status_code=401,
            code="AUTHENTICATION_REQUIRED",
        )

    payload = decode_access_token(credentials.credentials)

    try:
        user_id = uuid.UUID(str(payload["sub"]))
    except (ValueError, KeyError) as exc:
        raise AppError(
            message="Invalid access token subject.",
            status_code=401,
            code="INVALID_TOKEN",
        ) from exc

    user = db.get(User, user_id)
    if user is None:
        raise AppError(
            message="Authenticated user no longer exists.",
            status_code=401,
            code="USER_NOT_FOUND",
        )

    if not user.is_active:
        raise AppError(
            message="This account has been deactivated.",
            status_code=403,
            code="ACCOUNT_INACTIVE",
        )

    return user


def require_roles(*allowed_roles: UserRole) -> Callable[..., User]:
    """Build a dependency enforcing that the authenticated user holds one of the allowed roles."""

    allowed_set = set(allowed_roles)

    def _role_guard(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role not in allowed_set:
            raise AppError(
                message="You do not have permission to perform this action.",
                status_code=403,
                code="FORBIDDEN",
            )
        return current_user

    return _role_guard
