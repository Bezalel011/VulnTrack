"""Authentication, session refresh, logout, and self-profile routes."""

from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.user import User
from app.schemas.auth import (
    MessageResponse,
    TokenResponse,
    UserLoginRequest,
    UserRegisterRequest,
    UserResponse,
    UserUpdateRequest,
)
from app.security.dependencies import get_current_user
from app.security.jwt import clear_refresh_cookie, set_refresh_cookie
from app.security.rate_limiter import limiter
from app.services.audit_service import record_audit_event
from app.services.auth_service import (
    authenticate_user,
    issue_session_tokens,
    register_user,
    revoke_refresh_token,
    rotate_refresh_token,
)
from app.services.user_service import update_own_profile
from app.utils.config import get_settings
from app.utils.exceptions import AppError

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new security analyst account",
)
@limiter.limit("10/minute")
def register(
    request: Request,
    payload: UserRegisterRequest,
    db: Session = Depends(get_db),
) -> UserResponse:
    user = register_user(db, payload)
    return UserResponse.model_validate(user)


@router.post(
    "/login",
    response_model=TokenResponse,
    summary="Authenticate and issue access token + HttpOnly refresh cookie",
)
@limiter.limit("15/minute")
def login(
    request: Request,
    response: Response,
    payload: UserLoginRequest,
    db: Session = Depends(get_db),
) -> TokenResponse:
    ip = request.client.host if request.client else None
    ua = request.headers.get("user-agent")
    try:
        user = authenticate_user(db, payload.email, payload.password)
    except AppError as exc:
        record_audit_event(
            db,
            action="AUTH_LOGIN_FAILED",
            entity_type="AUTH",
            description=f"Failed login attempt for email '{payload.email.strip().lower()}'.",
            metadata={"email": payload.email.strip().lower(), "reason_code": exc.code},
            ip_address=ip,
            user_agent=ua,
        )
        raise
    access_token, expires_in, raw_refresh, _ = issue_session_tokens(
        db,
        user,
        user_agent=ua,
        ip_address=ip,
    )
    record_audit_event(
        db,
        action="AUTH_LOGIN_SUCCESS",
        entity_type="AUTH",
        entity_id=user.id,
        actor_user_id=user.id,
        description=f"User {user.email} signed in successfully.",
        metadata={"role": user.role.value},
        ip_address=ip,
        user_agent=ua,
    )
    set_refresh_cookie(response, raw_refresh, get_settings())
    return TokenResponse(
        access_token=access_token,
        expires_in=expires_in,
        user=UserResponse.model_validate(user),
    )


@router.post(
    "/refresh",
    response_model=TokenResponse,
    summary="Rotate HttpOnly refresh token and issue a new access token",
)
@limiter.limit("30/minute")
def refresh_tokens(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> TokenResponse:
    settings = get_settings()
    raw_refresh = request.cookies.get(settings.refresh_cookie_name)
    try:
        user, access_token, expires_in, new_raw_refresh = rotate_refresh_token(
            db,
            raw_refresh,
            user_agent=request.headers.get("user-agent"),
            ip_address=request.client.host if request.client else None,
        )
    except AppError:
        clear_refresh_cookie(response, settings)
        raise

    set_refresh_cookie(response, new_raw_refresh, settings)
    return TokenResponse(
        access_token=access_token,
        expires_in=expires_in,
        user=UserResponse.model_validate(user),
    )


@router.post(
    "/logout",
    response_model=MessageResponse,
    summary="Revoke the active refresh token and clear the session cookie",
)
def logout(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> MessageResponse:
    settings = get_settings()
    raw_refresh = request.cookies.get(settings.refresh_cookie_name)
    revoked_user_id = revoke_refresh_token(db, raw_refresh)
    record_audit_event(
        db,
        action="AUTH_LOGOUT",
        entity_type="AUTH",
        entity_id=revoked_user_id,
        actor_user_id=revoked_user_id,
        description="Session logout completed.",
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    clear_refresh_cookie(response, settings)
    return MessageResponse(message="Successfully logged out.")


@router.get(
    "/me",
    response_model=UserResponse,
    summary="Retrieve the authenticated user's profile",
)
def get_me(current_user: User = Depends(get_current_user)) -> UserResponse:
    return UserResponse.model_validate(current_user)


@router.put(
    "/me",
    response_model=UserResponse,
    summary="Update the authenticated user's profile or password",
)
def update_me(
    payload: UserUpdateRequest,
    response: Response,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> UserResponse:
    password_changed = payload.new_password is not None
    updated = update_own_profile(db, current_user, payload)
    if password_changed:
        clear_refresh_cookie(response, get_settings())
    return UserResponse.model_validate(updated)
