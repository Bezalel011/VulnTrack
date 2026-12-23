"""Security utilities: Argon2id hashing, JWT/cookie handling, RBAC, and rate limiting."""

from app.security.dependencies import get_current_user, require_roles
from app.security.jwt import (
    clear_refresh_cookie,
    create_access_token,
    decode_access_token,
    generate_refresh_token,
    hash_refresh_token,
    set_refresh_cookie,
)
from app.security.password import (
    hash_password,
    needs_rehash,
    validate_password_strength,
    verify_password,
)

__all__ = [
    "clear_refresh_cookie",
    "create_access_token",
    "decode_access_token",
    "generate_refresh_token",
    "get_current_user",
    "hash_password",
    "hash_refresh_token",
    "needs_rehash",
    "require_roles",
    "set_refresh_cookie",
    "validate_password_strength",
    "verify_password",
]
