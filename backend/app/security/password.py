"""Argon2id password hashing, verification, and password policy validation."""

import re

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

# Uses Argon2id with strong RFC 9106 defaults (time_cost=3, memory_cost=65536 KiB, parallelism=4).
_password_hasher = PasswordHasher()

# Precomputed dummy hash to equalize timing when a login email does not exist.
_DUMMY_HASH = _password_hasher.hash("VulnTrack!DummyTimingEqualizer#2026")

_UPPER_RE = re.compile(r"[A-Z]")
_LOWER_RE = re.compile(r"[a-z]")
_DIGIT_RE = re.compile(r"\d")
_SPECIAL_RE = re.compile(r"[^A-Za-z0-9\s]")


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _password_hasher.hash(plain_password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Safely verify a plaintext password against an Argon2id hash."""
    try:
        return _password_hasher.verify(password_hash, plain_password)
    except (VerifyMismatchError, InvalidHashError, VerificationError):
        return False


def verify_dummy_password(plain_password: str) -> None:
    """Perform a constant-cost Argon2 verify to mitigate user enumeration timing leaks."""
    verify_password(plain_password, _DUMMY_HASH)


def needs_rehash(password_hash: str) -> bool:
    """Return True if stored hash parameters should be upgraded."""
    try:
        return _password_hasher.check_needs_rehash(password_hash)
    except InvalidHashError:
        return False


def validate_password_strength(password: str) -> str:
    """Enforce baseline password complexity without revealing sensitive values."""
    if len(password) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    if len(password) > 128:
        raise ValueError("Password must not exceed 128 characters.")
    if not _UPPER_RE.search(password):
        raise ValueError("Password must contain at least one uppercase letter.")
    if not _LOWER_RE.search(password):
        raise ValueError("Password must contain at least one lowercase letter.")
    if not _DIGIT_RE.search(password):
        raise ValueError("Password must contain at least one digit.")
    if not _SPECIAL_RE.search(password):
        raise ValueError("Password must contain at least one special character.")
    return password
