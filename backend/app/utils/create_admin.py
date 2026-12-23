"""Safe CLI helper to bootstrap an initial ADMIN account without public signup.

Usage:
    python -m app.utils.create_admin
"""

import getpass
import os
import sys

from sqlalchemy import select

from app.database.session import SessionLocal
from app.models.user import User, UserRole
from app.security.password import hash_password, validate_password_strength


def main() -> int:
    name = (os.getenv("ADMIN_NAME") or input("Admin full name: ")).strip()
    email = (os.getenv("ADMIN_EMAIL") or input("Admin email: ")).strip().lower()
    password = os.getenv("ADMIN_PASSWORD") or getpass.getpass("Admin password: ")

    if len(name) < 2 or "@" not in email:
        print("Error: Provide a valid name and email address.", file=sys.stderr)
        return 1

    try:
        validate_password_strength(password)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    db = SessionLocal()
    try:
        existing = db.scalar(select(User).where(User.email == email))
        if existing is not None:
            print(f"User with email {email} already exists (role={existing.role.value}).", file=sys.stderr)
            return 1
        admin = User(
            name=name,
            email=email,
            password_hash=hash_password(password),
            role=UserRole.ADMIN,
            is_active=True,
        )
        db.add(admin)
        db.commit()
        print(f"Created ADMIN account: {admin.email} (id={admin.id})")
        return 0
    finally:
        db.close()


if __name__ == "__main__":
    raise SystemExit(main())
