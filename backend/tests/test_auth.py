"""Comprehensive Phase 2 tests: auth, Argon2id, JWT, cookie rotation, revocation, and RBAC."""

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.refresh_token import RefreshToken
from app.models.user import User, UserRole
from app.security.password import hash_password

STRONG_PASSWORD = "StrongPassword!123"
NEW_PASSWORD = "EvenStronger!456"


def _register(client: TestClient, name: str = "Alex Rivera", email: str = "alex@example.com", password: str = STRONG_PASSWORD):
    return client.post(
        "/api/v1/auth/register",
        json={"name": name, "email": email, "password": password},
    )


def _login(client: TestClient, email: str = "alex@example.com", password: str = STRONG_PASSWORD):
    return client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
    )


def _create_admin(db_session: Session, email: str = "admin@example.com", password: str = STRONG_PASSWORD) -> User:
    admin = User(
        name="Platform Admin",
        email=email,
        password_hash=hash_password(password),
        role=UserRole.ADMIN,
        is_active=True,
    )
    db_session.add(admin)
    db_session.commit()
    db_session.refresh(admin)
    return admin


def test_successful_registration_hashes_with_argon2_and_forces_analyst_role(
    client: TestClient, db_session: Session
) -> None:
    response = client.post(
        "/api/v1/auth/register",
        json={
            "name": "Alex Rivera",
            "email": "Alex@Example.com",
            "password": STRONG_PASSWORD,
            "role": "ADMIN",  # Must be ignored by server
        },
    )
    assert response.status_code == 201
    data = response.json()
    assert data["email"] == "alex@example.com"
    assert data["role"] == "SECURITY_ANALYST"
    assert data["is_active"] is True
    assert "password" not in data
    assert "password_hash" not in data

    user = db_session.scalar(select(User).where(User.email == "alex@example.com"))
    assert user is not None
    assert user.password_hash != STRONG_PASSWORD
    assert user.password_hash.startswith("$argon2id$")


def test_duplicate_email_registration_returns_409(client: TestClient) -> None:
    assert _register(client).status_code == 201
    dup = _register(client, email="ALEX@example.com")
    assert dup.status_code == 409
    assert dup.json()["error"]["code"] == "EMAIL_ALREADY_EXISTS"


def test_weak_password_registration_rejected(client: TestClient) -> None:
    response = _register(client, password="weak")
    assert response.status_code == 422


def test_successful_login_sets_httponly_refresh_cookie(client: TestClient, db_session: Session) -> None:
    _register(client)
    response = _login(client)
    assert response.status_code == 200
    body = response.json()
    assert body["token_type"] == "bearer"
    assert body["expires_in"] > 0
    assert body["access_token"]
    assert "refresh_token" not in body  # Never leak refresh token in JSON body
    assert "password_hash" not in body["user"]

    set_cookie = response.headers.get("set-cookie", "")
    assert "vulntrack_refresh_token=" in set_cookie
    assert "httponly" in set_cookie.lower()
    assert "samesite=lax" in set_cookie.lower()
    assert "path=/api/v1/auth" in set_cookie.lower()

    stored_tokens = list(db_session.scalars(select(RefreshToken)))
    assert len(stored_tokens) == 1
    assert stored_tokens[0].token_hash != client.cookies.get("vulntrack_refresh_token")


def test_login_incorrect_password_returns_401(client: TestClient) -> None:
    _register(client)
    response = _login(client, password="WrongPassword!999")
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "INVALID_CREDENTIALS"


def test_protected_endpoint_without_auth_returns_401(client: TestClient) -> None:
    response = client.get("/api/v1/auth/me")
    assert response.status_code == 401
    assert response.headers.get("www-authenticate") == "Bearer"


def test_protected_endpoint_with_valid_auth_and_profile_update(client: TestClient) -> None:
    _register(client)
    access_token = _login(client).json()["access_token"]
    headers = {"Authorization": f"Bearer {access_token}"}

    me_resp = client.get("/api/v1/auth/me", headers=headers)
    assert me_resp.status_code == 200
    assert me_resp.json()["email"] == "alex@example.com"

    update_resp = client.put("/api/v1/auth/me", headers=headers, json={"name": "Alex Updated"})
    assert update_resp.status_code == 200
    assert update_resp.json()["name"] == "Alex Updated"


def test_token_refresh_rotation_and_reuse_detection(client: TestClient) -> None:
    _register(client)
    login_resp = _login(client)
    old_cookie = login_resp.cookies.get("vulntrack_refresh_token")
    assert old_cookie

    refresh_resp = client.post("/api/v1/auth/refresh")
    assert refresh_resp.status_code == 200
    new_cookie = refresh_resp.cookies.get("vulntrack_refresh_token")
    assert new_cookie
    assert new_cookie != old_cookie
    assert refresh_resp.json()["access_token"]

    # Replaying the revoked old cookie must fail AND invalidate the rotated family.
    replay_resp = client.post(
        "/api/v1/auth/refresh",
        headers={"Cookie": f"vulntrack_refresh_token={old_cookie}"},
    )
    assert replay_resp.status_code == 401
    assert replay_resp.json()["error"]["code"] == "REFRESH_TOKEN_REVOKED"

    after_replay = client.post(
        "/api/v1/auth/refresh",
        headers={"Cookie": f"vulntrack_refresh_token={new_cookie}"},
    )
    assert after_replay.status_code == 401


def test_logout_revokes_refresh_token(client: TestClient) -> None:
    _register(client)
    login_resp = _login(client)
    refresh_cookie = login_resp.cookies.get("vulntrack_refresh_token")

    logout_resp = client.post("/api/v1/auth/logout")
    assert logout_resp.status_code == 200

    after_logout = client.post(
        "/api/v1/auth/refresh",
        headers={"Cookie": f"vulntrack_refresh_token={refresh_cookie}"},
    )
    assert after_logout.status_code == 401


def test_password_change_revokes_sessions_and_updates_hash(client: TestClient) -> None:
    _register(client)
    login_resp = _login(client)
    access_token = login_resp.json()["access_token"]
    old_cookie = login_resp.cookies.get("vulntrack_refresh_token")

    change_resp = client.put(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {access_token}"},
        json={"current_password": STRONG_PASSWORD, "new_password": NEW_PASSWORD},
    )
    assert change_resp.status_code == 200

    # Old refresh token must be revoked.
    assert (
        client.post(
            "/api/v1/auth/refresh",
            headers={"Cookie": f"vulntrack_refresh_token={old_cookie}"},
        ).status_code
        == 401
    )
    # Old password fails; new password succeeds.
    assert _login(client, password=STRONG_PASSWORD).status_code == 401
    assert _login(client, password=NEW_PASSWORD).status_code == 200


def test_role_based_access_control_and_inactive_user_blocked(
    client: TestClient, db_session: Session
) -> None:
    _register(client, name="Regular Analyst", email="analyst@example.com")
    analyst_token = _login(client, email="analyst@example.com").json()["access_token"]
    analyst_headers = {"Authorization": f"Bearer {analyst_token}"}

    # Analyst cannot access Admin endpoint.
    assert client.get("/api/v1/users", headers=analyst_headers).status_code == 403

    # Admin can list users, promote/demote, and deactivate analyst.
    _create_admin(db_session, email="admin@example.com")
    admin_token = _login(client, email="admin@example.com").json()["access_token"]
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    list_resp = client.get("/api/v1/users", headers=admin_headers)
    assert list_resp.status_code == 200
    body = list_resp.json()
    assert body["total"] == 2
    analyst_row = next(u for u in body["items"] if u["email"] == "analyst@example.com")

    # Deactivate analyst and confirm access token + login are both rejected.
    deactivate_resp = client.patch(
        f"/api/v1/users/{analyst_row['id']}/status",
        headers=admin_headers,
        json={"is_active": False},
    )
    assert deactivate_resp.status_code == 200
    assert deactivate_resp.json()["is_active"] is False

    assert client.get("/api/v1/auth/me", headers=analyst_headers).status_code == 403
    assert _login(client, email="analyst@example.com").status_code == 403

    # Admin cannot deactivate themselves.
    admin_id = client.get("/api/v1/auth/me", headers=admin_headers).json()["id"]
    self_disable = client.patch(
        f"/api/v1/users/{admin_id}/status",
        headers=admin_headers,
        json={"is_active": False},
    )
    assert self_disable.status_code == 400
