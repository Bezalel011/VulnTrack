"""Comprehensive Phase 3 tests: Asset CRUD, RBAC ownership, SSRF/allowlist, DNS rebinding, redirects."""

import socket
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.models.user import User, UserRole
from app.security.password import hash_password
from app.security.target_validator import (
    ensure_target_can_be_authorized,
    revalidate_target_before_scan,
    validate_redirect_target,
    validate_target_for_registration,
)
from app.utils.config import Settings
from app.utils.exceptions import AppError

PASSWORD = "StrongPassword!123"


def _create_user_and_token(
    client: TestClient,
    db_session: Session,
    *,
    email: str,
    name: str,
    role: UserRole = UserRole.SECURITY_ANALYST,
) -> tuple[User, dict[str, str]]:
    user = User(
        name=name,
        email=email,
        password_hash=hash_password(PASSWORD),
        role=role,
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    login = client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
    assert login.status_code == 200
    token = login.json()["access_token"]
    return user, {"Authorization": f"Bearer {token}"}


def _register_asset(client: TestClient, headers: dict[str, str], **overrides):
    payload = {
        "name": "Corporate Portal",
        "target_url": "https://portal.example.com/",
        "description": "Public customer portal",
        "environment": "PRODUCTION",
        "asset_type": "WEB_APPLICATION",
        "criticality": "HIGH",
    }
    payload.update(overrides)
    return client.post("/api/v1/assets", json=payload, headers=headers)


def test_asset_endpoints_require_authentication(client: TestClient) -> None:
    fake_id = uuid.uuid4()
    assert client.post("/api/v1/assets", json={}).status_code == 401
    assert client.get("/api/v1/assets").status_code == 401
    assert client.get(f"/api/v1/assets/{fake_id}").status_code == 401
    assert client.put(f"/api/v1/assets/{fake_id}", json={"name": "X"}).status_code == 401
    assert client.delete(f"/api/v1/assets/{fake_id}").status_code == 401
    assert client.patch(f"/api/v1/assets/{fake_id}/status", json={"is_active": False}).status_code == 401
    assert (
        client.patch(
            f"/api/v1/assets/{fake_id}/authorization",
            json={"authorization_status": "AUTHORIZED"},
        ).status_code
        == 401
    )


def test_create_list_get_update_status_delete_asset(client: TestClient, db_session: Session) -> None:
    owner, headers = _create_user_and_token(
        client, db_session, email="owner@example.com", name="Owner User"
    )

    # Registration must always force PENDING and ignore spoofed authorization_status/owner_id
    create_resp = _register_asset(
        client,
        headers,
        authorization_status="AUTHORIZED",
        owner_id=str(uuid.uuid4()),
    )
    assert create_resp.status_code == 201
    created = create_resp.json()
    asset_id = created["id"]
    assert created["target_url"] == "https://portal.example.com"  # normalized trailing slash
    assert created["normalized_host"] == "portal.example.com"
    assert created["authorization_status"] == "PENDING"
    assert created["is_active"] is True
    assert created["owner_id"] == str(owner.id)
    assert created["allowlisted"] is False

    # Duplicate target URL for same owner returns 409
    dup = _register_asset(client, headers, target_url="https://PORTAL.EXAMPLE.COM:443/")
    assert dup.status_code == 409
    assert dup.json()["error"]["code"] == "ASSET_ALREADY_EXISTS"

    # Invalid UUID returns 422
    assert client.get("/api/v1/assets/not-a-uuid", headers=headers).status_code == 422

    # List with search, filter, and pagination
    _register_asset(
        client,
        headers,
        name="Orders API",
        target_url="https://api.example.com",
        environment="STAGING",
        asset_type="API",
        criticality="CRITICAL",
    )
    list_resp = client.get(
        "/api/v1/assets",
        params={"asset_type": "API", "search": "Orders", "page": 1, "page_size": 10},
        headers=headers,
    )
    assert list_resp.status_code == 200
    body = list_resp.json()
    assert body["total"] == 1
    assert body["items"][0]["name"] == "Orders API"

    # Get single asset
    get_resp = client.get(f"/api/v1/assets/{asset_id}", headers=headers)
    assert get_resp.status_code == 200
    assert get_resp.json()["id"] == asset_id

    # Update metadata
    upd_resp = client.put(
        f"/api/v1/assets/{asset_id}",
        json={"name": "Corporate Portal v2", "criticality": "CRITICAL"},
        headers=headers,
    )
    assert upd_resp.status_code == 200
    assert upd_resp.json()["name"] == "Corporate Portal v2"
    assert upd_resp.json()["criticality"] == "CRITICAL"

    # Toggle active/inactive status
    status_resp = client.patch(
        f"/api/v1/assets/{asset_id}/status",
        json={"is_active": False},
        headers=headers,
    )
    assert status_resp.status_code == 200
    assert status_resp.json()["is_active"] is False

    # Delete asset
    del_resp = client.delete(f"/api/v1/assets/{asset_id}", headers=headers)
    assert del_resp.status_code == 204
    assert client.get(f"/api/v1/assets/{asset_id}", headers=headers).status_code == 404


def test_ownership_isolation_and_admin_authorization_controls(
    client: TestClient, db_session: Session, monkeypatch
) -> None:
    from app.security import target_validator

    dev_settings = Settings(
        jwt_secret_key="x" * 64,
        app_env="development",
        allow_scan_targets="http://localhost:3000,http://localhost:8081",
    )
    monkeypatch.setattr(target_validator, "get_settings", lambda: dev_settings)

    _, user_a_headers = _create_user_and_token(
        client, db_session, email="a@example.com", name="Analyst A"
    )
    _, user_b_headers = _create_user_and_token(
        client, db_session, email="b@example.com", name="Analyst B"
    )
    _, admin_headers = _create_user_and_token(
        client, db_session, email="admin_p3@example.com", name="Admin P3", role=UserRole.ADMIN
    )

    # Analyst A registers an allowlisted lab asset (still starts PENDING!)
    lab_resp = _register_asset(
        client,
        user_a_headers,
        name="Juice Shop Lab",
        target_url="http://localhost:3000",
        environment="DEVELOPMENT",
    )
    assert lab_resp.status_code == 201
    lab_id = lab_resp.json()["id"]
    assert lab_resp.json()["authorization_status"] == "PENDING"
    assert lab_resp.json()["allowlisted"] is True

    # Analyst A also registers an unallowlisted public asset
    pub_resp = _register_asset(
        client,
        user_a_headers,
        name="External App",
        target_url="https://public.example.org",
    )
    assert pub_resp.status_code == 201
    pub_id = pub_resp.json()["id"]

    # Analyst B cannot view, edit, toggle, delete, or list Analyst A's assets
    assert client.get("/api/v1/assets", headers=user_b_headers).json()["total"] == 0
    assert client.get(f"/api/v1/assets/{lab_id}", headers=user_b_headers).status_code == 403
    assert client.put(f"/api/v1/assets/{lab_id}", json={"name": "Hijack"}, headers=user_b_headers).status_code == 403
    assert client.patch(f"/api/v1/assets/{lab_id}/status", json={"is_active": False}, headers=user_b_headers).status_code == 403
    assert client.delete(f"/api/v1/assets/{lab_id}", headers=user_b_headers).status_code == 403

    # Analyst A cannot self-authorize
    assert (
        client.patch(
            f"/api/v1/assets/{lab_id}/authorization",
            json={"authorization_status": "AUTHORIZED"},
            headers=user_a_headers,
        ).status_code
        == 403
    )

    # Admin can see all assets
    admin_list = client.get("/api/v1/assets", headers=admin_headers)
    assert admin_list.status_code == 200
    assert admin_list.json()["total"] == 2

    # Admin CANNOT authorize an unallowlisted public target
    deny_pub = client.patch(
        f"/api/v1/assets/{pub_id}/authorization",
        json={"authorization_status": "AUTHORIZED", "authorization_notes": "Should fail"},
        headers=admin_headers,
    )
    assert deny_pub.status_code == 400
    assert deny_pub.json()["error"]["code"] == "TARGET_NOT_ALLOWLISTED"

    # Admin CAN authorize the explicitly allowlisted Juice Shop lab target
    approve_lab = client.patch(
        f"/api/v1/assets/{lab_id}/authorization",
        json={"authorization_status": "AUTHORIZED", "authorization_notes": "Approved local lab"},
        headers=admin_headers,
    )
    assert approve_lab.status_code == 200
    assert approve_lab.json()["authorization_status"] == "AUTHORIZED"
    assert approve_lab.json()["authorized_by"]["email"] == "admin_p3@example.com"
    assert approve_lab.json()["authorized_at"] is not None

    # Security invariant: changing target_url resets authorization back to PENDING!
    change_url = client.put(
        f"/api/v1/assets/{lab_id}",
        json={"target_url": "http://localhost:8081"},
        headers=user_a_headers,
    )
    assert change_url.status_code == 200
    assert change_url.json()["authorization_status"] == "PENDING"
    assert change_url.json()["authorized_by"] is None
    assert change_url.json()["authorized_at"] is None

    # Removing the lab origin from ALLOW_SCAN_TARGETS safely reports allowlisted=False on read
    empty_settings = Settings(jwt_secret_key="x" * 64, app_env="production", allow_scan_targets="")
    monkeypatch.setattr(target_validator, "get_settings", lambda: empty_settings)
    re_read = client.get(f"/api/v1/assets/{lab_id}", headers=user_a_headers)
    assert re_read.status_code == 200
    assert re_read.json()["allowlisted"] is False


@pytest.mark.parametrize(
    "bad_url,expected_code",
    [
        ("ftp://example.com", "UNSUPPORTED_PROTOCOL"),
        ("file:///etc/passwd", "UNSUPPORTED_PROTOCOL"),
        ("javascript:alert(1)", "UNSUPPORTED_PROTOCOL"),
        ("https://user:pass@example.com", "INVALID_TARGET_URL"),
        ("not-a-valid-url", "UNSUPPORTED_PROTOCOL"),
        ("http://2130706433", "INVALID_TARGET_URL"),
        ("http://0x7f000001", "INVALID_TARGET_URL"),
        ("http://0177.0.0.1", "INVALID_TARGET_URL"),
        ("http://localhost:3000", "TARGET_BLOCKED_HOST"),
        ("http://127.0.0.1:8000", "TARGET_BLOCKED_IP"),
        ("http://[::1]:8000", "TARGET_BLOCKED_IP"),
        ("http://[::ffff:127.0.0.1]", "TARGET_BLOCKED_IP"),
        ("http://10.0.0.5", "TARGET_BLOCKED_IP"),
        ("http://172.16.0.10", "TARGET_BLOCKED_IP"),
        ("http://192.168.1.20", "TARGET_BLOCKED_IP"),
        ("http://0.0.0.0", "TARGET_BLOCKED_IP"),
        ("http://169.254.169.254/latest/meta-data/", "TARGET_METADATA_BLOCKED"),
        ("http://metadata.google.internal/computeMetadata/v1/", "TARGET_METADATA_BLOCKED"),
    ],
)
def test_target_validation_rejects_unsafe_urls_in_production(bad_url: str, expected_code: str) -> None:
    prod_settings = Settings(
        jwt_secret_key="x" * 64,
        app_env="production",
        allow_scan_targets="",
    )
    with pytest.raises(AppError) as exc_info:
        validate_target_for_registration(bad_url, settings=prod_settings)
    assert exc_info.value.code == expected_code


def test_metadata_always_blocked_even_if_allowlisted() -> None:
    bad_cfg = Settings(
        jwt_secret_key="x" * 64,
        app_env="development",
        allow_scan_targets="http://169.254.169.254,http://metadata.google.internal",
    )
    with pytest.raises(AppError) as exc1:
        validate_target_for_registration("http://169.254.169.254/latest/meta-data/", settings=bad_cfg)
    assert exc1.value.code == "TARGET_METADATA_BLOCKED"

    with pytest.raises(AppError) as exc2:
        ensure_target_can_be_authorized("http://metadata.google.internal", settings=bad_cfg)
    assert exc2.value.code == "TARGET_METADATA_BLOCKED"


def test_dns_rebinding_and_redirect_protection(monkeypatch) -> None:
    cfg = Settings(
        jwt_secret_key="x" * 64,
        app_env="production",
        allow_scan_targets="https://lab.example.org",
        max_target_redirects=2,
    )

    # Simulate DNS rebinding: lab.example.org suddenly resolves to 127.0.0.1!
    def fake_rebind(_host, _port, type=None):  # noqa: A002
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_rebind)
    with pytest.raises(AppError) as exc_rebind:
        revalidate_target_before_scan(
            "https://lab.example.org",
            is_authorized=True,
            is_active=True,
            settings=cfg,
        )
    assert exc_rebind.value.code == "TARGET_DNS_REBINDING_BLOCKED"

    # Simulate DNS returning AWS IMDS
    def fake_imds(_host, _port, type=None):  # noqa: A002
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_imds)
    with pytest.raises(AppError) as exc_imds:
        revalidate_target_before_scan(
            "https://lab.example.org",
            is_authorized=True,
            is_active=True,
            settings=cfg,
        )
    assert exc_imds.value.code == "TARGET_DNS_REBINDING_BLOCKED"

    # Redirect downgrade HTTPS -> HTTP blocked explicitly
    with pytest.raises(AppError) as exc_downgrade:
        validate_redirect_target(
            "https://lab.example.org/start",
            "http://lab.example.org/login",
            redirect_count=0,
            settings=cfg,
        )
    assert exc_downgrade.value.code == "UNSAFE_REDIRECT_DOWNGRADE"

    # Empty Location header blocked
    with pytest.raises(AppError) as exc_empty:
        validate_redirect_target(
            "https://lab.example.org/start",
            "   ",
            redirect_count=0,
            settings=cfg,
        )
    assert exc_empty.value.code == "INVALID_REDIRECT"

    # Cross-origin redirect blocked
    with pytest.raises(AppError) as exc_cross:
        validate_redirect_target(
            "https://lab.example.org/start",
            "https://evil.example.com/steal",
            redirect_count=0,
            settings=cfg,
        )
    assert exc_cross.value.code == "TARGET_NOT_ALLOWLISTED"

    # Max redirect limit enforced
    with pytest.raises(AppError) as exc_max:
        validate_redirect_target(
            "https://lab.example.org/a",
            "/b",
            redirect_count=2,
            settings=cfg,
        )
    assert exc_max.value.code == "TOO_MANY_REDIRECTS"
