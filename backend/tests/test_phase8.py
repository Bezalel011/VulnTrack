"""Comprehensive Phase 8 tests: PDF reports, notifications, and append-only audit logs."""

import uuid
from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.asset import (
    Asset,
    AssetCriticality,
    AssetEnvironment,
    AssetType,
    AuthorizationStatus,
)
from app.models.audit_log import AuditLog
from app.models.notification import Notification, NotificationType
from app.models.report import Report, ReportStatus
from app.models.scan import Scan, ScanAlert, ScanStatus, ScanType
from app.models.user import User, UserRole
from app.security.password import hash_password
from app.services.audit_service import record_audit_event, sanitize_metadata
from app.services.notification_service import notify_scan_completed, notify_scan_failed
from app.services.report_service import resolve_safe_report_path
from app.services.vuln_processing import process_scan_alerts
from app.utils.exceptions import AppError

PASSWORD = "StrongPassword!123"


def _make_user(db: Session, client: TestClient, email: str, role: UserRole = UserRole.SECURITY_ANALYST):
    user = User(
        name=email.split("@")[0].title(),
        email=email,
        password_hash=hash_password(PASSWORD),
        role=role,
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    tok = client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD}).json()["access_token"]
    return user, {"Authorization": f"Bearer {tok}"}


def _make_asset(db: Session, owner: User, name: str = "Juice Shop", url: str = "http://juice-shop:3000") -> Asset:
    asset = Asset(
        name=name,
        target_url=url,
        normalized_host=url.split("://", 1)[1].split(":", 1)[0],
        environment=AssetEnvironment.DEVELOPMENT,
        asset_type=AssetType.WEB_APPLICATION,
        criticality=AssetCriticality.HIGH,
        owner_id=owner.id,
        authorization_status=AuthorizationStatus.AUTHORIZED,
        is_active=True,
    )
    db.add(asset)
    db.commit()
    db.refresh(asset)
    return asset


def test_phase8_endpoints_require_authentication(client: TestClient) -> None:
    fid = uuid.uuid4()
    for method, path in (
        ("GET", "/api/v1/reports"),
        ("POST", "/api/v1/reports/generate"),
        ("GET", f"/api/v1/reports/{fid}"),
        ("GET", f"/api/v1/reports/{fid}/download"),
        ("GET", "/api/v1/notifications"),
        ("PATCH", "/api/v1/notifications/read-all"),
        ("GET", "/api/v1/audit-logs"),
        ("GET", f"/api/v1/audit-logs/{fid}"),
    ):
        assert client.request(method, path).status_code == 401


def test_pdf_reports_generation_download_validation_and_rbac(
    client: TestClient, db_session: Session, tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr("app.services.report_service.get_reports_root", lambda: tmp_path)

    owner, owner_h = _make_user(db_session, client, "rep_owner@example.com")
    other, other_h = _make_user(db_session, client, "rep_other@example.com")
    _, admin_h = _make_user(db_session, client, "rep_admin@example.com", role=UserRole.ADMIN)

    asset = _make_asset(db_session, owner)
    other_asset = _make_asset(db_session, other, name="Other App", url="http://webgoat:8080")
    scan = Scan(
        asset_id=asset.id,
        initiated_by=owner.id,
        scan_type=ScanType.PASSIVE,
        status=ScanStatus.COMPLETED,
        progress=100,
        target_url_snapshot=asset.target_url,
        alerts_count=1,
        completed_at=datetime.now(timezone.utc),
    )
    db_session.add(scan)
    db_session.commit()
    db_session.refresh(scan)
    db_session.add(
        ScanAlert(
            scan_id=scan.id,
            plugin_id="40018",
            title="SQL Injection <script>alert(1)</script> " + ("X" * 120),
            url="http://juice-shop:3000/" + ("very/long/path/" * 15),
            method="GET",
            risk="Critical",
            confidence="High",
            description="Long description " + ("detail " * 80),
            evidence="<b>SQL syntax error</b>",
            solution="Use parameterized queries.",
            raw_payload={
                "pluginId": "40018",
                "risk": "Critical",
                "confidence": "High",
                "url": "http://juice-shop:3000/test",
            },
        )
    )
    db_session.commit()
    process_scan_alerts(db_session, scan.id)

    # 1. Overall, Asset, and Scan PDF generation + valid %PDF- bytes
    for payload in (
        {"report_type": "OVERALL", "title": "Overall Q4 Report"},
        {"report_type": "ASSET", "asset_id": str(asset.id)},
        {"report_type": "SCAN", "scan_id": str(scan.id), "asset_id": str(asset.id)},
    ):
        resp = client.post("/api/v1/reports/generate", json=payload, headers=owner_h)
        assert resp.status_code == 201
        rep = resp.json()
        assert rep["status"] == "COMPLETED"
        assert rep["file_size_bytes"] > 500
        dl = client.get(f"/api/v1/reports/{rep['id']}/download", headers=owner_h)
        assert dl.status_code == 200
        assert dl.headers["content-type"] == "application/pdf"
        assert dl.headers.get("x-content-type-options") == "nosniff"
        assert dl.content.startswith(b"%PDF-")

    # 2. Empty dataset report succeeds cleanly
    empty_resp = client.post(
        "/api/v1/reports/generate",
        json={"report_type": "ASSET", "asset_id": str(other_asset.id)},
        headers=other_h,
    )
    assert empty_resp.status_code == 201 and empty_resp.json()["status"] == "COMPLETED"
    assert empty_resp.json()["summary_snapshot"]["severity_counts"]["total"] == 0

    # 3. Validation errors: missing asset/scan, scan/asset mismatch, OVERALL with asset_id/scan_id
    assert client.post("/api/v1/reports/generate", json={"report_type": "ASSET"}, headers=owner_h).status_code == 400
    assert client.post("/api/v1/reports/generate", json={"report_type": "SCAN"}, headers=owner_h).status_code == 400
    overall_scoped = client.post(
        "/api/v1/reports/generate",
        json={"report_type": "OVERALL", "asset_id": str(asset.id)},
        headers=owner_h,
    )
    assert overall_scoped.status_code == 400 and overall_scoped.json()["error"]["code"] == "INVALID_REPORT_SCOPE"
    assert (
        client.post(
            "/api/v1/reports/generate",
            json={"report_type": "ASSET", "asset_id": str(uuid.uuid4())},
            headers=owner_h,
        ).status_code
        == 404
    )
    mismatch = client.post(
        "/api/v1/reports/generate",
        json={"report_type": "SCAN", "scan_id": str(scan.id), "asset_id": str(other_asset.id)},
        headers=admin_h,
    )
    assert mismatch.status_code == 400 and mismatch.json()["error"]["code"] == "SCAN_ASSET_MISMATCH"

    # 4. Ownership isolation: other user cannot generate or download owner's report;
    #    admin-generated ASSET report IS visible to the asset owner in both list and detail.
    assert (
        client.post(
            "/api/v1/reports/generate",
            json={"report_type": "ASSET", "asset_id": str(asset.id)},
            headers=other_h,
        ).status_code
        == 403
    )
    admin_asset_rep = client.post(
        "/api/v1/reports/generate",
        json={"report_type": "ASSET", "asset_id": str(asset.id), "title": "Admin Asset Review"},
        headers=admin_h,
    )
    assert admin_asset_rep.status_code == 201
    admin_asset_rep_id = admin_asset_rep.json()["id"]
    owner_listed_ids = {r["id"] for r in client.get("/api/v1/reports", headers=owner_h).json()["items"]}
    assert admin_asset_rep_id in owner_listed_ids
    assert client.get(f"/api/v1/reports/{admin_asset_rep_id}", headers=other_h).status_code == 403
    assert client.get(f"/api/v1/reports/{admin_asset_rep_id}/download", headers=other_h).status_code == 403

    # 5. Path traversal and null-byte strictly rejected
    for bad_name in ("../secret.env", "sub/file.pdf", "file\x00.pdf"):
        try:
            resolve_safe_report_path(bad_name)
            raise AssertionError(f"Expected AppError for {bad_name!r}")
        except AppError as exc:
            assert exc.code == "INVALID_REPORT_FILE"


def test_notifications_critical_scan_dedup_isolation_and_actions(
    client: TestClient, db_session: Session
) -> None:
    owner, owner_h = _make_user(db_session, client, "notif_owner@example.com")
    other, other_h = _make_user(db_session, client, "notif_other@example.com")
    admin, admin_h = _make_user(db_session, client, "notif_admin@example.com", role=UserRole.ADMIN)

    asset = _make_asset(db_session, owner)
    scan = Scan(
        asset_id=asset.id,
        initiated_by=owner.id,
        scan_type=ScanType.PASSIVE,
        status=ScanStatus.COMPLETED,
        progress=100,
        target_url_snapshot=asset.target_url,
        alerts_count=1,
    )
    db_session.add(scan)
    db_session.commit()
    db_session.refresh(scan)
    db_session.add(
        ScanAlert(
            scan_id=scan.id,
            plugin_id="40018",
            title="Critical SQLi",
            url="http://juice-shop:3000/login",
            method="GET",
            risk="Critical",
            confidence="High",
            raw_payload={"pluginId": "40018", "risk": "Critical"},
        )
    )
    db_session.commit()

    # Reprocessing same scan twice must NOT duplicate critical vulnerability notifications
    process_scan_alerts(db_session, scan.id)
    process_scan_alerts(db_session, scan.id)
    notify_scan_completed(db_session, scan)
    notify_scan_completed(db_session, scan)  # dedup
    notify_scan_failed(db_session, scan, "ZAP timeout")

    owner_list = client.get("/api/v1/notifications", headers=owner_h).json()
    assert owner_list["total"] == 3  # 1 crit vuln + 1 scan done + 1 scan failed
    assert owner_list["unread_count"] == 3

    # Admin received critical finding notification; unrelated user received NONE
    admin_crit = client.get(
        "/api/v1/notifications",
        params={"notification_type": NotificationType.CRITICAL_VULNERABILITY.value},
        headers=admin_h,
    ).json()
    assert admin_crit["total"] == 1
    assert client.get("/api/v1/notifications", headers=other_h).json()["total"] == 0

    # Isolation: other user cannot read/mark-read/delete owner's notification
    nid = owner_list["items"][0]["id"]
    assert client.get(f"/api/v1/notifications/{nid}", headers=other_h).status_code == 403
    assert client.patch(f"/api/v1/notifications/{nid}/read", headers=other_h).status_code == 403
    assert client.delete(f"/api/v1/notifications/{nid}", headers=other_h).status_code == 403

    # Mark single read, filter unread, mark all read, delete
    assert client.patch(f"/api/v1/notifications/{nid}/read", headers=owner_h).json()["is_read"] is True
    unread = client.get("/api/v1/notifications", params={"is_read": False}, headers=owner_h).json()
    assert unread["total"] == 2 and unread["unread_count"] == 2

    read_all = client.patch("/api/v1/notifications/read-all", headers=owner_h).json()
    assert read_all["updated_count"] == 2 and read_all["unread_count"] == 0

    assert client.delete(f"/api/v1/notifications/{nid}", headers=owner_h).status_code == 204
    assert client.get(f"/api/v1/notifications/{nid}", headers=owner_h).status_code == 404


def test_audit_logs_sanitization_append_only_events_and_rbac(
    client: TestClient, db_session: Session
) -> None:
    # Recursive secret redaction
    cleaned = sanitize_metadata({
        "password": "secret!",
        "nested": {"access_token": "jwt-xyz", "safe_key": "ok", "Authorization": "Bearer abc"},
        "api_key": "12345",
    })
    assert cleaned["password"] == "[REDACTED]"
    assert cleaned["api_key"] == "[REDACTED]"
    assert cleaned["nested"]["access_token"] == "[REDACTED]"
    assert cleaned["nested"]["Authorization"] == "[REDACTED]"
    assert cleaned["nested"]["safe_key"] == "ok"

    analyst, analyst_h = _make_user(db_session, client, "aud_analyst@example.com")
    admin, admin_h = _make_user(db_session, client, "aud_admin@example.com", role=UserRole.ADMIN)

    # Failed login generates sanitized audit event
    bad_login = client.post(
        "/api/v1/auth/login",
        json={"email": "aud_analyst@example.com", "password": "WrongPassword!999"},
    )
    assert bad_login.status_code == 401

    # Asset creation generates audit event
    a_resp = client.post(
        "/api/v1/assets",
        json={
            "name": "Audit Test Asset",
            "target_url": "http://juice-shop:3000",
            "environment": "DEVELOPMENT",
            "asset_type": "WEB_APPLICATION",
            "criticality": "MEDIUM",
        },
        headers=analyst_h,
    )
    assert a_resp.status_code == 201

    # System event (actor_user_id=None)
    record_audit_event(
        db_session,
        action="SYSTEM_TEST_EVENT",
        entity_type="SYSTEM",
        actor_user_id=None,
        description="System event check.",
    )

    # Append-only: no PUT/PATCH/DELETE allowed on /audit-logs
    admin_logs = client.get("/api/v1/audit-logs", params={"page_size": 50}, headers=admin_h).json()
    actions = {item["action"] for item in admin_logs["items"]}
    assert "AUTH_LOGIN_SUCCESS" in actions
    assert "AUTH_LOGIN_FAILED" in actions
    assert "ASSET_CREATED" in actions
    assert "SYSTEM_TEST_EVENT" in actions

    sample_id = admin_logs["items"][0]["id"]
    assert client.patch(f"/api/v1/audit-logs/{sample_id}", json={}, headers=admin_h).status_code == 405
    assert client.delete(f"/api/v1/audit-logs/{sample_id}", headers=admin_h).status_code == 405

    # Logout records actual actor_user_id from refresh cookie
    logout_resp = client.post("/api/v1/auth/logout")
    assert logout_resp.status_code == 200
    logout_logs = client.get(
        "/api/v1/audit-logs",
        params={"action": "AUTH_LOGOUT"},
        headers=admin_h,
    ).json()["items"]
    assert any(item["actor_user_id"] == str(admin.id) for item in logout_logs)

    # RBAC: analyst only sees own actor events (never admin's login or system events)
    analyst_logs = client.get("/api/v1/audit-logs", headers=analyst_h).json()
    assert analyst_logs["total"] >= 2
    assert all(item["actor_user_id"] == str(analyst.id) for item in analyst_logs["items"])

    # Ensure raw password never appears in any audit description or metadata
    all_raw = db_session.scalars(select(AuditLog)).all()
    assert all("WrongPassword!999" not in str(row.metadata_json) and "WrongPassword!999" not in row.description for row in all_raw)
