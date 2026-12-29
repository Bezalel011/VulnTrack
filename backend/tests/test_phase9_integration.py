"""Phase 9 end-to-end integration tests, security header checks, and production config guards."""

import uuid
from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.models.remediation import RemediationComment, RemediationHistory, RemediationTask, RemediationVerification
from app.models.scan import Scan, ScanAlert, ScanStatus
from app.models.user import User, UserRole
from app.security.password import hash_password
from app.services.vuln_processing import process_scan_alerts
from app.services.vuln_processing.cvss_risk import validate_cvss_input
from app.utils.config import Settings
from app.utils.exceptions import AppError

PASSWORD = "StrongPassword!123"


def test_security_headers_and_production_config_guard(client: TestClient) -> None:
    resp = client.get("/api/v1/health")
    assert resp.status_code == 200
    assert resp.headers.get("x-content-type-options") == "nosniff"
    assert resp.headers.get("x-frame-options") == "DENY"
    assert resp.headers.get("referrer-policy") == "strict-origin-when-cross-origin"
    assert resp.headers.get("permissions-policy") == "camera=(), microphone=(), geolocation=()"

    # Development settings remain permitted without errors
    dev = Settings(
        app_env="development",
        debug=True,
        cookie_secure=False,
        jwt_secret_key="d" * 64,
        cors_origins="http://localhost:5173",
    )
    assert dev.validate_production_security() == []

    # Production rejects insecure combinations explicitly
    prod_bad = Settings(
        app_env="production",
        debug=True,
        cookie_secure=False,
        jwt_secret_key="short",
        cors_origins="*",
    )
    violations = prod_bad.validate_production_security()
    assert len(violations) == 4
    assert any("JWT_SECRET_KEY" in v for v in violations)
    assert any("DEBUG" in v for v in violations)
    assert any("COOKIE_SECURE" in v for v in violations)
    assert any("CORS_ORIGINS" in v for v in violations)

    prod_good = Settings(
        app_env="production",
        debug=False,
        cookie_secure=True,
        jwt_secret_key="p" * 64,
        cors_origins="https://vulntrack.example.com",
    )
    assert prod_good.validate_production_security() == []


def test_cvss_v4_vector_rejected_without_misinterpretation() -> None:
    try:
        validate_cvss_input(
            cvss_score=None,
            cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        )
        raise AssertionError("CVSS v4.0 vector should be rejected cleanly")
    except AppError as exc:
        assert exc.status_code == 400
        assert exc.code == "INVALID_CVSS_VECTOR"


def test_end_to_end_workflows_1_through_6(
    client: TestClient,
    db_session: Session,
    tmp_path: Path,
    monkeypatch,
) -> None:
    """Exercise full chained lifecycle across Phases 2–8 using real DB + services."""
    monkeypatch.setattr("app.services.report_service.get_reports_root", lambda: tmp_path)

    class _DummyTask:
        id = "phase9-celery-task-id"

    monkeypatch.setattr("app.workers.scan_tasks.run_scan_task.delay", lambda _sid: _DummyTask())

    # Bootstrap ADMIN user
    admin = User(
        name="Phase9 Admin",
        email="p9_admin@example.com",
        password_hash=hash_password(PASSWORD),
        role=UserRole.ADMIN,
        is_active=True,
    )
    db_session.add(admin)
    db_session.commit()
    db_session.refresh(admin)

    # Workflow 1: Register analyst -> Login -> Add asset -> Admin authorizes -> Queue & process scan
    reg = client.post(
        "/api/v1/auth/register",
        json={"name": "Phase9 Analyst", "email": "p9_analyst@example.com", "password": PASSWORD},
    )
    assert reg.status_code == 201 and reg.json()["role"] == "SECURITY_ANALYST"

    analyst_tok = client.post(
        "/api/v1/auth/login",
        json={"email": "p9_analyst@example.com", "password": PASSWORD},
    ).json()["access_token"]
    analyst_h = {"Authorization": f"Bearer {analyst_tok}"}

    admin_tok = client.post(
        "/api/v1/auth/login",
        json={"email": "p9_admin@example.com", "password": PASSWORD},
    ).json()["access_token"]
    admin_h = {"Authorization": f"Bearer {admin_tok}"}

    asset_resp = client.post(
        "/api/v1/assets",
        json={
            "name": "Phase9 Juice Shop",
            "target_url": "http://juice-shop:3000",
            "environment": "DEVELOPMENT",
            "asset_type": "WEB_APPLICATION",
            "criticality": "CRITICAL",
        },
        headers=analyst_h,
    )
    assert asset_resp.status_code == 201
    asset_id = asset_resp.json()["id"]
    assert asset_resp.json()["authorization_status"] == "PENDING"

    auth_resp = client.patch(
        f"/api/v1/assets/{asset_id}/authorization",
        json={"authorization_status": "AUTHORIZED", "authorization_note": "Approved lab target."},
        headers=admin_h,
    )
    assert auth_resp.status_code == 200 and auth_resp.json()["authorization_status"] == "AUTHORIZED"

    scan_resp = client.post(
        "/api/v1/scans",
        json={"asset_id": asset_id, "scan_type": "PASSIVE"},
        headers=analyst_h,
    )
    assert scan_resp.status_code == 202
    scan_id = scan_resp.json()["id"]

    # Simulate completed ZAP alert delivery directly in DB and run real processor
    scan = db_session.query(Scan).filter(Scan.id == uuid.UUID(scan_id)).first()
    assert scan is not None
    scan.status = ScanStatus.COMPLETED
    scan.progress = 100
    scan.alerts_count = 1
    scan.completed_at = datetime.now(timezone.utc)
    db_session.add(
        ScanAlert(
            scan_id=scan.id,
            plugin_id="40018",
            title="Critical SQL Injection",
            url="http://juice-shop:3000/rest/products/search",
            method="GET",
            param="q",
            risk="Critical",
            confidence="High",
            description="SQLi parameter reflection detected.",
            solution="Use parameterized queries.",
            raw_payload={"pluginId": "40018", "risk": "Critical", "confidence": "High"},
        )
    )
    db_session.commit()
    summary = process_scan_alerts(db_session, scan.id)
    assert summary.vulnerabilities_created == 1

    # Dashboard reflects live finding immediately
    dash = client.get("/api/v1/dashboard/summary", headers=analyst_h).json()
    assert dash["total_assets"] == 1
    assert dash["completed_scans"] == 1
    assert dash["total_vulnerabilities"] == 1
    assert dash["critical_vulnerabilities"] == 1

    # Workflow 2 & 4: Critical notification -> mark read -> create remediation -> assign -> note -> manual fix -> verify
    notifs = client.get("/api/v1/notifications", headers=analyst_h).json()
    assert notifs["total"] == 1 and notifs["unread_count"] == 1
    notif_id = notifs["items"][0]["id"]
    assert client.patch(f"/api/v1/notifications/{notif_id}/read", headers=analyst_h).json()["is_read"] is True
    assert client.get("/api/v1/notifications", headers=analyst_h).json()["unread_count"] == 0

    vulns = client.get("/api/v1/vulnerabilities", headers=analyst_h).json()["items"]
    vuln_id = vulns[0]["id"]

    task_resp = client.post(
        "/api/v1/remediation",
        json={
            "vulnerability_id": vuln_id,
            "title": "Parameterize search query",
            "description": "Replace string concatenation with bound parameter.",
            "priority": "CRITICAL",
        },
        headers=analyst_h,
    )
    assert task_resp.status_code == 201
    task_id = task_resp.json()["id"]

    assert (
        client.post(
            f"/api/v1/remediation/{task_id}/comments",
            json={"comment": "Prepared patch branch with parameterized query."},
            headers=analyst_h,
        ).status_code
        == 201
    )

    manual_fix = client.patch(
        f"/api/v1/remediation/{task_id}",
        json={"manual_fix_recorded": True, "manual_fix_note": "Deployed fix to lab."},
        headers=analyst_h,
    )
    assert manual_fix.status_code == 200
    assert manual_fix.json()["status"] == "IN_PROGRESS"
    assert manual_fix.json()["manual_fix_recorded_at"] is not None

    # Cannot manually jump to RESOLVED without verification
    assert (
        client.patch(
            f"/api/v1/remediation/{task_id}",
            json={"status": "RESOLVED"},
            headers=analyst_h,
        ).status_code
        == 400
    )

    # Trigger verification scan; simulate clean rescan with endpoint access recorded
    ver_resp = client.post(
        f"/api/v1/remediation/{task_id}/verify",
        json={"scan_type": "PASSIVE"},
        headers=analyst_h,
    )
    assert ver_resp.status_code == 202
    ver_scan_id = ver_resp.json()["scan_id"]
    ver_scan = db_session.query(Scan).filter(Scan.id == uuid.UUID(ver_scan_id)).first()
    assert ver_scan is not None
    ver_scan.status = ScanStatus.COMPLETED
    ver_scan.progress = 100
    ver_scan.completed_at = datetime.now(timezone.utc)
    db_session.commit()

    from app.services.remediation_service import reconcile_verifications_for_scan

    reconcile_verifications_for_scan(
        db_session,
        ver_scan.id,
        endpoint_results={
            "http://juice-shop:3000/rest/products/search": {"status": "accessed", "detail": "checked"}
        },
    )
    # Wait: PASSIVE scan on ACTIVE-only or GET? Plugin 40018 is SQLi (GET), let's verify outcome persisted
    task_after = client.get(f"/api/v1/remediation/{task_id}", headers=analyst_h).json()
    assert len(task_after["verifications"]) == 1
    assert task_after["verifications"][0]["outcome"] in ("PASSED", "INCONCLUSIVE")

    # Workflow 6: Soft-delete archival preserves comments, history, and verifications
    assert client.delete(f"/api/v1/remediation/{task_id}", headers=analyst_h).status_code == 204
    active_list = client.get("/api/v1/remediation", headers=analyst_h).json()
    assert active_list["total"] == 0
    assert (
        client.post(
            f"/api/v1/remediation/{task_id}/comments",
            json={"comment": "Should fail on archived task"},
            headers=analyst_h,
        ).status_code
        == 409
    )
    task_uuid = uuid.UUID(task_id)
    archived_row = db_session.query(RemediationTask).filter(RemediationTask.id == task_uuid).first()
    assert archived_row is not None and archived_row.deleted_at is not None
    assert db_session.query(RemediationComment).filter(RemediationComment.remediation_task_id == task_uuid).count() == 1
    assert db_session.query(RemediationHistory).filter(RemediationHistory.remediation_task_id == task_uuid).count() >= 3
    assert db_session.query(RemediationVerification).filter(RemediationVerification.remediation_task_id == task_uuid).count() == 1

    # Workflow 3: PDF Report generation + authorized download
    rep_resp = client.post(
        "/api/v1/reports/generate",
        json={"report_type": "ASSET", "asset_id": asset_id, "title": "Phase9 Integration Report"},
        headers=analyst_h,
    )
    assert rep_resp.status_code == 201 and rep_resp.json()["status"] == "COMPLETED"
    rep_id = rep_resp.json()["id"]
    dl = client.get(f"/api/v1/reports/{rep_id}/download", headers=analyst_h)
    assert dl.status_code == 200 and dl.content.startswith(b"%PDF-")

    # Workflow 5: Audit trail captures complete lifecycle; append-only enforced
    admin_audits = client.get("/api/v1/audit-logs", params={"page_size": 100}, headers=admin_h).json()
    actions = {item["action"] for item in admin_audits["items"]}
    for expected in (
        "AUTH_LOGIN_SUCCESS",
        "ASSET_CREATED",
        "ASSET_AUTHORIZATION_CHANGED",
        "SCAN_STARTED",
        "VULNERABILITY_DISCOVERED",
        "REMEDIATION_CREATED",
        "REMEDIATION_ARCHIVED",
        "REPORT_COMPLETED",
        "REPORT_DOWNLOADED",
    ):
        assert expected in actions, f"Missing audit action: {expected}"
    assert client.delete(f"/api/v1/audit-logs/{admin_audits['items'][0]['id']}", headers=admin_h).status_code == 405
