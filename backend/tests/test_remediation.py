"""Comprehensive Phase 7 tests: remediation lifecycle, RBAC, history, and rescan verification."""

import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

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
from app.models.remediation import (
    RemediationPriority,
    RemediationStatus,
    RemediationTask,
    RescanVerificationOutcome,
)
from app.models.scan import Scan, ScanAlert, ScanStatus, ScanType
from app.models.user import User, UserRole
from app.security.password import hash_password
from app.services.remediation_service import reconcile_verifications_for_scan
from app.services.vuln_processing import process_scan_alerts

PASSWORD = "StrongPassword!123"


def _make_user(
    db: Session,
    client: TestClient,
    email: str,
    *,
    role: UserRole = UserRole.SECURITY_ANALYST,
    is_active: bool = True,
):
    user = User(
        name=email.split("@")[0].title(),
        email=email,
        password_hash=hash_password(PASSWORD),
        role=role,
        is_active=is_active,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    if not is_active:
        return user, {}
    tok = client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD}).json()[
        "access_token"
    ]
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


def _make_scan_with_alert(
    db: Session,
    asset: Asset,
    owner: User,
    *,
    plugin_id: str = "10038",
    title: str = "CSP Header Not Set",
    risk: str = "Medium",
    url: str = "http://juice-shop:3000/",
    include_alert: bool = True,
    status: ScanStatus = ScanStatus.COMPLETED,
) -> Scan:
    scan = Scan(
        asset_id=asset.id,
        initiated_by=owner.id,
        scan_type=ScanType.PASSIVE,
        status=status,
        progress=100 if status == ScanStatus.COMPLETED else 0,
        target_url_snapshot=asset.target_url,
        alerts_count=1 if include_alert else 0,
        completed_at=datetime.now(timezone.utc) if status == ScanStatus.COMPLETED else None,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    if include_alert:
        payload = {
            "pluginId": plugin_id,
            "name": title,
            "url": url,
            "method": "GET",
            "risk": risk,
            "confidence": "High",
            "description": "Missing CSP header.",
            "solution": "Add CSP header.",
        }
        db.add(
            ScanAlert(
                scan_id=scan.id,
                plugin_id=plugin_id,
                title=title,
                url=url,
                method="GET",
                risk=risk,
                confidence="High",
                raw_payload=payload,
            )
        )
        db.commit()
        if status == ScanStatus.COMPLETED:
            process_scan_alerts(db, scan.id)
    return scan


def test_remediation_endpoints_require_authentication(client: TestClient) -> None:
    fake_id = uuid.uuid4()
    assert client.get("/api/v1/remediation").status_code == 401
    assert client.get("/api/v1/remediation/summary").status_code == 401
    assert client.get("/api/v1/remediation/assignees").status_code == 401
    assert client.post("/api/v1/remediation", json={}).status_code == 401
    assert client.get(f"/api/v1/remediation/{fake_id}").status_code == 401


def test_remediation_lifecycle_assignment_comments_rbac_and_filters(
    client: TestClient, db_session: Session
) -> None:
    owner, owner_h = _make_user(db_session, client, "rem_owner@example.com")
    other, other_h = _make_user(db_session, client, "rem_other@example.com")
    admin, admin_h = _make_user(db_session, client, "rem_admin@example.com", role=UserRole.ADMIN)
    inactive, _ = _make_user(db_session, client, "rem_inactive@example.com", is_active=False)

    asset = _make_asset(db_session, owner)
    scan = _make_scan_with_alert(db_session, asset, owner)
    vuln_id = client.get("/api/v1/vulnerabilities", headers=owner_h).json()["items"][0]["id"]

    # Other user cannot create task for owner's vulnerability
    assert (
        client.post(
            "/api/v1/remediation",
            json={"vulnerability_id": vuln_id, "title": "Unauthorized task"},
            headers=other_h,
        ).status_code
        == 403
    )

    # Inactive assignee rejected
    assert (
        client.post(
            "/api/v1/remediation",
            json={
                "vulnerability_id": vuln_id,
                "title": "Bad assignee",
                "assigned_to_id": str(inactive.id),
            },
            headers=owner_h,
        ).status_code
        == 400
    )

    # Create overdue task assigned to owner
    past_due = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
    create_resp = client.post(
        "/api/v1/remediation",
        json={
            "vulnerability_id": vuln_id,
            "title": "Add CSP header",
            "description": "Configure strict Content-Security-Policy.",
            "priority": "HIGH",
            "due_date": past_due,
            "assigned_to_id": str(owner.id),
        },
        headers=owner_h,
    )
    assert create_resp.status_code == 201
    task = create_resp.json()
    task_id = task["id"]
    assert task["status"] == "OPEN"
    assert task["is_overdue"] is True
    assert task["assigned_to"]["id"] == str(owner.id)

    # Duplicate active task blocked with 409
    dup = client.post(
        "/api/v1/remediation",
        json={"vulnerability_id": vuln_id, "title": "Duplicate task"},
        headers=owner_h,
    )
    assert dup.status_code == 409
    assert dup.json()["error"]["code"] == "ACTIVE_REMEDIATION_EXISTS"

    # Ownership isolation on detail, comments, history, assignment, update, delete
    assert client.get("/api/v1/remediation", headers=other_h).json()["total"] == 0
    assert client.get(f"/api/v1/remediation/{task_id}", headers=other_h).status_code == 403
    assert (
        client.post(f"/api/v1/remediation/{task_id}/comments", json={"comment": "hi"}, headers=other_h).status_code
        == 403
    )
    assert (
        client.patch(f"/api/v1/remediation/{task_id}", json={"status": "IN_PROGRESS"}, headers=other_h).status_code
        == 403
    )

    # Manual RESOLVED transition strictly rejected!
    bad_resolve = client.patch(
        f"/api/v1/remediation/{task_id}",
        json={"status": "RESOLVED"},
        headers=owner_h,
    )
    assert bad_resolve.status_code == 400
    assert bad_resolve.json()["error"]["code"] == "RESOLUTION_REQUIRES_VERIFICATION"

    # Valid transition OPEN -> IN_PROGRESS
    prog = client.patch(
        f"/api/v1/remediation/{task_id}",
        json={"status": "IN_PROGRESS", "change_reason": "PR opened"},
        headers=owner_h,
    )
    assert prog.status_code == 200 and prog.json()["status"] == "IN_PROGRESS"

    # Reassign to admin & verify inactive rejected on reassign
    assert (
        client.post(
            f"/api/v1/remediation/{task_id}/assign",
            json={"assigned_to_id": str(inactive.id)},
            headers=admin_h,
        ).status_code
        == 400
    )
    reassign = client.post(
        f"/api/v1/remediation/{task_id}/assign",
        json={"assigned_to_id": str(admin.id), "reason": "Escalated"},
        headers=owner_h,
    )
    assert reassign.status_code == 200 and reassign.json()["assigned_to"]["id"] == str(admin.id)

    # Add comment & verify safe persistence
    c_resp = client.post(
        f"/api/v1/remediation/{task_id}/comments",
        json={"comment": "<script>alert(1)</script> CSP tested in staging"},
        headers=admin_h,
    )
    assert c_resp.status_code == 201
    comments = client.get(f"/api/v1/remediation/{task_id}/comments", headers=owner_h).json()
    assert len(comments) == 1 and "CSP tested" in comments[0]["comment"]

    # Summary & overdue/search filters
    summary = client.get("/api/v1/remediation/summary", headers=owner_h).json()
    assert summary["total_tasks"] == 1
    assert summary["in_progress_tasks"] == 1
    assert summary["overdue_tasks"] == 1
    assert (
        client.get("/api/v1/remediation", params={"overdue": True, "search": "CSP"}, headers=owner_h).json()["total"]
        == 1
    )

    # ACCEPTED_RISK requires reason
    assert (
        client.patch(
            f"/api/v1/remediation/{task_id}",
            json={"status": "ACCEPTED_RISK"},
            headers=admin_h,
        ).status_code
        == 400
    )
    accepted = client.patch(
        f"/api/v1/remediation/{task_id}",
        json={"status": "ACCEPTED_RISK", "accepted_risk_reason": "Internal lab exception"},
        headers=admin_h,
    )
    assert accepted.status_code == 200 and accepted.json()["status"] == "ACCEPTED_RISK"

    # Reopen ACCEPTED_RISK -> IN_PROGRESS clears accepted_risk_reason
    reopened = client.patch(
        f"/api/v1/remediation/{task_id}",
        json={"status": "IN_PROGRESS", "change_reason": "Exception expired"},
        headers=admin_h,
    )
    assert reopened.status_code == 200 and reopened.json()["accepted_risk_reason"] is None

    # Persisted history captures created, status changes, assignment change
    history_before_noop = client.get(f"/api/v1/remediation/{task_id}/history", headers=admin_h).json()
    assert len(history_before_noop) >= 4

    # No-op reassignment to same user must NOT add duplicate history entry
    noop_assign = client.post(
        f"/api/v1/remediation/{task_id}/assign",
        json={"assigned_to_id": str(admin.id)},
        headers=admin_h,
    )
    assert noop_assign.status_code == 200
    history = client.get(f"/api/v1/remediation/{task_id}/history", headers=admin_h).json()
    assert len(history) == len(history_before_noop)

    # Assignees list excludes inactive user
    assignees = client.get("/api/v1/remediation/assignees", headers=owner_h).json()
    assert all(u["id"] != str(inactive.id) for u in assignees)

    # Dashboard summary reflects real Phase 7 remediation counts
    dash = client.get("/api/v1/dashboard/summary", headers=admin_h).json()
    assert dash["remediation_available"] is True
    assert dash["remediation"]["total_tasks"] == 1
    assert dash["remediation"]["in_progress_tasks"] == 1


def test_rescan_verification_outcomes_and_regression_reopen(
    client: TestClient, db_session: Session
) -> None:
    owner, owner_h = _make_user(db_session, client, "ver_owner@example.com")
    asset = _make_asset(db_session, owner)
    initial_scan = _make_scan_with_alert(db_session, asset, owner)
    vuln_id = client.get("/api/v1/vulnerabilities", headers=owner_h).json()["items"][0]["id"]

    task_id = client.post(
        "/api/v1/remediation",
        json={"vulnerability_id": vuln_id, "title": "Fix CSP", "priority": "HIGH"},
        headers=owner_h,
    ).json()["id"]
    client.patch(f"/api/v1/remediation/{task_id}", json={"status": "IN_PROGRESS"}, headers=owner_h)

    # Helper to queue a mock scan via create_and_queue_scan (reuses Phase 4 orchestration)
    queued_scans = []

    def _mock_queue(db, req, user):
        s = Scan(
            asset_id=req.asset_id,
            initiated_by=user.id,
            scan_type=req.scan_type,
            status=ScanStatus.QUEUED,
            progress=0,
            target_url_snapshot=asset.target_url,
        )
        db.add(s)
        db.commit()
        db.refresh(s)
        queued_scans.append(s)
        return s

    with patch("app.services.remediation_service.create_and_queue_scan", side_effect=_mock_queue):
        # 1. Start verification -> PENDING & duplicate blocked with 409
        v1 = client.post(
            f"/api/v1/remediation/{task_id}/verify",
            json={"scan_type": "PASSIVE"},
            headers=owner_h,
        )
        assert v1.status_code == 202 and v1.json()["outcome"] == "PENDING"
        dup_v = client.post(
            f"/api/v1/remediation/{task_id}/verify",
            json={"scan_type": "PASSIVE"},
            headers=owner_h,
        )
        assert dup_v.status_code == 409
        assert dup_v.json()["error"]["code"] == "VERIFICATION_ALREADY_PENDING"

        # 2. Cancelled scan must NOT resolve task
        s1 = queued_scans[-1]
        s1.status = ScanStatus.CANCELLED
        db_session.commit()
        vers1 = client.get(f"/api/v1/remediation/{task_id}/verification", headers=owner_h).json()
        assert vers1[0]["outcome"] == "CANCELLED"
        assert client.get(f"/api/v1/remediation/{task_id}", headers=owner_h).json()["status"] == "IN_PROGRESS"

        # 3. Failed scan must NOT resolve task
        client.post(f"/api/v1/remediation/{task_id}/verify", json={"scan_type": "PASSIVE"}, headers=owner_h)
        s2 = queued_scans[-1]
        s2.status = ScanStatus.FAILED
        s2.error_message = "ZAP unreachable"
        db_session.commit()
        vers2 = client.get(f"/api/v1/remediation/{task_id}/verification", headers=owner_h).json()
        assert vers2[0]["outcome"] == "SCAN_FAILED"
        assert "ZAP unreachable" in vers2[0]["explanation"]
        assert client.get(f"/api/v1/remediation/{task_id}", headers=owner_h).json()["status"] == "IN_PROGRESS"

        # 4. Completed scan STILL detecting vulnerability -> FAILED, task stays IN_PROGRESS
        client.post(f"/api/v1/remediation/{task_id}/verify", json={"scan_type": "PASSIVE"}, headers=owner_h)
        s3 = queued_scans[-1]
        s3.status = ScanStatus.COMPLETED
        s3.completed_at = datetime.now(timezone.utc)
        db_session.add(
            ScanAlert(
                scan_id=s3.id,
                plugin_id="10038",
                title="CSP Header Not Set",
                url="http://juice-shop:3000/",
                method="GET",
                risk="Medium",
                confidence="High",
                raw_payload={"pluginId": "10038", "name": "CSP Header Not Set", "url": "http://juice-shop:3000/", "method": "GET", "risk": "Medium", "confidence": "High"},
            )
        )
        db_session.commit()
        process_scan_alerts(db_session, s3.id)
        reconcile_verifications_for_scan(db_session, s3.id)
        vers3 = client.get(f"/api/v1/remediation/{task_id}/verification", headers=owner_h).json()
        assert vers3[0]["outcome"] == "FAILED"
        assert client.get(f"/api/v1/remediation/{task_id}", headers=owner_h).json()["status"] == "IN_PROGRESS"

        # 5. Completed scan NOT detecting vulnerability -> PASSED, task marked RESOLVED
        client.post(f"/api/v1/remediation/{task_id}/verify", json={"scan_type": "PASSIVE"}, headers=owner_h)
        s4 = queued_scans[-1]
        s4.status = ScanStatus.COMPLETED
        s4.completed_at = datetime.now(timezone.utc)
        db_session.commit()
        process_scan_alerts(db_session, s4.id)
        reconcile_verifications_for_scan(db_session, s4.id)
        task_after = client.get(f"/api/v1/remediation/{task_id}", headers=owner_h).json()
        assert task_after["status"] == "RESOLVED"
        assert task_after["resolved_at"] is not None
        assert task_after["latest_verification_outcome"] == "PASSED"

    # 6. Regression detection: future completed scan re-detecting same finding reopens task to IN_PROGRESS!
    s5 = _make_scan_with_alert(db_session, asset, owner, include_alert=True)
    reconcile_verifications_for_scan(db_session, s5.id)
    reopened = client.get(f"/api/v1/remediation/{task_id}", headers=owner_h).json()
    assert reopened["status"] == "IN_PROGRESS"
    assert reopened["resolved_at"] is None
    assert reopened["latest_verification_outcome"] == "FAILED"

    # Soft-delete (archive) preserves underlying vulnerability and historical records
    assert client.delete(f"/api/v1/remediation/{task_id}", headers=owner_h).status_code == 204
    assert client.get(f"/api/v1/vulnerabilities/{vuln_id}", headers=owner_h).status_code == 200
    assert client.get("/api/v1/remediation", headers=owner_h).json()["total"] == 0
    assert client.get("/api/v1/remediation/summary", headers=owner_h).json()["total_tasks"] == 0
    archived_detail = client.get(f"/api/v1/remediation/{task_id}", headers=owner_h)
    assert archived_detail.status_code == 200
    assert archived_detail.json()["is_archived"] is True
    assert archived_detail.json()["deleted_at"] is not None
    assert len(archived_detail.json()["verifications"]) == 4


def test_remediation_soft_delete_retention_guards_and_idempotency(
    client: TestClient, db_session: Session
) -> None:
    from app.models.remediation import (
        RemediationComment,
        RemediationHistory,
        RemediationVerification,
    )

    owner, owner_h = _make_user(db_session, client, "soft_owner@example.com")
    other, other_h = _make_user(db_session, client, "soft_other@example.com")
    admin, admin_h = _make_user(db_session, client, "soft_admin@example.com", role=UserRole.ADMIN)

    asset = _make_asset(db_session, owner)
    _make_scan_with_alert(db_session, asset, owner)
    vuln_id = client.get("/api/v1/vulnerabilities", headers=owner_h).json()["items"][0]["id"]

    task_id = client.post(
        "/api/v1/remediation",
        json={"vulnerability_id": vuln_id, "title": "Archive retention test", "priority": "HIGH"},
        headers=owner_h,
    ).json()["id"]
    task_uuid = uuid.UUID(task_id)

    # Add comment and verification record before archiving
    assert (
        client.post(
            f"/api/v1/remediation/{task_id}/comments",
            json={"comment": "Preserved historical note"},
            headers=owner_h,
        ).status_code
        == 201
    )
    ver_row = RemediationVerification(
        remediation_task_id=task_uuid,
        initiated_by_id=owner.id,
        outcome=RescanVerificationOutcome.CANCELLED,
        explanation="Cancelled before archive.",
    )
    db_session.add(ver_row)
    db_session.commit()

    # Unauthorized user cannot archive
    assert client.delete(f"/api/v1/remediation/{task_id}", headers=other_h).status_code == 403
    assert db_session.get(RemediationTask, task_uuid).deleted_at is None

    # Archive via DELETE (204)
    assert client.delete(f"/api/v1/remediation/{task_id}", headers=owner_h).status_code == 204
    task_db = db_session.get(RemediationTask, task_uuid)
    assert task_db is not None and task_db.deleted_at is not None
    first_deleted_at = task_db.deleted_at

    # Repeated DELETE is idempotent and does not alter deleted_at or duplicate ARCHIVED history
    assert client.delete(f"/api/v1/remediation/{task_id}", headers=owner_h).status_code == 204
    db_session.refresh(task_db)
    assert task_db.deleted_at == first_deleted_at

    comments_in_db = db_session.scalars(
        select(RemediationComment).where(RemediationComment.remediation_task_id == task_uuid)
    ).all()
    history_in_db = db_session.scalars(
        select(RemediationHistory).where(RemediationHistory.remediation_task_id == task_uuid)
    ).all()
    verifications_in_db = db_session.scalars(
        select(RemediationVerification).where(RemediationVerification.remediation_task_id == task_uuid)
    ).all()
    assert len(comments_in_db) == 1
    assert len(verifications_in_db) == 1
    assert len([h for h in history_in_db if h.event_type == "ARCHIVED"]) == 1

    # Excluded from normal lists, active summary counts, and dashboard summary
    assert client.get("/api/v1/remediation", headers=owner_h).json()["total"] == 0
    assert client.get("/api/v1/remediation/summary", headers=owner_h).json()["total_tasks"] == 0
    assert client.get("/api/v1/dashboard/summary", headers=admin_h).json()["remediation"]["total_tasks"] == 0

    # Authorized historical access preserved (unauthorized still 403)
    assert client.get(f"/api/v1/remediation/{task_id}", headers=owner_h).status_code == 200
    assert client.get(f"/api/v1/remediation/{task_id}", headers=admin_h).status_code == 200
    assert client.get(f"/api/v1/remediation/{task_id}/comments", headers=owner_h).status_code == 200
    assert client.get(f"/api/v1/remediation/{task_id}/history", headers=owner_h).status_code == 200
    assert client.get(f"/api/v1/remediation/{task_id}/verification", headers=owner_h).status_code == 200
    assert client.get(f"/api/v1/remediation/{task_id}", headers=other_h).status_code == 403

    # Mutations strictly blocked on archived task (409 TASK_ARCHIVED)
    for resp in (
        client.patch(f"/api/v1/remediation/{task_id}", json={"title": "Edited"}, headers=owner_h),
        client.patch(f"/api/v1/remediation/{task_id}", json={"status": "IN_PROGRESS"}, headers=owner_h),
        client.patch(f"/api/v1/remediation/{task_id}", json={"manual_fix_recorded": True}, headers=owner_h),
        client.post(f"/api/v1/remediation/{task_id}/assign", json={"assigned_to_id": str(admin.id)}, headers=owner_h),
        client.post(f"/api/v1/remediation/{task_id}/comments", json={"comment": "Blocked"}, headers=owner_h),
        client.post(f"/api/v1/remediation/{task_id}/verify", json={"scan_type": "PASSIVE"}, headers=owner_h),
    ):
        assert resp.status_code == 409
        assert resp.json()["error"]["code"] == "TASK_ARCHIVED"

    # Underlying vulnerability preserved and allows creating a new active task
    assert client.get(f"/api/v1/vulnerabilities/{vuln_id}", headers=owner_h).status_code == 200
    new_task = client.post(
        "/api/v1/remediation",
        json={"vulnerability_id": vuln_id, "title": "Replacement task"},
        headers=owner_h,
    )
    assert new_task.status_code == 201


def test_manual_fix_pending_verification_and_inconclusive_coverage_guards(
    client: TestClient, db_session: Session
) -> None:
    owner, owner_h = _make_user(db_session, client, "cov_owner@example.com")
    asset = _make_asset(db_session, owner)

    # Create an ACTIVE-only finding on a deep endpoint
    active_scan = Scan(
        asset_id=asset.id,
        initiated_by=owner.id,
        scan_type=ScanType.ACTIVE,
        status=ScanStatus.COMPLETED,
        progress=100,
        target_url_snapshot=asset.target_url,
        alerts_count=1,
        completed_at=datetime.now(timezone.utc),
    )
    db_session.add(active_scan)
    db_session.commit()
    db_session.refresh(active_scan)
    db_session.add(
        ScanAlert(
            scan_id=active_scan.id,
            plugin_id="10038",
            title="CSP Header Not Set",
            url="http://juice-shop:3000/deep/asset/main.js",
            method="GET",
            risk="Medium",
            confidence="High",
            raw_payload={
                "pluginId": "10038",
                "name": "CSP Header Not Set",
                "url": "http://juice-shop:3000/deep/asset/main.js",
                "method": "GET",
                "risk": "Medium",
                "confidence": "High",
            },
        )
    )
    db_session.commit()
    process_scan_alerts(db_session, active_scan.id)
    vuln_id = client.get("/api/v1/vulnerabilities", headers=owner_h).json()["items"][0]["id"]

    task_id = client.post(
        "/api/v1/remediation",
        json={"vulnerability_id": vuln_id, "title": "Fix deep CSP"},
        headers=owner_h,
    ).json()["id"]

    # 1. Manual fix reported -> keeps task IN_PROGRESS (NEVER RESOLVED), logs MANUAL_FIX_RECORDED
    manual_resp = client.patch(
        f"/api/v1/remediation/{task_id}",
        json={"manual_fix_recorded": True, "manual_fix_note": "Added CSP middleware in PR #42"},
        headers=owner_h,
    )
    assert manual_resp.status_code == 200
    body = manual_resp.json()
    assert body["status"] == "IN_PROGRESS"
    assert body["resolved_at"] is None
    assert body["manual_fix_recorded_at"] is not None
    assert "PR #42" in body["manual_fix_note"]
    assert any(h["event_type"] == "MANUAL_FIX_RECORDED" for h in body["history"])

    queued = []

    def _mock_queue(db, req, user):
        s = Scan(
            asset_id=req.asset_id,
            initiated_by=user.id,
            scan_type=req.scan_type,
            status=ScanStatus.QUEUED,
            progress=0,
            target_url_snapshot=asset.target_url,
        )
        db.add(s)
        db.commit()
        db.refresh(s)
        queued.append(s)
        return s

    with patch("app.services.remediation_service.create_and_queue_scan", side_effect=_mock_queue):
        # 2. PASSIVE rescan on ACTIVE-only finding -> INCONCLUSIVE (NOT RESOLVED)
        client.post(f"/api/v1/remediation/{task_id}/verify", json={"scan_type": "PASSIVE"}, headers=owner_h)
        s_passive = queued[-1]
        s_passive.status = ScanStatus.COMPLETED
        s_passive.completed_at = datetime.now(timezone.utc)
        db_session.commit()
        reconcile_verifications_for_scan(db_session, s_passive.id)
        vers = client.get(f"/api/v1/remediation/{task_id}/verification", headers=owner_h).json()
        assert vers[0]["outcome"] == "INCONCLUSIVE"
        assert "ACTIVE" in vers[0]["explanation"]
        assert client.get(f"/api/v1/remediation/{task_id}", headers=owner_h).json()["status"] == "IN_PROGRESS"

        # 3. ACTIVE rescan where worker failed to access deep endpoint -> INCONCLUSIVE
        client.post(f"/api/v1/remediation/{task_id}/verify", json={"scan_type": "ACTIVE"}, headers=owner_h)
        s_unreach = queued[-1]
        s_unreach.status = ScanStatus.COMPLETED
        s_unreach.completed_at = datetime.now(timezone.utc)
        db_session.commit()
        reconcile_verifications_for_scan(
            db_session,
            s_unreach.id,
            endpoint_results={
                "http://juice-shop:3000/deep/asset/main.js": {
                    "status": "failed",
                    "detail": "OWASP ZAP returned HTTP 500",
                }
            },
        )
        vers = client.get(f"/api/v1/remediation/{task_id}/verification", headers=owner_h).json()
        assert vers[0]["outcome"] == "INCONCLUSIVE"
        assert "HTTP 500" in vers[0]["explanation"]
        assert client.get(f"/api/v1/remediation/{task_id}", headers=owner_h).json()["status"] == "IN_PROGRESS"

        # 4. Fallback coverage check (no worker endpoint_results): alerts on OTHER endpoints only -> INCONCLUSIVE
        client.post(f"/api/v1/remediation/{task_id}/verify", json={"scan_type": "ACTIVE"}, headers=owner_h)
        s_other = queued[-1]
        s_other.status = ScanStatus.COMPLETED
        s_other.alerts_count = 1
        s_other.completed_at = datetime.now(timezone.utc)
        db_session.add(
            ScanAlert(
                scan_id=s_other.id,
                plugin_id="10109",
                title="Modern Web Application",
                url="http://juice-shop:3000/",
                method="GET",
                risk="Informational",
                raw_payload={"pluginId": "10109", "url": "http://juice-shop:3000/"},
            )
        )
        db_session.commit()
        reconcile_verifications_for_scan(db_session, s_other.id)
        vers = client.get(f"/api/v1/remediation/{task_id}/verification", headers=owner_h).json()
        assert vers[0]["outcome"] == "INCONCLUSIVE"
        assert "other endpoints" in vers[0]["explanation"]
        assert client.get(f"/api/v1/remediation/{task_id}", headers=owner_h).json()["status"] == "IN_PROGRESS"

        # 5. ACTIVE rescan where worker CONFIRMED accessing exact endpoint & finding absent -> PASSED / RESOLVED
        client.post(f"/api/v1/remediation/{task_id}/verify", json={"scan_type": "ACTIVE"}, headers=owner_h)
        s_pass = queued[-1]
        s_pass.status = ScanStatus.COMPLETED
        s_pass.completed_at = datetime.now(timezone.utc)
        db_session.commit()
        reconcile_verifications_for_scan(
            db_session,
            s_pass.id,
            endpoint_results={
                "http://juice-shop:3000/deep/asset/main.js": {
                    "status": "accessed",
                    "detail": "requested via OWASP ZAP",
                }
            },
        )
        vers = client.get(f"/api/v1/remediation/{task_id}/verification", headers=owner_h).json()
        assert vers[0]["outcome"] == "PASSED"
        final_task = client.get(f"/api/v1/remediation/{task_id}", headers=owner_h).json()
        assert final_task["status"] == "RESOLVED"
        assert final_task["resolved_at"] is not None
