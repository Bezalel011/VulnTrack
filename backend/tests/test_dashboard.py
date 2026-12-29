"""Comprehensive Phase 6 tests: dashboard SQL aggregations, RBAC, ownership, and search."""

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.models.asset import (
    Asset,
    AssetCriticality,
    AssetEnvironment,
    AssetType,
    AuthorizationStatus,
)
from app.models.scan import Scan, ScanAlert, ScanStatus, ScanType
from app.models.user import User, UserRole
from app.models.vulnerability import VulnerabilityCategory
from app.security.password import hash_password
from app.services.vuln_processing import process_scan_alerts

PASSWORD = "StrongPassword!123"


def _make_user(
    db: Session,
    client: TestClient,
    email: str,
    role: UserRole = UserRole.SECURITY_ANALYST,
) -> tuple[User, dict[str, str]]:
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
    tok = client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD}).json()[
        "access_token"
    ]
    return user, {"Authorization": f"Bearer {tok}"}


def _make_asset(
    db: Session,
    owner: User,
    name: str,
    url: str,
    criticality: AssetCriticality = AssetCriticality.HIGH,
) -> Asset:
    asset = Asset(
        name=name,
        target_url=url,
        normalized_host=url.split("://", 1)[1].split(":", 1)[0],
        environment=AssetEnvironment.DEVELOPMENT,
        asset_type=AssetType.WEB_APPLICATION,
        criticality=criticality,
        owner_id=owner.id,
        authorization_status=AuthorizationStatus.AUTHORIZED,
        is_active=True,
    )
    db.add(asset)
    db.commit()
    db.refresh(asset)
    return asset


def _make_scan(
    db: Session,
    asset: Asset,
    owner: User,
    *,
    status: ScanStatus = ScanStatus.COMPLETED,
    scan_type: ScanType = ScanType.PASSIVE,
    created_at: datetime | None = None,
) -> Scan:
    ts = created_at or datetime.now(timezone.utc)
    scan = Scan(
        asset_id=asset.id,
        initiated_by=owner.id,
        scan_type=scan_type,
        status=status,
        progress=100 if status == ScanStatus.COMPLETED else 25,
        target_url_snapshot=asset.target_url,
        started_at=ts,
        completed_at=ts + timedelta(seconds=30) if status == ScanStatus.COMPLETED else None,
        created_at=ts,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    return scan


def _add_alert(
    db: Session,
    scan: Scan,
    *,
    plugin_id: str,
    title: str,
    risk: str,
    url: str,
    confidence: str = "High",
    created_at: datetime | None = None,
) -> None:
    payload = {
        "pluginId": plugin_id,
        "name": title,
        "url": url,
        "method": "GET",
        "risk": risk,
        "confidence": confidence,
        "description": f"{title} description",
        "solution": "Apply fix.",
    }
    alert = ScanAlert(
        scan_id=scan.id,
        plugin_id=plugin_id,
        title=title,
        url=url,
        method="GET",
        risk=risk,
        confidence=confidence,
        description=payload["description"],
        solution=payload["solution"],
        raw_payload=payload,
        created_at=created_at or datetime.now(timezone.utc),
    )
    db.add(alert)
    scan.alerts_count += 1
    db.add(scan)
    db.commit()


def test_dashboard_endpoints_require_authentication(client: TestClient) -> None:
    for path in (
        "/api/v1/dashboard/summary",
        "/api/v1/dashboard/severity-distribution",
        "/api/v1/dashboard/recent-scans",
        "/api/v1/dashboard/recent-vulnerabilities",
        "/api/v1/dashboard/asset-risk",
    ):
        assert client.get(path).status_code == 401


def test_dashboard_empty_database_handling(client: TestClient, db_session: Session) -> None:
    _, analyst_h = _make_user(db_session, client, "dash_empty@example.com")

    summary = client.get("/api/v1/dashboard/summary", headers=analyst_h)
    assert summary.status_code == 200
    body = summary.json()
    assert body["total_assets"] == 0
    assert body["completed_scans"] == 0
    assert body["total_vulnerabilities"] == 0
    assert body["critical_vulnerabilities"] == 0
    assert body["high_vulnerabilities"] == 0
    assert body["medium_vulnerabilities"] == 0
    assert body["low_vulnerabilities"] == 0
    assert body["informational_vulnerabilities"] == 0
    assert body["remediation_available"] is True
    assert body["remediation"]["total_tasks"] == 0
    assert body["remediation"]["completion_percentage"] == 0.0

    dist = client.get("/api/v1/dashboard/severity-distribution", headers=analyst_h).json()
    assert len(dist) == 4
    assert all(item["count"] == 0 for item in dist)

    assert client.get("/api/v1/dashboard/recent-scans", headers=analyst_h).json() == []
    assert client.get("/api/v1/dashboard/recent-vulnerabilities", headers=analyst_h).json() == []
    assert client.get("/api/v1/dashboard/asset-risk", headers=analyst_h).json() == []


def test_dashboard_aggregations_rbac_ownership_and_vuln_search(
    client: TestClient, db_session: Session
) -> None:
    alice, alice_h = _make_user(db_session, client, "dash_alice@example.com")
    bob, bob_h = _make_user(db_session, client, "dash_bob@example.com")
    _, admin_h = _make_user(db_session, client, "dash_admin@example.com", role=UserRole.ADMIN)

    t1 = datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc)
    t2 = datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc)

    alice_asset = _make_asset(
        db_session, alice, "Alice Portal", "http://juice-shop:3000", AssetCriticality.CRITICAL
    )
    alice_empty_asset = _make_asset(
        db_session, alice, "Alice Empty API", "http://webgoat:8080", AssetCriticality.LOW
    )
    bob_asset = _make_asset(
        db_session, bob, "Bob Store", "http://bob-app:3000", AssetCriticality.HIGH
    )

    alice_scan_old = _make_scan(db_session, alice_asset, alice, status=ScanStatus.COMPLETED, created_at=t1)
    _add_alert(
        db_session,
        alice_scan_old,
        plugin_id="40018",
        title="SQL Injection",
        risk="High",
        url="http://juice-shop:3000/rest/search",
        created_at=t1,
    )
    _add_alert(
        db_session,
        alice_scan_old,
        plugin_id="10038",
        title="CSP Header Not Set",
        risk="Medium",
        url="http://juice-shop:3000/",
        created_at=t1,
    )
    _add_alert(
        db_session,
        alice_scan_old,
        plugin_id="10096",
        title="Timestamp Disclosure",
        risk="Low",
        url="http://juice-shop:3000/api",
        created_at=t1,
    )
    _add_alert(
        db_session,
        alice_scan_old,
        plugin_id="10109",
        title="Modern Web Application",
        risk="Informational",
        url="http://juice-shop:3000/",
        created_at=t1,
    )
    process_scan_alerts(db_session, alice_scan_old.id)

    # Non-completed scan should NOT be counted in completed_scans
    _make_scan(
        db_session,
        alice_empty_asset,
        alice,
        status=ScanStatus.FAILED,
        scan_type=ScanType.ACTIVE,
        created_at=t2,
    )

    bob_scan = _make_scan(db_session, bob_asset, bob, status=ScanStatus.COMPLETED, created_at=t2)
    _add_alert(
        db_session,
        bob_scan,
        plugin_id="40012",
        title="Reflected XSS",
        risk="Critical",
        url="http://bob-app:3000/comments",
        created_at=t2,
    )
    process_scan_alerts(db_session, bob_scan.id)

    # --- Alice scope (strictly isolated from Bob) ---
    alice_sum = client.get("/api/v1/dashboard/summary", headers=alice_h).json()
    assert alice_sum["total_assets"] == 2
    assert alice_sum["completed_scans"] == 1
    assert alice_sum["total_vulnerabilities"] == 4
    assert alice_sum["critical_vulnerabilities"] == 0
    assert alice_sum["high_vulnerabilities"] == 1
    assert alice_sum["medium_vulnerabilities"] == 1
    assert alice_sum["low_vulnerabilities"] == 1
    assert alice_sum["informational_vulnerabilities"] == 1

    alice_dist = client.get("/api/v1/dashboard/severity-distribution", headers=alice_h).json()
    assert {d["severity"]: d["count"] for d in alice_dist} == {
        "CRITICAL": 0,
        "HIGH": 1,
        "MEDIUM": 1,
        "LOW": 1,
    }

    alice_scans = client.get("/api/v1/dashboard/recent-scans?limit=5", headers=alice_h).json()
    assert len(alice_scans) == 2
    assert alice_scans[0]["status"] == "FAILED"  # newest first
    assert alice_scans[0]["vulnerabilities_found"] == 0
    assert alice_scans[1]["id"] == str(alice_scan_old.id)
    assert alice_scans[1]["vulnerabilities_found"] == 4

    alice_risk = client.get("/api/v1/dashboard/asset-risk", headers=alice_h).json()
    assert len(alice_risk) == 2
    assert alice_risk[0]["asset_name"] == "Alice Portal"
    assert alice_risk[0]["high_count"] == 1
    assert alice_risk[1]["asset_name"] == "Alice Empty API"
    assert alice_risk[1]["total_vulnerabilities"] == 0
    assert all(row["asset_name"] != "Bob Store" for row in alice_risk)

    # --- Bob scope ---
    bob_sum = client.get("/api/v1/dashboard/summary", headers=bob_h).json()
    assert bob_sum["total_assets"] == 1
    assert bob_sum["completed_scans"] == 1
    assert bob_sum["total_vulnerabilities"] == 1
    assert bob_sum["critical_vulnerabilities"] == 1

    # --- Admin scope (sees Alice + Bob) ---
    admin_sum = client.get("/api/v1/dashboard/summary", headers=admin_h).json()
    assert admin_sum["total_assets"] == 3
    assert admin_sum["completed_scans"] == 2
    assert admin_sum["total_vulnerabilities"] == 5
    assert admin_sum["critical_vulnerabilities"] == 1
    assert admin_sum["high_vulnerabilities"] == 1

    admin_recent_vulns = client.get(
        "/api/v1/dashboard/recent-vulnerabilities?limit=2", headers=admin_h
    ).json()
    assert len(admin_recent_vulns) == 2
    assert admin_recent_vulns[0]["asset_name"] == "Bob Store"

    # --- Invalid limit returns 422 ---
    assert client.get("/api/v1/dashboard/recent-scans?limit=0", headers=admin_h).status_code == 422
    assert client.get("/api/v1/dashboard/asset-risk?limit=100", headers=admin_h).status_code == 422

    # --- Server-side search by asset name, category, and scan_id filter ---
    by_asset = client.get(
        "/api/v1/vulnerabilities", params={"search": "Alice Portal"}, headers=admin_h
    ).json()
    assert by_asset["total"] == 4

    by_category = client.get(
        "/api/v1/vulnerabilities",
        params={"search": VulnerabilityCategory.SQL_INJECTION.value},
        headers=admin_h,
    ).json()
    assert by_category["total"] == 1

    by_scan = client.get(
        "/api/v1/vulnerabilities",
        params={"scan_id": str(bob_scan.id)},
        headers=admin_h,
    ).json()
    assert by_scan["total"] == 1
    assert by_scan["items"][0]["asset"]["name"] == "Bob Store"


def test_asset_risk_uses_stored_priority_for_informational_only_critical_asset(
    client: TestClient, db_session: Session
) -> None:
    """An asset with only INFORMATIONAL findings keeps priority INFO even if score >= 15."""
    owner, owner_h = _make_user(db_session, client, "dash_info_only@example.com")
    crit_asset = _make_asset(
        db_session, owner, "Critical Info App", "http://info-app:3000", AssetCriticality.CRITICAL
    )
    scan = _make_scan(db_session, crit_asset, owner, status=ScanStatus.COMPLETED)
    _add_alert(
        db_session,
        scan,
        plugin_id="10109",
        title="Modern Web Application",
        risk="Informational",
        url="http://info-app:3000/",
    )
    process_scan_alerts(db_session, scan.id)

    risk = client.get("/api/v1/dashboard/asset-risk", headers=owner_h).json()
    assert len(risk) == 1
    assert risk[0]["informational_count"] == 1
    assert risk[0]["highest_priority_score"] == 19  # 4 (INFO) + 15 (CRITICAL asset)
    assert risk[0]["highest_priority"] == "INFO"
    assert risk[0]["overall_risk"] == "INFO"
