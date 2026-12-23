"""Comprehensive Phase 4 tests: ZAP client, Scan API, auth/RBAC, worker lifecycle, alerts."""

import uuid
from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.integrations.zap_client import (
    ZapApiError,
    ZapClient,
    ZapConnectionError,
    ZapTimeoutError,
)
from app.models.asset import (
    Asset,
    AssetCriticality,
    AssetEnvironment,
    AssetType,
    AuthorizationStatus,
)
from app.models.scan import Scan, ScanAlert, ScanStatus, ScanType
from app.models.user import User, UserRole
from app.security import target_validator
from app.security.password import hash_password
from app.services import scan_service
from app.utils.config import Settings
from app.workers import scan_tasks

PASSWORD = "StrongPassword!123"


def _setup_dev_allowlist(monkeypatch, targets: str = "http://juice-shop:3000,http://webgoat:8080") -> Settings:
    cfg = Settings(
        jwt_secret_key="x" * 64,
        app_env="development",
        allow_scan_targets=targets,
        zap_base_url="http://127.0.0.1:8090",
        zap_api_key="test-zap-key",
        scan_poll_interval_seconds=0.01,
        scan_timeout_seconds=10,
    )
    monkeypatch.setattr(scan_service, "get_settings", lambda: cfg)
    monkeypatch.setattr(scan_tasks, "get_settings", lambda: cfg)
    monkeypatch.setattr(target_validator, "get_settings", lambda: cfg)
    return cfg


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
    token = client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD}).json()["access_token"]
    return user, {"Authorization": f"Bearer {token}"}


def _make_asset(
    db: Session,
    owner: User,
    *,
    name: str = "Juice Shop Lab",
    target_url: str = "http://juice-shop:3000",
    auth: AuthorizationStatus = AuthorizationStatus.AUTHORIZED,
    is_active: bool = True,
) -> Asset:
    asset = Asset(
        name=name,
        target_url=target_url,
        normalized_host=target_url.split("://", 1)[1].split(":", 1)[0],
        environment=AssetEnvironment.DEVELOPMENT,
        asset_type=AssetType.WEB_APPLICATION,
        criticality=AssetCriticality.HIGH,
        owner_id=owner.id,
        authorization_status=auth,
        is_active=is_active,
    )
    db.add(asset)
    db.commit()
    db.refresh(asset)
    return asset


class FakeZapClient:
    """In-memory mock replacing ZapClient for deterministic worker & API tests."""

    def __init__(self, *, alerts=None, fail_on=None, hang_spider=False):
        self.alerts = alerts if alerts is not None else [
            {
                "pluginId": "10020",
                "alertRef": "10020-1",
                "name": "Missing Anti-clickjacking Header",
                "url": "http://juice-shop:3000/",
                "method": "GET",
                "param": "X-Frame-Options",
                "risk": "Medium",
                "confidence": "Medium",
                "cweid": "1021",
                "wascid": "15",
                "description": "The response does not protect against clickjacking.",
                "evidence": "",
                "solution": "Set X-Frame-Options or CSP frame-ancestors.",
                "reference": "https://owasp.org/www-community/attacks/Clickjacking",
            }
        ]
        self.fail_on = fail_on
        self.hang_spider = hang_spider
        self.stopped_spiders: list[str] = []
        self.stopped_ascans: list[str] = []
        self.removed_contexts: list[str] = []
        self.active_scan_started = False
        self._spider_polls = 0
        self._ascan_polls = 0

    def check_health(self):
        if self.fail_on == "health":
            return {"status": "disconnected", "version": None, "latency_ms": 1.0, "error": "ZAP down"}
        return {"status": "connected", "version": "2.15.0", "latency_ms": 2.1, "error": None}

    def create_scoped_context(self, name, origin):
        if self.fail_on == "connect":
            raise ZapConnectionError("Unable to connect to OWASP ZAP daemon.")
        if self.fail_on == "timeout":
            raise ZapTimeoutError("OWASP ZAP API request timed out.")
        return "1"

    def remove_context(self, name):
        self.removed_contexts.append(name)

    def configure_safe_limits(self, **kwargs):
        return None

    def access_url(self, target_url):
        return None

    def start_spider(self, target_url, *, context_name, max_children=10):
        return "sp-1"

    def get_spider_status(self, spider_id):
        if self.hang_spider:
            return 25
        self._spider_polls += 1
        return 100 if self._spider_polls >= 2 else 50

    def stop_spider(self, spider_id):
        self.stopped_spiders.append(spider_id)

    def get_passive_records_to_scan(self):
        return 0

    def start_active_scan(self, target_url, *, context_id):
        self.active_scan_started = True
        return "as-1"

    def get_active_scan_status(self, ascan_id):
        self._ascan_polls += 1
        return 100 if self._ascan_polls >= 2 else 50

    def stop_active_scan(self, ascan_id):
        self.stopped_ascans.append(ascan_id)

    def get_alerts(self, base_url):
        return self.alerts


def test_zap_client_health_and_errors(monkeypatch) -> None:
    def ok_get(self, url, params=None, headers=None):
        assert headers["X-ZAP-API-Key"] == "secret-key"
        return httpx.Response(200, json={"version": "2.15.0"})

    monkeypatch.setattr(httpx.Client, "get", ok_get)
    client = ZapClient(base_url="http://127.0.0.1:8090", api_key="secret-key")
    health = client.check_health()
    assert health["status"] == "connected"
    assert health["version"] == "2.15.0"

    def forbidden_get(self, url, params=None, headers=None):
        return httpx.Response(403, json={"message": "bad key"})

    monkeypatch.setattr(httpx.Client, "get", forbidden_get)
    with pytest.raises(ZapApiError, match="API key"):
        client._request("/JSON/core/view/version/")

    def timeout_get(self, url, params=None, headers=None):
        raise httpx.TimeoutException("timed out")

    monkeypatch.setattr(httpx.Client, "get", timeout_get)
    with pytest.raises(ZapTimeoutError):
        client._request("/JSON/core/view/version/")

    def conn_err_get(self, url, params=None, headers=None):
        raise httpx.ConnectError("refused")

    monkeypatch.setattr(httpx.Client, "get", conn_err_get)
    with pytest.raises(ZapConnectionError):
        client._request("/JSON/core/view/version/")


def test_scan_routes_require_authentication(client: TestClient) -> None:
    fake_id = uuid.uuid4()
    assert client.get("/api/v1/scans/health").status_code == 401
    assert client.post("/api/v1/scans", json={"asset_id": str(fake_id), "scan_type": "PASSIVE"}).status_code == 401
    assert client.get("/api/v1/scans").status_code == 401
    assert client.get(f"/api/v1/scans/{fake_id}").status_code == 401
    assert client.get(f"/api/v1/scans/{fake_id}/status").status_code == 401
    assert client.post(f"/api/v1/scans/{fake_id}/cancel").status_code == 401


def test_scan_creation_authorization_validation_and_duplicate_prevention(
    client: TestClient, db_session: Session, monkeypatch
) -> None:
    _setup_dev_allowlist(monkeypatch)
    fake_zap = FakeZapClient()
    monkeypatch.setattr("app.routes.scans.ZapClient", lambda: fake_zap)
    monkeypatch.setattr(scan_service, "ZapClient", lambda: fake_zap)
    monkeypatch.setattr(
        scan_service.run_scan_task,
        "delay",
        lambda scan_id: SimpleNamespace(id=f"celery-{scan_id[:8]}"),
    )

    owner, owner_headers = _make_user(db_session, client, "scan_owner@example.com")
    other, other_headers = _make_user(db_session, client, "scan_other@example.com")

    # ZAP health check
    h_resp = client.get("/api/v1/scans/health", headers=owner_headers)
    assert h_resp.status_code == 200
    assert h_resp.json()["version"] == "2.15.0"

    # Invalid scan type -> 422
    auth_asset = _make_asset(db_session, owner)
    assert (
        client.post(
            "/api/v1/scans",
            json={"asset_id": str(auth_asset.id), "scan_type": "NUCLEAR"},
            headers=owner_headers,
        ).status_code
        == 422
    )

    # Inactive asset -> 400
    inactive_asset = _make_asset(db_session, owner, name="Inactive", target_url="http://webgoat:8080", is_active=False)
    assert (
        client.post(
            "/api/v1/scans",
            json={"asset_id": str(inactive_asset.id), "scan_type": "PASSIVE"},
            headers=owner_headers,
        ).status_code
        == 400
    )

    # Unauthorized (PENDING) asset -> 403
    pending_asset = _make_asset(
        db_session, owner, name="Pending", target_url="https://public.example.org", auth=AuthorizationStatus.PENDING
    )
    assert (
        client.post(
            "/api/v1/scans",
            json={"asset_id": str(pending_asset.id), "scan_type": "PASSIVE"},
            headers=owner_headers,
        ).status_code
        == 403
    )

    # Other user cannot scan owner's asset -> 403
    assert (
        client.post(
            "/api/v1/scans",
            json={"asset_id": str(auth_asset.id), "scan_type": "PASSIVE"},
            headers=other_headers,
        ).status_code
        == 403
    )

    # Queue valid PASSIVE scan -> 202 Accepted
    create_resp = client.post(
        "/api/v1/scans",
        json={"asset_id": str(auth_asset.id), "scan_type": "PASSIVE"},
        headers=owner_headers,
    )
    assert create_resp.status_code == 202
    created = create_resp.json()
    scan_id = created["id"]
    assert created["status"] == "QUEUED"
    assert created["progress"] == 0
    assert created["celery_task_id"].startswith("celery-")

    # Duplicate concurrent scan on same asset -> 409 Conflict
    dup = client.post(
        "/api/v1/scans",
        json={"asset_id": str(auth_asset.id), "scan_type": "PASSIVE"},
        headers=owner_headers,
    )
    assert dup.status_code == 409
    assert dup.json()["error"]["code"] == "CONCURRENT_SCAN_EXISTS"

    # Other user cannot access scan -> 403
    assert client.get(f"/api/v1/scans/{scan_id}", headers=other_headers).status_code == 403
    assert client.get(f"/api/v1/scans/{scan_id}/status", headers=other_headers).status_code == 403
    assert client.post(f"/api/v1/scans/{scan_id}/cancel", headers=other_headers).status_code == 403
    assert client.get("/api/v1/scans", headers=other_headers).json()["total"] == 0

    # Status polling & cancel
    status_resp = client.get(f"/api/v1/scans/{scan_id}/status", headers=owner_headers)
    assert status_resp.status_code == 200
    assert status_resp.json()["status"] == "QUEUED"

    cancel_resp = client.post(f"/api/v1/scans/{scan_id}/cancel", headers=owner_headers)
    assert cancel_resp.status_code == 200
    assert cancel_resp.json()["status"] == "CANCELLED"

    # Cancelling again (terminal state) -> 409
    assert client.post(f"/api/v1/scans/{scan_id}/cancel", headers=owner_headers).status_code == 409


def test_worker_passive_and_active_scan_alert_persistence(
    client: TestClient, db_session: Session, monkeypatch
) -> None:
    _setup_dev_allowlist(monkeypatch)
    fake_zap = FakeZapClient()
    monkeypatch.setattr(scan_tasks, "SessionLocal", lambda: _NonClosingSessionProxy(db_session))
    monkeypatch.setattr(scan_tasks, "ZapClient", lambda settings=None: fake_zap)

    owner, _ = _make_user(db_session, client, "worker_owner@example.com")
    asset = _make_asset(db_session, owner)

    # 1. Passive scan completes & preserves raw alert payload
    passive_scan = Scan(
        asset_id=asset.id,
        initiated_by=owner.id,
        scan_type=ScanType.PASSIVE,
        status=ScanStatus.QUEUED,
        progress=0,
        target_url_snapshot=asset.target_url,
    )
    db_session.add(passive_scan)
    db_session.commit()

    res = scan_tasks.run_scan_task(str(passive_scan.id))
    assert res["status"] == "COMPLETED"
    assert res["alerts_count"] == 1
    assert fake_zap.active_scan_started is False

    db_session.refresh(passive_scan)
    assert passive_scan.progress == 100
    assert passive_scan.completed_at is not None
    alerts = list(db_session.scalars(select(ScanAlert).where(ScanAlert.scan_id == passive_scan.id)))
    assert len(alerts) == 1
    assert alerts[0].title == "Missing Anti-clickjacking Header"
    assert alerts[0].risk == "Medium"
    assert alerts[0].raw_payload["pluginId"] == "10020"
    assert fake_zap.removed_contexts

    # 2. Controlled Active scan starts active probing and completes
    active_scan = Scan(
        asset_id=asset.id,
        initiated_by=owner.id,
        scan_type=ScanType.ACTIVE,
        status=ScanStatus.QUEUED,
        progress=0,
        target_url_snapshot=asset.target_url,
    )
    db_session.add(active_scan)
    db_session.commit()

    res2 = scan_tasks.run_scan_task(str(active_scan.id))
    assert res2["status"] == "COMPLETED"
    assert fake_zap.active_scan_started is True


def test_worker_handles_connection_failure_and_timeout(
    client: TestClient, db_session: Session, monkeypatch
) -> None:
    cfg = _setup_dev_allowlist(monkeypatch)
    monkeypatch.setattr(scan_tasks, "SessionLocal", lambda: _NonClosingSessionProxy(db_session))
    owner, _ = _make_user(db_session, client, "worker_err@example.com")
    asset = _make_asset(db_session, owner)

    # Connection failure -> FAILED
    monkeypatch.setattr(scan_tasks, "ZapClient", lambda settings=None: FakeZapClient(fail_on="connect"))
    s_fail = Scan(
        asset_id=asset.id,
        initiated_by=owner.id,
        scan_type=ScanType.PASSIVE,
        status=ScanStatus.QUEUED,
        target_url_snapshot=asset.target_url,
    )
    db_session.add(s_fail)
    db_session.commit()

    res_fail = scan_tasks.run_scan_task(str(s_fail.id))
    assert res_fail["status"] == "FAILED"
    db_session.refresh(s_fail)
    assert "Unable to connect to OWASP ZAP" in (s_fail.error_message or "")

    # Timeout -> TIMED_OUT and stops ZAP spider
    fast_cfg = cfg.model_copy(update={"scan_timeout_seconds": 0, "scan_poll_interval_seconds": 0.01})
    monkeypatch.setattr(scan_tasks, "get_settings", lambda: fast_cfg)
    hang_zap = FakeZapClient(hang_spider=True)
    monkeypatch.setattr(scan_tasks, "ZapClient", lambda settings=None: hang_zap)

    s_to = Scan(
        asset_id=asset.id,
        initiated_by=owner.id,
        scan_type=ScanType.PASSIVE,
        status=ScanStatus.QUEUED,
        target_url_snapshot=asset.target_url,
    )
    db_session.add(s_to)
    db_session.commit()

    res_to = scan_tasks.run_scan_task(str(s_to.id))
    assert res_to["status"] == "TIMED_OUT"
    assert hang_zap.stopped_spiders == ["sp-1"]


def test_queue_broker_failure_marks_scan_failed_and_returns_503(
    client: TestClient, db_session: Session, monkeypatch
) -> None:
    _setup_dev_allowlist(monkeypatch)
    owner, headers = _make_user(db_session, client, "broker_down@example.com")
    asset = _make_asset(db_session, owner)

    def broken_delay(_scan_id):
        raise RuntimeError("Redis broker offline")

    monkeypatch.setattr(scan_service.run_scan_task, "delay", broken_delay)
    resp = client.post(
        "/api/v1/scans",
        json={"asset_id": str(asset.id), "scan_type": "PASSIVE"},
        headers=headers,
    )
    assert resp.status_code == 503
    assert resp.json()["error"]["code"] == "SCAN_QUEUE_UNAVAILABLE"

    scans = list(db_session.scalars(select(Scan).where(Scan.asset_id == asset.id)))
    assert len(scans) == 1
    assert scans[0].status == ScanStatus.FAILED


class _NonClosingSessionProxy:
    """Delegates to the pytest SQLAlchemy session while ignoring worker db.close()."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def close(self) -> None:
        return None

    def __getattr__(self, name: str):
        return getattr(self._session, name)
