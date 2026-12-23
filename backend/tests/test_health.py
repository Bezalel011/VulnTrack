"""Tests for Phase 1 root, liveness, and readiness endpoints."""

from fastapi.testclient import TestClient

from app.routes import health as health_routes
from app.services import system_status


def test_root_endpoint(client: TestClient) -> None:
    response = client.get("/")
    assert response.status_code == 200
    data = response.json()
    assert data["service"] == "VulnTrack API"
    assert data["status"] == "running"
    assert data["health"] == "/api/v1/health"
    assert data["readiness"] == "/api/v1/health/ready"


def test_liveness_health_check(client: TestClient) -> None:
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert data["service"] == "VulnTrack API"
    assert "timestamp" in data


def test_readiness_returns_200_when_database_connected(client: TestClient, monkeypatch) -> None:
    monkeypatch.setattr(
        system_status,
        "check_database_connection",
        lambda: {
            "status": "connected",
            "dialect": "postgresql",
            "latency_ms": 1.25,
            "version": "PostgreSQL 16.16",
            "error": None,
        },
    )
    monkeypatch.setattr(
        system_status,
        "check_redis_connection",
        lambda: {
            "status": "connected",
            "latency_ms": 0.45,
            "version": "Redis 7.4",
            "error": None,
        },
    )
    response = client.get("/api/v1/health/ready")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ready"
    assert data["database"]["status"] == "connected"
    assert data["database"]["dialect"] == "postgresql"
    assert data["database"]["version"] == "PostgreSQL 16.16"
    assert data["redis"]["status"] == "connected"
    assert data["redis"]["version"] == "Redis 7.4"


def test_readiness_returns_503_when_database_disconnected(client: TestClient, monkeypatch) -> None:
    monkeypatch.setattr(
        system_status,
        "check_database_connection",
        lambda: {
            "status": "disconnected",
            "dialect": "postgresql",
            "latency_ms": 5.1,
            "version": None,
            "error": "PostgreSQL connection refused.",
        },
    )
    monkeypatch.setattr(
        system_status,
        "check_redis_connection",
        lambda: {
            "status": "disconnected",
            "latency_ms": 2.0,
            "version": None,
            "error": "Redis connection failed.",
        },
    )
    response = client.get("/api/v1/health/ready")
    assert response.status_code == 503
    data = response.json()
    assert data["status"] == "degraded"
    assert data["database"]["status"] == "disconnected"
    assert "refused" in data["database"]["error"].lower()
    assert data["redis"]["status"] == "disconnected"


def test_openapi_schema_uses_v1_prefix(client: TestClient) -> None:
    response = client.get("/api/v1/openapi.json")
    assert response.status_code == 200
    schema = response.json()
    assert schema["info"]["title"] == "VulnTrack API"
    assert "/api/v1/health" in schema["paths"]
    assert "/api/v1/health/ready" in schema["paths"]
    assert health_routes.router.prefix == "/health"
