"""Shared pytest fixtures for VulnTrack backend tests."""

import os
import secrets

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

# Ensure tests never depend on external secrets or hit live rate limits unexpectedly.
os.environ.setdefault("JWT_SECRET_KEY", secrets.token_hex(32))
os.environ["COOKIE_SECURE"] = "false"

from app.database.base import Base
from app.database.session import get_db
from app.main import create_app
from app.security.rate_limiter import limiter
from app.utils.config import get_settings

get_settings.cache_clear()
limiter.enabled = False


@pytest.fixture()
def db_session() -> Session:
    """Provide an isolated in-memory SQLAlchemy database session per test."""
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    testing_session_local = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    session = testing_session_local()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


@pytest.fixture()
def client(db_session: Session) -> TestClient:
    """Create a FastAPI TestClient wired to the isolated test DB session."""
    app = create_app()

    def override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db
    yield TestClient(app)
    app.dependency_overrides.clear()
