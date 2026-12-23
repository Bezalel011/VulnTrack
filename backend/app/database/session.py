"""Database engine, session factory, dependency, and PostgreSQL health probe."""

import logging
import time
from collections.abc import Generator
from typing import Any

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from app.utils.config import get_settings

logger = logging.getLogger("vulntrack.database")

_settings = get_settings()

# pool_pre_ping avoids stale connection errors after DB restarts.
# connect_timeout prevents health checks from hanging when PostgreSQL is unreachable.
_connect_args: dict[str, Any] = {}
if _settings.database_url.startswith("postgresql"):
    _connect_args["connect_timeout"] = 3

engine: Engine = create_engine(
    _settings.database_url,
    echo=_settings.db_echo,
    pool_pre_ping=True,
    pool_size=5,
    max_overflow=10,
    connect_args=_connect_args,
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine, class_=Session)


def get_db() -> Generator[Session, None, None]:
    """Yield a database session per request and always close it cleanly."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def check_database_connection() -> dict[str, Any]:
    """Execute a live query against PostgreSQL and return diagnostic metadata."""
    start = time.perf_counter()
    dialect = engine.dialect.name
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
            version_str: str | None = None
            if dialect == "postgresql":
                row = conn.execute(text("SELECT version()")).scalar_one_or_none()
                version_str = str(row).split(",")[0] if row else None
        latency_ms = round((time.perf_counter() - start) * 1000, 2)
        return {
            "status": "connected",
            "dialect": dialect,
            "latency_ms": latency_ms,
            "version": version_str,
            "error": None,
        }
    except SQLAlchemyError as exc:
        latency_ms = round((time.perf_counter() - start) * 1000, 2)
        logger.warning("Database connectivity check failed: %s", exc)
        # Do not leak credentials from connection strings in API responses
        safe_message = str(exc.__class__.__name__)
        if "connection refused" in str(exc).lower() or "could not connect" in str(exc).lower():
            safe_message = "PostgreSQL connection refused. Ensure PostgreSQL is running and DATABASE_URL is correct."
        elif "authentication failed" in str(exc).lower():
            safe_message = "PostgreSQL authentication failed. Check database credentials in .env."
        elif "does not exist" in str(exc).lower():
            safe_message = "Configured PostgreSQL database does not exist."
        elif "timeout" in str(exc).lower():
            safe_message = "PostgreSQL connection timed out."
        return {
            "status": "disconnected",
            "dialect": dialect,
            "latency_ms": latency_ms,
            "version": None,
            "error": safe_message,
        }
