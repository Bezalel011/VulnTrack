"""Pydantic schemas for health and system readiness endpoints."""

from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, Field


class HealthResponse(BaseModel):
    """Liveness response for the FastAPI service."""

    status: Literal["ok"]
    service: str
    version: str
    environment: str
    timestamp: datetime


class DatabaseHealth(BaseModel):
    """PostgreSQL connectivity diagnostics."""

    status: Literal["connected", "disconnected"]
    dialect: str
    latency_ms: float = Field(ge=0)
    version: Optional[str] = None
    error: Optional[str] = None


class RedisHealth(BaseModel):
    """Redis broker/cache connectivity diagnostics."""

    status: Literal["connected", "disconnected"]
    latency_ms: float = Field(ge=0)
    version: Optional[str] = None
    error: Optional[str] = None


class ReadinessResponse(BaseModel):
    """Readiness response including live database and Redis verification."""

    status: Literal["ready", "degraded"]
    service: str
    version: str
    environment: str
    api_prefix: str
    timestamp: datetime
    database: DatabaseHealth
    redis: Optional[RedisHealth] = None
