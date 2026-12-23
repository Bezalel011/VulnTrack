"""Redis client helper and connectivity health probe."""

import logging
import time
from typing import Any

import redis
from redis.exceptions import RedisError

from app.utils.config import get_settings

logger = logging.getLogger("vulntrack.redis")


def get_redis_client() -> redis.Redis:
    """Create a short-timeout Redis client from application settings."""
    settings = get_settings()
    return redis.Redis.from_url(
        settings.redis_url,
        decode_responses=True,
        socket_connect_timeout=2,
        socket_timeout=2,
    )


def check_redis_connection() -> dict[str, Any]:
    """Execute PING against the configured Redis instance and return diagnostics."""
    start = time.perf_counter()
    client = get_redis_client()
    try:
        pong = client.ping()
        version_str: str | None = None
        if pong:
            info = client.info(section="server")
            redis_version = info.get("redis_version")
            version_str = f"Redis {redis_version}" if redis_version else None
        latency_ms = round((time.perf_counter() - start) * 1000, 2)
        return {
            "status": "connected" if pong else "disconnected",
            "latency_ms": latency_ms,
            "version": version_str,
            "error": None if pong else "Redis did not respond with PONG.",
        }
    except RedisError as exc:
        latency_ms = round((time.perf_counter() - start) * 1000, 2)
        logger.warning("Redis connectivity check failed: %s", exc)
        return {
            "status": "disconnected",
            "latency_ms": latency_ms,
            "version": None,
            "error": "Redis connection failed. Ensure Redis is running and REDIS_URL is correct.",
        }
    finally:
        try:
            client.close()
        except Exception:
            pass
