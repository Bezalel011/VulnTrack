"""Environment-based application configuration using Pydantic Settings."""

from functools import lru_cache
from typing import List, Literal, Optional

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Strongly typed runtime configuration loaded from environment / .env."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Application metadata
    app_name: str = "VulnTrack API"
    app_version: str = "1.0.0"
    app_env: str = "development"
    debug: bool = False
    api_v1_prefix: str = "/api/v1"
    log_level: str = "INFO"

    # Database (PostgreSQL)
    database_url: str = "postgresql+psycopg2://vulntrack:changeme_local_only@localhost:5432/vulntrack"
    db_echo: bool = False

    # Redis (Phase 4 Celery broker/result backend)
    redis_url: str = "redis://localhost:6379/0"

    # CORS configuration (comma-separated string or list)
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    # Authentication & JWT (Phase 2) — never hardcode secrets!
    jwt_secret_key: str = ""
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 15
    refresh_token_expire_days: int = 7
    refresh_cookie_name: str = "vulntrack_refresh_token"
    cookie_secure: bool = False
    cookie_samesite: Literal["lax", "strict", "none"] = "lax"
    cookie_domain: Optional[str] = None
    rate_limit_enabled: bool = True

    # Target validation & allowlisting (Phase 3 / Phase 4)
    # Comma-separated explicit origins approved for scanning (e.g., OWASP Juice Shop / WebGoat).
    # Empty by default so arbitrary targets are never authorized automatically.
    allow_scan_targets: str = ""
    dns_lookup_timeout_seconds: float = 2.0
    max_target_redirects: int = 3

    # Celery & OWASP ZAP scanning (Phase 4)
    celery_broker_url: str = ""
    celery_result_backend: str = ""
    zap_base_url: str = "http://127.0.0.1:8090"
    zap_api_key: str = ""
    zap_request_timeout_seconds: float = 15.0
    scan_timeout_seconds: int = 300
    scan_poll_interval_seconds: float = 2.0
    scan_max_concurrency: int = 2
    scan_rate_limit_rps: int = 5
    scan_max_children: int = 10
    scan_active_rule_duration_mins: int = 2
    scan_allow_concurrent_per_asset: bool = False

    # PDF Reporting (Phase 8)
    reports_dir: str = "reports"

    @field_validator("app_env")
    @classmethod
    def validate_app_env(cls, value: str) -> str:
        allowed = {"development", "staging", "production", "test"}
        normalized = value.strip().lower()
        if normalized not in allowed:
            raise ValueError(f"APP_ENV must be one of {sorted(allowed)}")
        return normalized

    @field_validator("jwt_algorithm")
    @classmethod
    def validate_jwt_algorithm(cls, value: str) -> str:
        allowed = {"HS256", "HS384", "HS512"}
        normalized = value.strip().upper()
        if normalized not in allowed:
            raise ValueError(f"JWT_ALGORITHM must be one of {sorted(allowed)}")
        return normalized

    @field_validator("access_token_expire_minutes")
    @classmethod
    def validate_access_expiry(cls, value: int) -> int:
        if not (1 <= value <= 120):
            raise ValueError("ACCESS_TOKEN_EXPIRE_MINUTES must be between 1 and 120")
        return value

    @field_validator("refresh_token_expire_days")
    @classmethod
    def validate_refresh_expiry(cls, value: int) -> int:
        if not (1 <= value <= 30):
            raise ValueError("REFRESH_TOKEN_EXPIRE_DAYS must be between 1 and 30")
        return value

    @property
    def cors_origin_list(self) -> List[str]:
        """Return parsed, non-empty CORS allowed origins."""
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def allow_scan_target_list(self) -> List[str]:
        """Return parsed, non-empty explicitly approved lab target origins."""
        return [target.strip() for target in self.allow_scan_targets.split(",") if target.strip()]

    @property
    def effective_celery_broker_url(self) -> str:
        return (self.celery_broker_url or self.redis_url).strip()

    @property
    def effective_celery_result_backend(self) -> str:
        return (self.celery_result_backend or self.redis_url).strip()

    @property
    def is_production(self) -> bool:
        return self.app_env == "production"

    def require_jwt_secret(self) -> str:
        """Return configured JWT secret or fail fast if missing or weak."""
        secret = self.jwt_secret_key.strip()
        if not secret or len(secret) < 32:
            raise RuntimeError(
                "JWT_SECRET_KEY environment variable must be set to at least 32 characters."
            )
        return secret

    def validate_production_security(self) -> list[str]:
        """Return security configuration violations when running in production mode."""
        if not self.is_production:
            return []
        errors: list[str] = []
        secret = self.jwt_secret_key.strip()
        if not secret or len(secret) < 32:
            errors.append("JWT_SECRET_KEY must be set to at least 32 characters in production.")
        if self.debug:
            errors.append("DEBUG must be false in production.")
        if not self.cookie_secure:
            errors.append("COOKIE_SECURE must be true in production.")
        if any(origin == "*" for origin in self.cors_origin_list):
            errors.append("CORS_ORIGINS must not contain wildcard '*' when credentials are enabled.")
        return errors


@lru_cache
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()
