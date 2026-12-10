import os
from typing import List, Optional, Union
from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


INSECURE_REDIS_PASSWORDS = {
    "password",
    "redis",
    "default",
    "admin",
    "changeme",
    "1234567890123456",
    "SentinelRedisSecurePass2026!",
    "SentinelRedisSecret2026!",
}


class Settings(BaseSettings):
    """Sentinel Application Configuration (Hardened Phase 1.2)."""

    model_config = SettingsConfigDict(
        env_file=(".env", "backend/.env"),
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    APP_NAME: str = "SENTINEL"
    APP_VERSION: str = "1.2.0-verified"
    ENVIRONMENT: str = "development"
    DEBUG: bool = False
    LOG_LEVEL: str = "INFO"

    # Cryptographic Security Secrets
    SECRET_KEY: str = Field(
        default="c908f972b9a71239f048d08912384912e8471293847192837419283749182374",
        description="JWT signing key. Must be overridden with strong secret in production.",
    )
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 120

    # Rate Limiting & Protection
    RATE_LIMIT_INGEST_PER_MINUTE: int = 120
    RATE_LIMIT_LOGIN_PER_MINUTE: int = 15
    RATE_LIMIT_CSV_PER_MINUTE: int = 30
    MAX_REQUEST_BODY_BYTES: int = 5 * 1024 * 1024  # 5 MB

    # Database Settings — Least-Privilege Runtime Role by default
    DB_APP_USER: str = "sentinel_app"
    DB_APP_PASSWORD: str = "SentinelAppRuntimeSecret2026!"
    DATABASE_URL: str = Field(
        default="postgresql+asyncpg://sentinel_app:SentinelAppRuntimeSecret2026!@localhost:5432/sentinel",
        description="Async PostgreSQL runtime connection string (least-privilege).",
    )
    MIGRATION_DATABASE_URL: Optional[str] = Field(
        default="postgresql+asyncpg://sentinel:sentinel@localhost:5432/sentinel",
        description="Async PostgreSQL owner/migration connection string.",
    )

    # Redis Mandatory Authentication
    REDIS_HOST: str = "127.0.0.1"
    REDIS_PORT: int = 6379
    REDIS_DB: int = 0
    REDIS_PASSWORD: str = Field(
        ...,
        description="Mandatory Redis password. Startup strictly fails if missing, empty, or insecure.",
    )
    REDIS_URL: Optional[str] = Field(
        default=None,
        description="Redis connection URL with embedded authentication.",
    )

    # Default Tenant Seeds (for initial bootstrap verification)
    DEFAULT_ORG_ID: str = "00000000-0000-0000-0000-000000000001"
    DEFAULT_USER_ID: str = "00000000-0000-0000-0000-000000000002"

    # CORS Settings
    CORS_ORIGINS: Union[str, List[str]] = [
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:8000",
    ]

    # Email Integration Setting — ABSOLUTE REQUIREMENT: Disabled by default
    EMAIL_INTEGRATION_ENABLED: bool = Field(
        default=False,
        description="Mandatory requirement: Email integration must be optional and disabled by default.",
    )

    # Optional Outbound SMTP Settings for Signup Gmail Verification
    SMTP_HOST: Optional[str] = Field(default=None, description="Optional SMTP host (e.g., smtp.gmail.com)")
    SMTP_PORT: int = Field(default=587, description="SMTP server port")
    SMTP_USERNAME: Optional[str] = Field(default=None, description="SMTP account username")
    SMTP_PASSWORD: Optional[str] = Field(default=None, description="SMTP account password or app password")
    SMTP_FROM_EMAIL: Optional[str] = Field(default=None, description="Sender email address for verification codes")
    SMTP_USE_TLS: bool = Field(default=True, description="Enable STARTTLS when sending verification emails")
    VERIFICATION_CODE_EXPIRE_MINUTES: int = Field(default=15, description="Lifetime of Gmail verification OTP codes")

    @field_validator("REDIS_PASSWORD")
    @classmethod
    def validate_redis_password(cls, v: Optional[str]) -> str:
        if not v or not v.strip():
            raise ValueError("SECURITY FAILURE: REDIS_PASSWORD is required and cannot be empty.")
        val = v.strip()
        if len(val) < 16:
            raise ValueError(
                f"SECURITY FAILURE: REDIS_PASSWORD must be at least 16 characters long for production security (received length {len(val)})."
            )
        if val in INSECURE_REDIS_PASSWORDS:
            raise ValueError("SECURITY FAILURE: REDIS_PASSWORD cannot use insecure defaults or placeholders.")
        return val

    @model_validator(mode="after")
    def validate_and_assemble_redis_url(self) -> "Settings":
        if not self.REDIS_URL or ":6379" in self.REDIS_URL and f":{self.REDIS_PASSWORD}@" not in self.REDIS_URL:
            self.REDIS_URL = f"redis://:{self.REDIS_PASSWORD}@{self.REDIS_HOST}:{self.REDIS_PORT}/{self.REDIS_DB}"
        return self

    @field_validator("CORS_ORIGINS", mode="before")
    @classmethod
    def assemble_cors_origins(cls, v: Union[str, List[str]]) -> List[str]:
        if isinstance(v, str) and not v.startswith("["):
            return [i.strip() for i in v.split(",") if i.strip()]
        elif isinstance(v, list):
            return v
        return ["http://localhost:3000", "http://127.0.0.1:3000"]


settings = Settings()
