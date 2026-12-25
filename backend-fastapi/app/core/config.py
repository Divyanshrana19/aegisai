from __future__ import annotations

import base64
import secrets
from functools import lru_cache

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Typed runtime settings loaded strictly from env / local .env (no untrusted secrets_dir)."""

    model_config = SettingsConfigDict(
        env_prefix="AEGIS_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = "AegisAI Privacy Gateway"
    environment: str = "local"  # local | test | production
    debug: bool = False

    # PostgreSQL (psycopg v3) is the authoritative target database.
    # For local offline runs when Docker/PostgreSQL is not started, explicitly set
    # AEGIS_DATABASE_URL=sqlite:///./local_dev.db (never used to claim Postgres parity).
    database_url: str = ""
    db_host: str = "localhost"
    db_port: int = 5432
    db_name: str = "aegisai"
    db_user: str = "aegisai"
    db_password: str = ""

    # Separate 256-bit base64 keys (if empty in local/test, ephemeral CSPRNG keys are generated)
    vault_key_b64: str = ""
    audit_hmac_key_b64: str = ""
    vault_ttl_seconds: int = Field(default=300, ge=1, le=3600)

    # Session & cookie settings
    session_cookie_name: str = "aegisai_session"
    csrf_cookie_name: str = "XSRF-TOKEN"
    csrf_header_name: str = "X-XSRF-TOKEN"
    session_idle_seconds: int = Field(default=1800, ge=60, le=86400)
    session_absolute_seconds: int = Field(default=28800, ge=300, le=604800)
    cookie_secure: bool = False  # Set True over HTTPS in production

    # Narrow CORS origins (same-origin Vite proxy is preferred for local dev)
    allowed_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    # Request / response / body bounds (OWASP API4)
    max_body_bytes: int = Field(default=65536, ge=1024, le=1048576)
    max_prompt_chars: int = Field(default=8000, ge=100, le=32000)
    max_response_chars: int = Field(default=16000, ge=256, le=64000)

    # Optional rate limiting switch (always enabled in production/local; controllable only in tests)
    rate_limit_enabled: bool = True
    rate_limit_login: str = "10/minute"
    rate_limit_chat: str = "60/minute"
    rate_limit_admin_heavy: str = "10/minute"

    # Optional live provider (disabled by default; never used for canary/leak tests)
    gemini_enabled: bool = False
    gemini_api_key: str = ""

    @field_validator("database_url")
    @classmethod
    def normalize_postgres_scheme(cls, v: str) -> str:
        raw = v.strip()
        if raw.startswith("postgresql://"):
            return "postgresql+psycopg://" + raw[len("postgresql://") :]
        return raw

    def resolved_database_url(self) -> str:
        if self.database_url:
            return self.database_url
        return (
            f"postgresql+psycopg://{self.db_user}:{self.db_password}"
            f"@{self.db_host}:{self.db_port}/{self.db_name}"
        )

    def cors_origins_list(self) -> list[str]:
        return [o.strip() for o in self.allowed_origins.split(",") if o.strip()]

    def resolve_vault_key(self) -> tuple[bytes, str]:
        if not self.vault_key_b64.strip():
            return secrets.token_bytes(32), "EPHEMERAL_STARTUP"
        decoded = _decode_exact_32_bytes(self.vault_key_b64, "AEGIS_VAULT_KEY_B64")
        return decoded, "CONFIGURED"

    def resolve_audit_hmac_key(self) -> tuple[bytes, str]:
        if not self.audit_hmac_key_b64.strip():
            return secrets.token_bytes(32), "EPHEMERAL_STARTUP"
        decoded = _decode_exact_32_bytes(self.audit_hmac_key_b64, "AEGIS_AUDIT_HMAC_KEY_B64")
        return decoded, "CONFIGURED"


def _decode_exact_32_bytes(raw_b64: str, label: str) -> bytes:
    try:
        decoded = base64.b64decode(raw_b64.strip(), validate=True)
    except Exception as exc:
        raise ValueError(f"{label} must be valid base64 encoding 32 bytes") from exc
    if len(decoded) != 32:
        raise ValueError(f"{label} must decode to exactly 32 bytes (256 bits)")
    return decoded


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
