from __future__ import annotations

import base64
import secrets
from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_INSECURE_DB_PASSWORDS = frozenset(
    {"", "aegisai_local_dev", "password", "postgres", "admin", "replace_with_local_db_password"}
)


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
    environment: Literal["local", "test", "production"] = "local"
    debug: bool = False

    # PostgreSQL (psycopg v3) is the target production database.
    database_url: str = ""
    db_host: str = "localhost"
    db_port: int = 5432
    db_name: str = "aegisai_fastapi"
    db_user: str = "aegisai"
    db_password: str = ""

    # Separate 256-bit base64 keys (production MUST supply both distinctly)
    vault_key_b64: str = ""
    audit_hmac_key_b64: str = ""
    vault_ttl_seconds: int = Field(default=300, ge=1, le=3600)

    # Session & cookie settings
    session_cookie_name: str = "aegisai_session"
    csrf_cookie_name: str = "XSRF-TOKEN"
    csrf_header_name: str = "X-XSRF-TOKEN"
    session_idle_seconds: int = Field(default=1800, ge=60, le=86400)
    session_absolute_seconds: int = Field(default=28800, ge=300, le=604800)
    cookie_secure: bool = False
    trusted_proxy_headers: bool = False

    # Narrow CORS origins (same-origin reverse proxy preferred)
    allowed_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    # Request / response / body bounds
    max_body_bytes: int = Field(default=3145728, ge=1024, le=10485760)  # 3 MB accommodates base64 2 MB PDF
    max_prompt_chars: int = Field(default=8000, ge=100, le=32000)
    max_response_chars: int = Field(default=16000, ge=256, le=64000)
    max_tool_rounds: int = Field(default=2, ge=1, le=4)

    # Rate limiting (single-instance in-memory store; Redis required for multi-instance)
    rate_limit_enabled: bool = True
    rate_limit_login: str = "10/minute"
    rate_limit_chat: str = "60/minute"
    rate_limit_admin_heavy: str = "10/minute"

    # AI provider selection (explicit — NEVER silently falls back to another provider)
    default_provider: Literal["MOCK_LLM", "GEMINI", "OPENAI"] = "MOCK_LLM"
    fallback_provider: str = ""
    provider_timeout_seconds: float = Field(default=30.0, ge=1.0, le=120.0)

    # Google Gemini (server-side only)
    gemini_enabled: bool = False
    gemini_api_key: str = ""
    gemini_model: str = "gemini-2.0-flash"
    gemini_base_url: str = "https://generativelanguage.googleapis.com"

    # OpenAI (server-side only)
    openai_enabled: bool = False
    openai_api_key: str = ""
    openai_model: str = "gpt-4o-mini"
    openai_base_url: str = "https://api.openai.com"

    # RAG & Embeddings
    embedding_provider: Literal["LOCAL_HASH", "GEMINI", "OPENAI"] = "LOCAL_HASH"
    gemini_embedding_model: str = "text-embedding-004"
    openai_embedding_model: str = "text-embedding-3-small"
    rag_max_file_bytes: int = Field(default=2_097_152, ge=1024, le=5_242_880)  # 2 MB default
    rag_max_pdf_pages: int = Field(default=50, ge=1, le=200)
    rag_max_extracted_chars: int = Field(default=100_000, ge=1000, le=500_000)
    rag_chunk_size: int = Field(default=800, ge=100, le=4000)
    rag_chunk_overlap: int = Field(default=120, ge=0, le=1000)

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
            if self.environment == "production":
                raise ValueError("AEGIS_VAULT_KEY_B64 must be explicitly configured in production.")
            return secrets.token_bytes(32), "EPHEMERAL_STARTUP"
        return _decode_exact_32_bytes(self.vault_key_b64, "AEGIS_VAULT_KEY_B64"), "CONFIGURED"

    def resolve_audit_hmac_key(self) -> tuple[bytes, str]:
        if not self.audit_hmac_key_b64.strip():
            if self.environment == "production":
                raise ValueError("AEGIS_AUDIT_HMAC_KEY_B64 must be explicitly configured in production.")
            return secrets.token_bytes(32), "EPHEMERAL_STARTUP"
        return _decode_exact_32_bytes(self.audit_hmac_key_b64, "AEGIS_AUDIT_HMAC_KEY_B64"), "CONFIGURED"

    def validate_startup(self) -> None:
        """Fail fast on unsafe configurations (strictly enforced in production)."""
        if self.rag_chunk_overlap >= self.rag_chunk_size:
            raise ValueError("AEGIS_RAG_CHUNK_OVERLAP must be smaller than AEGIS_RAG_CHUNK_SIZE.")
        if self.fallback_provider.strip():
            fb = self.fallback_provider.strip().upper()
            if fb not in ("MOCK_LLM", "GEMINI", "OPENAI"):
                raise ValueError(f"Unsupported AEGIS_FALLBACK_PROVIDER: {fb}")

        vkey, vsrc = self.resolve_vault_key()
        hkey, hsrc = self.resolve_audit_hmac_key()
        if vsrc == "CONFIGURED" and hsrc == "CONFIGURED" and vkey == hkey:
            raise ValueError("AEGIS_VAULT_KEY_B64 and AEGIS_AUDIT_HMAC_KEY_B64 must be distinct 256-bit keys.")

        if self.gemini_enabled and not self.gemini_api_key.strip():
            raise ValueError("AEGIS_GEMINI_API_KEY is required when AEGIS_GEMINI_ENABLED=true.")
        if self.openai_enabled and not self.openai_api_key.strip():
            raise ValueError("AEGIS_OPENAI_API_KEY is required when AEGIS_OPENAI_ENABLED=true.")

        if self.environment != "production":
            return

        if self.debug:
            raise ValueError("AEGIS_DEBUG must be false in production.")
        if not self.cookie_secure:
            raise ValueError("AEGIS_COOKIE_SECURE must be true in production (HTTPS required).")
        if not self.rate_limit_enabled:
            raise ValueError("AEGIS_RATE_LIMIT_ENABLED must be true in production.")

        db_url = self.resolved_database_url()
        if not db_url.startswith("postgresql+psycopg://"):
            raise ValueError("Production requires PostgreSQL (postgresql+psycopg://).")
        if not self.database_url and self.db_password.strip() in _INSECURE_DB_PASSWORDS:
            raise ValueError("Production requires a non-default database password.")

        origins = self.cors_origins_list()
        if not origins:
            raise ValueError("AEGIS_ALLOWED_ORIGINS must specify explicit HTTPS origins in production.")
        for origin in origins:
            if "*" in origin:
                raise ValueError("Wildcard CORS origins are forbidden in production.")
            if not origin.startswith("https://"):
                raise ValueError("Production CORS origins must use https://.")

        if self.default_provider == "GEMINI" and (not self.gemini_enabled or not self.gemini_api_key.strip()):
            raise ValueError("GEMINI selected in production without AEGIS_GEMINI_ENABLED and API key.")
        if self.default_provider == "OPENAI" and (not self.openai_enabled or not self.openai_api_key.strip()):
            raise ValueError("OPENAI selected in production without AEGIS_OPENAI_ENABLED and API key.")
        if self.embedding_provider == "GEMINI" and not self.gemini_api_key.strip():
            raise ValueError("GEMINI embeddings selected without AEGIS_GEMINI_API_KEY.")
        if self.embedding_provider == "OPENAI" and not self.openai_api_key.strip():
            raise ValueError("OPENAI embeddings selected without AEGIS_OPENAI_API_KEY.")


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
