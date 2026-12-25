from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import PK_BIGINT, Base, utcnow


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("role IN ('EMPLOYEE', 'SECURITY_ADMIN')", name="ck_users_role"),
    )

    id: Mapped[int] = mapped_column(PK_BIGINT, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    display_name: Mapped[str] = mapped_column(String(128), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )

    sessions: Mapped[list[SessionRecord]] = relationship(back_populates="user", cascade="all, delete-orphan")


class SessionRecord(Base):
    """Server-side opaque session record. Stores SHA-256 hashes only — never raw secrets."""

    __tablename__ = "sessions"
    __table_args__ = (
        Index("idx_sessions_user_id", "user_id"),
        Index("idx_sessions_expires_at", "expires_at"),
    )

    id: Mapped[int] = mapped_column(PK_BIGINT, primary_key=True, autoincrement=True)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    csrf_token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    user_id: Mapped[int] = mapped_column(PK_BIGINT, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    user: Mapped[User] = relationship(back_populates="sessions")


class PolicyRule(Base):
    __tablename__ = "policy_rules"
    __table_args__ = (
        CheckConstraint("action IN ('ALLOW', 'MASK', 'BLOCK')", name="ck_policy_rules_action"),
    )

    id: Mapped[int] = mapped_column(PK_BIGINT, primary_key=True, autoincrement=True)
    category: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    action: Mapped[str] = mapped_column(String(16), nullable=False)
    priority: Mapped[int] = mapped_column(Integer, nullable=False, default=100)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    description: Mapped[str] = mapped_column(String(512), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )


class RestrictedTerm(Base):
    __tablename__ = "restricted_terms"
    __table_args__ = (
        CheckConstraint("match_mode IN ('EXACT', 'PHRASE', 'KEYWORD')", name="ck_restricted_terms_mode"),
        CheckConstraint("action IN ('ALLOW', 'MASK', 'BLOCK')", name="ck_restricted_terms_action"),
        UniqueConstraint("term", "match_mode", name="uq_restricted_terms_term_mode"),
    )

    id: Mapped[int] = mapped_column(PK_BIGINT, primary_key=True, autoincrement=True)
    term: Mapped[str] = mapped_column(String(200), nullable=False)
    match_mode: Mapped[str] = mapped_column(String(24), nullable=False)
    action: Mapped[str] = mapped_column(String(16), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    description: Mapped[str] = mapped_column(String(512), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )


class CustomPattern(Base):
    """Admin-configured regex recognizers validated by ReDoS guards."""

    __tablename__ = "custom_patterns"
    __table_args__ = (
        CheckConstraint("action IN ('ALLOW', 'MASK', 'BLOCK')", name="ck_custom_patterns_action"),
    )

    id: Mapped[int] = mapped_column(PK_BIGINT, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    pattern: Mapped[str] = mapped_column(String(160), nullable=False)
    action: Mapped[str] = mapped_column(String(16), nullable=False)
    jurisdiction: Mapped[str] = mapped_column(String(16), nullable=False, default="GLOBAL")
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    description: Mapped[str] = mapped_column(String(512), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )


class RagDocument(Base):
    """Ingested knowledge-base document metadata (privacy-sanitized chunks stored separately)."""

    __tablename__ = "rag_documents"
    __table_args__ = (
        CheckConstraint("visibility IN ('PRIVATE', 'ORG', 'ADMIN_ONLY')", name="ck_rag_docs_visibility"),
        CheckConstraint("doc_type IN ('TXT', 'MD', 'PDF')", name="ck_rag_docs_type"),
        Index("idx_rag_docs_owner", "owner_user_id"),
        Index("idx_rag_docs_visibility", "visibility"),
    )

    id: Mapped[int] = mapped_column(PK_BIGINT, primary_key=True, autoincrement=True)
    owner_user_id: Mapped[int] = mapped_column(PK_BIGINT, ForeignKey("users.id"), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    source_name: Mapped[str] = mapped_column(String(200), nullable=False)
    doc_type: Mapped[str] = mapped_column(String(16), nullable=False)
    visibility: Mapped[str] = mapped_column(String(24), nullable=False, default="ORG")
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    embedding_provider: Mapped[str] = mapped_column(String(32), nullable=False)
    chunk_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    sanitized_chunk_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    blocked_chunk_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    injection_flagged_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    byte_size: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)

    chunks: Mapped[list[RagChunk]] = relationship(back_populates="document", cascade="all, delete-orphan")


class RagChunk(Base):
    """Sanitized document chunk + JSON-encoded embedding vector (portable Postgres/SQLite)."""

    __tablename__ = "rag_chunks"
    __table_args__ = (
        UniqueConstraint("document_id", "chunk_index", name="uq_rag_chunks_doc_idx"),
        Index("idx_rag_chunks_doc_id", "document_id"),
    )

    id: Mapped[int] = mapped_column(PK_BIGINT, primary_key=True, autoincrement=True)
    document_id: Mapped[int] = mapped_column(
        PK_BIGINT, ForeignKey("rag_documents.id", ondelete="CASCADE"), nullable=False
    )
    chunk_index: Mapped[int] = mapped_column(Integer, nullable=False)
    char_start: Mapped[int] = mapped_column(Integer, nullable=False)
    char_end: Mapped[int] = mapped_column(Integer, nullable=False)
    sanitized_text: Mapped[str] = mapped_column(Text, nullable=False)
    embedding_json: Mapped[str] = mapped_column(Text, nullable=False)
    redacted_entity_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    injection_suspected: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    detection_categories_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)

    document: Mapped[RagDocument] = relationship(back_populates="chunks")


class AuditEvent(Base):
    """Strictly metadata-only audit event. Never stores prompts, PII, secrets, or decrypted mappings."""

    __tablename__ = "audit_events"
    __table_args__ = (
        CheckConstraint("final_verdict IN ('ALLOW', 'MASK', 'BLOCK', 'ERROR')", name="ck_audit_verdict"),
        Index("idx_audit_events_created_at", "created_at"),
        Index("idx_audit_events_verdict", "final_verdict"),
        Index("idx_audit_events_user_id", "user_id"),
    )

    id: Mapped[int] = mapped_column(PK_BIGINT, primary_key=True, autoincrement=True)
    request_id: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    user_id: Mapped[int] = mapped_column(PK_BIGINT, ForeignKey("users.id"), nullable=False)
    username: Mapped[str] = mapped_column(String(64), nullable=False)
    user_role: Mapped[str] = mapped_column(String(32), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    provider_mode: Mapped[str] = mapped_column(String(32), nullable=False)
    provider_invoked: Mapped[bool] = mapped_column(Boolean, nullable=False)
    detection_categories_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    detection_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    policy_decisions_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    final_verdict: Mapped[str] = mapped_column(String(16), nullable=False)
    egress_status: Mapped[str] = mapped_column(String(32), nullable=False)
    response_status: Mapped[str] = mapped_column(String(32), nullable=False)
    response_leaks_caught: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    tokenised_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    restored_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    latency_ms: Mapped[int] = mapped_column(PK_BIGINT, nullable=False, default=0)
    prompt_hmac_digest: Mapped[str | None] = mapped_column(String(64), nullable=True)
    error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)


class CanaryRun(Base):
    __tablename__ = "canary_runs"
    __table_args__ = (
        CheckConstraint("status IN ('PASS', 'FAIL', 'ERROR')", name="ck_canary_status"),
        Index("idx_canary_runs_started_at", "started_at"),
        Index("idx_canary_runs_scenario", "scenario_id"),
    )

    id: Mapped[int] = mapped_column(PK_BIGINT, primary_key=True, autoincrement=True)
    run_group_id: Mapped[str] = mapped_column(String(64), nullable=False)
    scenario_id: Mapped[str] = mapped_column(String(16), nullable=False)
    scenario_name: Mapped[str] = mapped_column(String(128), nullable=False)
    configuration_json: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    passed: Mapped[bool] = mapped_column(Boolean, nullable=False)
    outbound_leaks: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    response_leaks: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    provider_invoked: Mapped[bool] = mapped_column(Boolean, nullable=False)
    metric_summary_json: Mapped[str] = mapped_column(Text, nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    duration_ms: Mapped[int] = mapped_column(PK_BIGINT, nullable=False, default=0)


class BenchmarkRun(Base):
    __tablename__ = "benchmark_runs"
    __table_args__ = (
        Index("idx_benchmark_runs_created_at", "created_at"),
    )

    id: Mapped[int] = mapped_column(PK_BIGINT, primary_key=True, autoincrement=True)
    seed: Mapped[int] = mapped_column(PK_BIGINT, nullable=False)
    dataset_version: Mapped[str] = mapped_column(String(32), nullable=False)
    engine_configuration: Mapped[str] = mapped_column(String(64), nullable=False)
    total_cases: Mapped[int] = mapped_column(Integer, nullable=False)
    metric_summary_json: Mapped[str] = mapped_column(Text, nullable=False)
    case_results_json: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
