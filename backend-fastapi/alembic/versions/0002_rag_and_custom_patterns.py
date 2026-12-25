"""Add custom_patterns, rag_documents, and rag_chunks tables.

Revision ID: 0002_rag_and_custom_patterns
Revises: 0001_initial_schema
Create Date: 2026-12-25
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002_rag_and_custom_patterns"
down_revision: str | None = "0001_initial_schema"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _pk_type() -> sa.types.TypeEngine[int]:
    return sa.BigInteger().with_variant(sa.Integer(), "sqlite")


def upgrade() -> None:
    op.create_table(
        "custom_patterns",
        sa.Column("id", _pk_type(), primary_key=True, autoincrement=True),
        sa.Column("name", sa.String(64), nullable=False, unique=True),
        sa.Column("pattern", sa.String(160), nullable=False),
        sa.Column("action", sa.String(16), nullable=False),
        sa.Column("jurisdiction", sa.String(16), nullable=False, server_default=sa.text("'GLOBAL'")),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("description", sa.String(512), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("action IN ('ALLOW', 'MASK', 'BLOCK')", name="ck_custom_patterns_action"),
    )

    op.create_table(
        "rag_documents",
        sa.Column("id", _pk_type(), primary_key=True, autoincrement=True),
        sa.Column("owner_user_id", _pk_type(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("source_name", sa.String(200), nullable=False),
        sa.Column("doc_type", sa.String(16), nullable=False),
        sa.Column("visibility", sa.String(24), nullable=False, server_default=sa.text("'ORG'")),
        sa.Column("content_sha256", sa.String(64), nullable=False),
        sa.Column("embedding_provider", sa.String(32), nullable=False),
        sa.Column("chunk_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("sanitized_chunk_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("blocked_chunk_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("injection_flagged_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("byte_size", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("visibility IN ('PRIVATE', 'ORG', 'ADMIN_ONLY')", name="ck_rag_docs_visibility"),
        sa.CheckConstraint("doc_type IN ('TXT', 'MD', 'PDF')", name="ck_rag_docs_type"),
    )
    op.create_index("idx_rag_docs_owner", "rag_documents", ["owner_user_id"])
    op.create_index("idx_rag_docs_visibility", "rag_documents", ["visibility"])

    op.create_table(
        "rag_chunks",
        sa.Column("id", _pk_type(), primary_key=True, autoincrement=True),
        sa.Column(
            "document_id",
            _pk_type(),
            sa.ForeignKey("rag_documents.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("chunk_index", sa.Integer(), nullable=False),
        sa.Column("char_start", sa.Integer(), nullable=False),
        sa.Column("char_end", sa.Integer(), nullable=False),
        sa.Column("sanitized_text", sa.Text(), nullable=False),
        sa.Column("embedding_json", sa.Text(), nullable=False),
        sa.Column("redacted_entity_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("injection_suspected", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("detection_categories_json", sa.Text(), nullable=False, server_default=sa.text("'[]'")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("document_id", "chunk_index", name="uq_rag_chunks_doc_idx"),
    )
    op.create_index("idx_rag_chunks_doc_id", "rag_chunks", ["document_id"])


def downgrade() -> None:
    op.drop_index("idx_rag_chunks_doc_id", table_name="rag_chunks")
    op.drop_table("rag_chunks")
    op.drop_index("idx_rag_docs_visibility", table_name="rag_documents")
    op.drop_index("idx_rag_docs_owner", table_name="rag_documents")
    op.drop_table("rag_documents")
    op.drop_table("custom_patterns")
