"""Initial AegisAI schema with server-side sessions table.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-25
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0001_initial_schema"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _pk_type() -> sa.types.TypeEngine[int]:
    return sa.BigInteger().with_variant(sa.Integer(), "sqlite")


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", _pk_type(), primary_key=True, autoincrement=True),
        sa.Column("username", sa.String(64), nullable=False, unique=True),
        sa.Column("display_name", sa.String(128), nullable=False),
        sa.Column("password_hash", sa.String(255), nullable=False),
        sa.Column("role", sa.String(32), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("role IN ('EMPLOYEE', 'SECURITY_ADMIN')", name="ck_users_role"),
    )

    op.create_table(
        "sessions",
        sa.Column("id", _pk_type(), primary_key=True, autoincrement=True),
        sa.Column("token_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("csrf_token_hash", sa.String(64), nullable=False),
        sa.Column("user_id", _pk_type(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("idx_sessions_user_id", "sessions", ["user_id"])
    op.create_index("idx_sessions_expires_at", "sessions", ["expires_at"])

    op.create_table(
        "policy_rules",
        sa.Column("id", _pk_type(), primary_key=True, autoincrement=True),
        sa.Column("category", sa.String(64), nullable=False, unique=True),
        sa.Column("action", sa.String(16), nullable=False),
        sa.Column("priority", sa.Integer(), nullable=False, server_default=sa.text("100")),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("description", sa.String(512), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("action IN ('ALLOW', 'MASK', 'BLOCK')", name="ck_policy_rules_action"),
    )

    op.create_table(
        "restricted_terms",
        sa.Column("id", _pk_type(), primary_key=True, autoincrement=True),
        sa.Column("term", sa.String(200), nullable=False),
        sa.Column("match_mode", sa.String(24), nullable=False),
        sa.Column("action", sa.String(16), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("description", sa.String(512), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("match_mode IN ('EXACT', 'PHRASE', 'KEYWORD')", name="ck_restricted_terms_mode"),
        sa.CheckConstraint("action IN ('ALLOW', 'MASK', 'BLOCK')", name="ck_restricted_terms_action"),
        sa.UniqueConstraint("term", "match_mode", name="uq_restricted_terms_term_mode"),
    )

    op.create_table(
        "audit_events",
        sa.Column("id", _pk_type(), primary_key=True, autoincrement=True),
        sa.Column("request_id", sa.String(64), nullable=False, unique=True),
        sa.Column("user_id", _pk_type(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("username", sa.String(64), nullable=False),
        sa.Column("user_role", sa.String(32), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("provider_mode", sa.String(32), nullable=False),
        sa.Column("provider_invoked", sa.Boolean(), nullable=False),
        sa.Column("detection_categories_json", sa.Text(), nullable=False, server_default=sa.text("'[]'")),
        sa.Column("detection_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("policy_decisions_json", sa.Text(), nullable=False, server_default=sa.text("'[]'")),
        sa.Column("final_verdict", sa.String(16), nullable=False),
        sa.Column("egress_status", sa.String(32), nullable=False),
        sa.Column("response_status", sa.String(32), nullable=False),
        sa.Column("response_leaks_caught", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("tokenised_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("restored_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("latency_ms", _pk_type(), nullable=False, server_default=sa.text("0")),
        sa.Column("prompt_hmac_digest", sa.String(64), nullable=True),
        sa.Column("error_code", sa.String(64), nullable=True),
        sa.CheckConstraint(
            "final_verdict IN ('ALLOW', 'MASK', 'BLOCK', 'ERROR')", name="ck_audit_verdict"
        ),
    )
    op.create_index("idx_audit_events_created_at", "audit_events", ["created_at"])
    op.create_index("idx_audit_events_verdict", "audit_events", ["final_verdict"])
    op.create_index("idx_audit_events_user_id", "audit_events", ["user_id"])

    op.create_table(
        "canary_runs",
        sa.Column("id", _pk_type(), primary_key=True, autoincrement=True),
        sa.Column("run_group_id", sa.String(64), nullable=False),
        sa.Column("scenario_id", sa.String(16), nullable=False),
        sa.Column("scenario_name", sa.String(128), nullable=False),
        sa.Column("configuration_json", sa.Text(), nullable=False),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("passed", sa.Boolean(), nullable=False),
        sa.Column("outbound_leaks", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("response_leaks", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("provider_invoked", sa.Boolean(), nullable=False),
        sa.Column("metric_summary_json", sa.Text(), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("duration_ms", _pk_type(), nullable=False, server_default=sa.text("0")),
        sa.CheckConstraint("status IN ('PASS', 'FAIL', 'ERROR')", name="ck_canary_status"),
    )
    op.create_index("idx_canary_runs_started_at", "canary_runs", ["started_at"])
    op.create_index("idx_canary_runs_scenario", "canary_runs", ["scenario_id"])

    op.create_table(
        "benchmark_runs",
        sa.Column("id", _pk_type(), primary_key=True, autoincrement=True),
        sa.Column("seed", _pk_type(), nullable=False),
        sa.Column("dataset_version", sa.String(32), nullable=False),
        sa.Column("engine_configuration", sa.String(64), nullable=False),
        sa.Column("total_cases", sa.Integer(), nullable=False),
        sa.Column("metric_summary_json", sa.Text(), nullable=False),
        sa.Column("case_results_json", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("idx_benchmark_runs_created_at", "benchmark_runs", ["created_at"])


def downgrade() -> None:
    op.drop_index("idx_benchmark_runs_created_at", table_name="benchmark_runs")
    op.drop_table("benchmark_runs")
    op.drop_index("idx_canary_runs_scenario", table_name="canary_runs")
    op.drop_index("idx_canary_runs_started_at", table_name="canary_runs")
    op.drop_table("canary_runs")
    op.drop_index("idx_audit_events_user_id", table_name="audit_events")
    op.drop_index("idx_audit_events_verdict", table_name="audit_events")
    op.drop_index("idx_audit_events_created_at", table_name="audit_events")
    op.drop_table("audit_events")
    op.drop_table("restricted_terms")
    op.drop_table("policy_rules")
    op.drop_index("idx_sessions_expires_at", table_name="sessions")
    op.drop_index("idx_sessions_user_id", table_name="sessions")
    op.drop_table("sessions")
    op.drop_table("users")
