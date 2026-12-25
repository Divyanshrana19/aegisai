from __future__ import annotations

import json
from dataclasses import dataclass

from sqlalchemy import desc, or_, select
from sqlalchemy.orm import Session

from app.core.security import compute_hmac_sha256_hex
from app.db.models import AuditEvent
from app.policy.models import PolicyDecision


class AuditHmacService:
    """Computes HMAC-SHA-256 prompt digest using a key strictly separate from TokenVault."""

    def __init__(self, key_bytes: bytes, key_source: str = "EXPLICIT") -> None:
        if len(key_bytes) != 32:
            raise ValueError("Audit HMAC key must be exactly 32 bytes (256 bits).")
        self._key = bytes(key_bytes)
        self.key_source = key_source

    def compute_digest_hex(self, prompt: str) -> str:
        return compute_hmac_sha256_hex(self._key, prompt)


@dataclass(frozen=True)
class AuditRecordInput:
    request_id: str
    user_id: int
    username: str
    user_role: str
    provider_mode: str
    provider_invoked: bool
    decisions: list[PolicyDecision]
    final_verdict: str
    egress_status: str
    response_status: str
    response_leaks_caught: int
    tokenised_count: int
    restored_count: int
    latency_ms: int
    prompt_hmac_digest: str | None
    error_code: str | None


def csv_cell(value: object) -> str:
    safe = "" if value is None else str(value)
    if safe and safe[0] in ("=", "+", "-", "@", "\t", "\r"):
        safe = "'" + safe
    return '"' + safe.replace('"', '""') + '"'


class AuditService:
    """Persists and exports metadata-only audit events without raw prompts or PII."""

    def record(self, db: Session, item: AuditRecordInput) -> AuditEvent:
        counts: dict[str, int] = {}
        for d in item.decisions:
            counts[d.primary_category.value] = counts.get(d.primary_category.value, 0) + 1
        cat_counts = [{"category": k, "count": v} for k, v in counts.items()]

        decision_meta = [
            {
                "category": d.primary_category.value,
                "action": d.action.value,
                "startOffset": d.start_offset,
                "endOffset": d.end_offset,
                "spanLength": d.end_offset - d.start_offset,
                "validatorStatus": d.validator_status,
                "normalizationEvidence": d.normalization_evidence,
                "reason": d.reason,
            }
            for d in item.decisions
        ]

        entity = AuditEvent(
            request_id=item.request_id[:64],
            user_id=item.user_id,
            username=item.username[:64],
            user_role=item.user_role[:32],
            provider_mode=item.provider_mode[:32],
            provider_invoked=item.provider_invoked,
            detection_categories_json=json.dumps(cat_counts, separators=(",", ":")),
            detection_count=len(item.decisions),
            policy_decisions_json=json.dumps(decision_meta, separators=(",", ":")),
            final_verdict=item.final_verdict,
            egress_status=(item.egress_status or "UNKNOWN")[:32],
            response_status=(item.response_status or "UNKNOWN")[:32],
            response_leaks_caught=item.response_leaks_caught,
            tokenised_count=item.tokenised_count,
            restored_count=item.restored_count,
            latency_ms=max(0, item.latency_ms),
            prompt_hmac_digest=item.prompt_hmac_digest[:64] if item.prompt_hmac_digest else None,
            error_code=item.error_code[:64] if item.error_code else None,
        )
        db.add(entity)
        db.commit()
        db.refresh(entity)
        return entity

    def search(self, db: Session, verdict: str | None, query: str | None, limit: int = 100) -> list[AuditEvent]:
        safe_limit = max(1, min(limit, 500))
        stmt = select(AuditEvent)
        if verdict and verdict.strip() and verdict.strip().upper() != "ALL":
            stmt = stmt.where(AuditEvent.final_verdict == verdict.strip().upper())
        if query and query.strip():
            like = f"%{query.strip().lower()}%"
            stmt = stmt.where(
                or_(
                    AuditEvent.request_id.ilike(like),
                    AuditEvent.username.ilike(like),
                    AuditEvent.egress_status.ilike(like),
                    AuditEvent.response_status.ilike(like),
                    AuditEvent.detection_categories_json.ilike(like),
                )
            )
        stmt = stmt.order_by(desc(AuditEvent.created_at), desc(AuditEvent.id)).limit(safe_limit)
        return list(db.scalars(stmt).all())

    def export_metadata_csv(self, db: Session, verdict: str | None, query: str | None) -> str:
        rows = self.search(db, verdict, query, limit=500)
        lines = [
            "request_id,timestamp,username,user_role,provider_mode,provider_invoked,"
            "final_verdict,detection_count,detection_categories,egress_status,"
            "response_status,response_leaks_caught,tokenised_count,restored_count,"
            "latency_ms,prompt_hmac_digest,error_code"
        ]
        for e in rows:
            lines.append(
                ",".join(
                    [
                        csv_cell(e.request_id),
                        csv_cell(e.created_at.isoformat()),
                        csv_cell(e.username),
                        csv_cell(e.user_role),
                        csv_cell(e.provider_mode),
                        "true" if e.provider_invoked else "false",
                        csv_cell(e.final_verdict),
                        str(e.detection_count),
                        csv_cell(e.detection_categories_json),
                        csv_cell(e.egress_status),
                        csv_cell(e.response_status),
                        str(e.response_leaks_caught),
                        str(e.tokenised_count),
                        str(e.restored_count),
                        str(e.latency_ms),
                        csv_cell(e.prompt_hmac_digest or ""),
                        csv_cell(e.error_code or ""),
                    ]
                )
            )
        return "\n".join(lines) + "\n"
