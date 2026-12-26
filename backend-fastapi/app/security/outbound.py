"""Reusable outbound privacy-sanitization boundary for ALL external AI processing.

Used by:
- Main AI provider requests (`GatewayOrchestrator`)
- RAG document chunk ingestion (`RagService.ingest_document`)
- RAG query embedding requests (`RagService.search`)
- Governed tool arguments and outputs (`GovernedToolRegistry`)
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Literal

from app.core.enums import EntityCategory, PolicyAction
from app.detection.engine import DetectionEngine
from app.detection.models import DetectionConfig
from app.policy.engine import PolicyEngine
from app.policy.models import PolicyDecision, PolicyRuleSnapshot
from app.security.guards import EgressCheckResult, EgressGuard
from app.tokenization.vault import TokenEntryMeta, TokenVault

RedactMode = Literal["REDACT", "TOKENIZE"]


@dataclass(frozen=True)
class OutboundSanitizationResult:
    allowed: bool
    verdict: str  # "ALLOW" | "MASK" | "BLOCK" | "ERROR"
    sanitized_text: str
    egress: EgressCheckResult
    decisions: list[PolicyDecision]
    protected_originals: list[str]
    token_cache: dict[str, TokenEntryMeta] = field(default_factory=dict)
    decision_tokens: dict[int, TokenEntryMeta] = field(default_factory=dict)
    masked_count: int = 0
    blocked_count: int = 0
    allowed_count: int = 0
    detection_ms: float = 0.0
    policy_ms: float = 0.0
    transform_ms: float = 0.0
    egress_ms: float = 0.0
    error_reason: str | None = None


class OutboundSanitizer:
    """Single fail-closed pipeline: detect -> policy -> transform -> egress guard."""

    def __init__(
        self,
        detection_engine: DetectionEngine,
        policy_engine: PolicyEngine,
        egress_guard: EgressGuard,
    ) -> None:
        self._detection_engine = detection_engine
        self._policy_engine = policy_engine
        self._egress_guard = egress_guard

    def sanitize(
        self,
        text: str,
        snapshot: PolicyRuleSnapshot,
        *,
        request_id: str,
        user_id: int = 0,
        redact_mode: RedactMode = "REDACT",
        token_vault: TokenVault | None = None,
        detection_config: DetectionConfig | None = None,
        extra_protected_originals: tuple[str, ...] = (),
        extra_outbound_suffix: str = "",
        inject_sanitization_defect_for_test: bool = False,
    ) -> OutboundSanitizationResult:
        det_cfg = detection_config or DetectionConfig.full_engine()
        if redact_mode == "TOKENIZE" and token_vault is None:
            return _fail_closed("TokenVault required for TOKENIZE mode.", "SANITATION_CONFIG_ERROR")

        # 1. Detect (fail closed on any exception, including CustomPatternTimeoutError)
        t0 = time.perf_counter_ns()
        try:
            det_res = self._detection_engine.detect(
                text, det_cfg, snapshot.restricted_terms, snapshot.custom_patterns
            )
        except Exception as exc:
            return _fail_closed(f"Detection failure ({type(exc).__name__}).", "DETECTION_FAILURE")
        det_ms = (time.perf_counter_ns() - t0) / 1_000_000.0

        # 2. Evaluate policy (fail closed on any exception)
        t0 = time.perf_counter_ns()
        try:
            ev = self._policy_engine.evaluate(det_res.detections, snapshot)
        except Exception as exc:
            return _fail_closed(f"Policy evaluation failure ({type(exc).__name__}).", "POLICY_FAILURE")
        pol_ms = (time.perf_counter_ns() - t0) / 1_000_000.0

        sorted_decisions = sorted(ev.decisions, key=lambda d: d.start_offset)

        # 3. BLOCK short-circuits strictly before transformation or outbound invocation
        if ev.overall_action is PolicyAction.BLOCK:
            blocked_egress = EgressCheckResult(False, "BLOCKED_PRE_PROVIDER", 0, 0, "")
            return OutboundSanitizationResult(
                allowed=False,
                verdict="BLOCK",
                sanitized_text="",
                egress=blocked_egress,
                decisions=sorted_decisions,
                protected_originals=[],
                blocked_count=ev.blocked_count,
                masked_count=ev.masked_count,
                allowed_count=ev.allowed_count,
                detection_ms=det_ms,
                policy_ms=pol_ms,
            )

        # 4. Transform all MASK spans
        t0 = time.perf_counter_ns()
        token_cache: dict[str, TokenEntryMeta] = {}
        decision_tokens: dict[int, TokenEntryMeta] = {}
        protected_originals: list[str] = list(extra_protected_originals)
        ordinal_counters: dict[EntityCategory, int] = {}

        try:
            out = text
            if redact_mode == "TOKENIZE":
                assert token_vault is not None
                mask_idx = 0
                for idx, d in enumerate(sorted_decisions):
                    if d.action is not PolicyAction.MASK:
                        continue
                    orig = text[d.start_offset : d.end_offset]
                    protected_originals.append(orig)
                    if inject_sanitization_defect_for_test and mask_idx == 0:
                        mask_idx += 1
                        continue
                    cache_key = f"{d.primary_category.value}|{orig}"
                    meta = token_cache.get(cache_key)
                    if meta is None:
                        nxt = ordinal_counters.get(d.primary_category, 0) + 1
                        ordinal_counters[d.primary_category] = nxt
                        meta = token_vault.store(
                            request_id, user_id, d.primary_category, orig, f"{d.primary_category.value}_{nxt}"
                        )
                        token_cache[cache_key] = meta
                    decision_tokens[idx] = meta
                    mask_idx += 1
                for idx in range(len(sorted_decisions) - 1, -1, -1):
                    d = sorted_decisions[idx]
                    meta = decision_tokens.get(idx)
                    if d.action is PolicyAction.MASK and meta is not None:
                        out = out[: d.start_offset] + meta.placeholder + out[d.end_offset :]
            else:
                # Irreversible redaction (used by RAG chunks, embeddings, tool outputs)
                for idx in range(len(sorted_decisions) - 1, -1, -1):
                    d = sorted_decisions[idx]
                    if d.action is not PolicyAction.MASK:
                        continue
                    orig = text[d.start_offset : d.end_offset]
                    protected_originals.append(orig)
                    out = out[: d.start_offset] + f"[REDACTED_{d.primary_category.value}]" + out[d.end_offset :]
        except Exception as exc:
            if token_vault is not None and redact_mode == "TOKENIZE":
                token_vault.purge_request(request_id)
            return _fail_closed(f"Transformation failure ({type(exc).__name__}).", "TRANSFORMATION_FAILURE")
        transform_ms = (time.perf_counter_ns() - t0) / 1_000_000.0

        # 5. EgressGuard against the exact serialized outbound payload
        permit_allow = snapshot.forced_override_action is PolicyAction.ALLOW or (
            ev.masked_count == 0 and ev.allowed_count > 0 and ev.blocked_count == 0
        )
        issued_placeholders = {m.placeholder for m in token_cache.values()}
        combined_outbound = f"{out}\n\n{extra_outbound_suffix}" if extra_outbound_suffix else out

        t0 = time.perf_counter_ns()
        try:
            egress = self._egress_guard.verify(
                request_id,
                combined_outbound,
                protected_originals,
                issued_placeholders,
                snapshot,
                permit_allow,
            )
        except Exception as exc:
            if token_vault is not None and redact_mode == "TOKENIZE":
                token_vault.purge_request(request_id)
            return _fail_closed(f"Egress inspection failure ({type(exc).__name__}).", "EGRESS_FAILURE")
        eg_ms = (time.perf_counter_ns() - t0) / 1_000_000.0

        if not egress.passed:
            if token_vault is not None and redact_mode == "TOKENIZE":
                token_vault.purge_request(request_id)
            return OutboundSanitizationResult(
                allowed=False,
                verdict="ERROR",
                sanitized_text="",
                egress=egress,
                decisions=sorted_decisions,
                protected_originals=protected_originals,
                token_cache=token_cache,
                decision_tokens=decision_tokens,
                masked_count=ev.masked_count,
                blocked_count=ev.blocked_count,
                allowed_count=ev.allowed_count,
                detection_ms=det_ms,
                policy_ms=pol_ms,
                transform_ms=transform_ms,
                egress_ms=eg_ms,
                error_reason=egress.status,
            )

        verdict = "MASK" if ev.masked_count > 0 else "ALLOW"
        return OutboundSanitizationResult(
            allowed=True,
            verdict=verdict,
            sanitized_text=out,
            egress=egress,
            decisions=sorted_decisions,
            protected_originals=protected_originals,
            token_cache=token_cache,
            decision_tokens=decision_tokens,
            masked_count=ev.masked_count,
            blocked_count=ev.blocked_count,
            allowed_count=ev.allowed_count,
            detection_ms=det_ms,
            policy_ms=pol_ms,
            transform_ms=transform_ms,
            egress_ms=eg_ms,
        )


def _fail_closed(reason: str, status: str) -> OutboundSanitizationResult:
    return OutboundSanitizationResult(
        allowed=False,
        verdict="ERROR",
        sanitized_text="",
        egress=EgressCheckResult(False, status, 0, 0, ""),
        decisions=[],
        protected_originals=[],
        error_reason=reason,
    )
