from __future__ import annotations

import logging
import time
import uuid
from dataclasses import dataclass, field

from sqlalchemy.orm import Session

from app.audit.service import AuditHmacService, AuditRecordInput, AuditService
from app.core.enums import EntityCategory, FixtureMode, PolicyAction
from app.detection.engine import DetectionEngine
from app.detection.models import DetectionConfig
from app.policy.engine import PolicyEngine
from app.policy.models import PolicyDecision, PolicyRuleSnapshot
from app.policy.service import PolicyService
from app.provider.mock_llm import AiProvider, ProviderRequest
from app.security.guards import EgressGuard, ResponseGuard, RestorationEvent
from app.tokenization.vault import TokenEntryMeta, TokenVault

logger = logging.getLogger("aegisai.gateway")


@dataclass(frozen=True)
class DecisionSummary:
    category: str
    start_offset: int
    end_offset: int
    span_length: int
    action: str
    display_ordinal: str | None
    placeholder: str | None
    validator_status: str
    normalization_evidence: str
    reason: str
    overlap_match_count: int


@dataclass(frozen=True)
class GatewayResult:
    request_id: str
    verdict: str
    provider_mode: str
    provider_invoked: bool
    sanitized_prompt: str
    serialized_outbound_payload: str
    egress_passed: bool
    egress_status: str
    known_originals_leaked: int
    response_status: str
    response_leaks_caught: int
    final_response: str
    tokenised_count: int
    restored_count: int
    rejected_token_count: int
    detector_latency_ms: int
    gateway_latency_ms: int
    end_to_end_latency_ms: int
    prompt_hmac_digest: str
    outbound_decisions: list[DecisionSummary]
    response_decisions: list[PolicyDecision]
    restoration_events: list[RestorationEvent]


@dataclass(frozen=True)
class GatewayExecutionOptions:
    policy_snapshot_override: PolicyRuleSnapshot | None = None
    vault_override: TokenVault | None = None
    fixture_mode: FixtureMode = FixtureMode.NORMAL
    persist_audit: bool = True
    inject_sanitization_defect_for_test: bool = False
    simulate_expired_token_before_restore_for_test: bool = False
    extra_protected_originals: tuple[str, ...] = field(default_factory=tuple)


class GatewayOrchestrator:
    """Fail-closed outbound, fail-safe inbound per-request security pipeline."""

    def __init__(
        self,
        detection_engine: DetectionEngine,
        policy_engine: PolicyEngine,
        policy_service: PolicyService,
        default_vault: TokenVault,
        egress_guard: EgressGuard,
        response_guard: ResponseGuard,
        ai_provider: AiProvider,
        audit_service: AuditService,
        hmac_service: AuditHmacService,
        max_prompt_chars: int = 8000,
        max_response_chars: int = 16000,
    ) -> None:
        self._detection_engine = detection_engine
        self._policy_engine = policy_engine
        self._policy_service = policy_service
        self._default_vault = default_vault
        self._egress_guard = egress_guard
        self._response_guard = response_guard
        self._ai_provider = ai_provider
        self._audit_service = audit_service
        self._hmac_service = hmac_service
        self._max_prompt_chars = max_prompt_chars
        self._max_response_chars = max_response_chars

    def process_prompt(
        self,
        db: Session | None,
        user_id: int,
        username: str,
        user_role: str,
        prompt: str,
        options: GatewayExecutionOptions | None = None,
    ) -> GatewayResult:
        opts = options or GatewayExecutionOptions()
        start_ns = time.perf_counter_ns()
        request_id = f"req-{uuid.uuid4()}"

        if not prompt or not prompt.strip():
            raise ValueError("Prompt must not be empty.")
        if len(prompt) > self._max_prompt_chars:
            raise ValueError(f"Prompt exceeds maximum allowed length of {self._max_prompt_chars} characters.")

        vault = opts.vault_override or self._default_vault
        prompt_digest = self._hmac_service.compute_digest_hex(prompt)

        try:
            if opts.policy_snapshot_override is not None:
                snapshot = opts.policy_snapshot_override
            else:
                if db is None:
                    raise RuntimeError("Database session unavailable for policy loading.")
                snapshot = self._policy_service.load_current_snapshot(db)

            det_res = self._detection_engine.detect(
                prompt, DetectionConfig.full_engine(), snapshot.restricted_terms
            )
            ev = self._policy_engine.evaluate(det_res.detections, snapshot)

            # BLOCK short-circuits strictly before tokenisation & provider call
            if ev.overall_action is PolicyAction.BLOCK:
                e2e_ms = _elapsed_ms(start_ns)
                det_ms = _ns_to_ms(det_res.detector_latency_ns)
                summaries = _build_summaries(ev.decisions, {})
                if opts.persist_audit and db is not None:
                    self._audit_service.record(
                        db,
                        AuditRecordInput(
                            request_id, user_id, username, user_role, self._ai_provider.mode, False,
                            ev.decisions, "BLOCK", "BLOCKED_PRE_PROVIDER", "NOT_INVOKED",
                            0, 0, 0, e2e_ms, prompt_digest, None,
                        ),
                    )
                logger.info("Gateway BLOCK [requestId=%s, detections=%s, latencyMs=%s]", request_id, len(ev.decisions), e2e_ms)
                return GatewayResult(
                    request_id, "BLOCK", self._ai_provider.mode, False,
                    "[Blocked before provider invocation — no outbound payload prepared]",
                    "", True, "BLOCKED_PRE_PROVIDER", 0,
                    "NOT_INVOKED", 0,
                    f"[Protectial Gateway] Request blocked by policy before calling the AI provider. "
                    f"Detected {ev.blocked_count} blocking finding(s).",
                    0, 0, 0, det_ms, e2e_ms, e2e_ms, prompt_digest,
                    summaries, [], [],
                )

            # Request-scoped AES-256-GCM tokenisation with repeat reuse within request
            sorted_decisions = sorted(ev.decisions, key=lambda d: d.start_offset)
            token_cache: dict[str, TokenEntryMeta] = {}
            ordinal_counters: dict[EntityCategory, int] = {}
            decision_tokens: dict[int, TokenEntryMeta] = {}
            protected_originals: list[str] = list(opts.extra_protected_originals)

            mask_idx = 0
            for idx, d in enumerate(sorted_decisions):
                if d.action is not PolicyAction.MASK:
                    continue
                original_value = prompt[d.start_offset : d.end_offset]
                protected_originals.append(original_value)
                if opts.inject_sanitization_defect_for_test and mask_idx == 0:
                    mask_idx += 1
                    continue
                cache_key = f"{d.primary_category.value}|{original_value}"
                meta = token_cache.get(cache_key)
                if meta is None:
                    nxt = ordinal_counters.get(d.primary_category, 0) + 1
                    ordinal_counters[d.primary_category] = nxt
                    display_ord = f"{d.primary_category.value}_{nxt}"
                    meta = vault.store(request_id, user_id, d.primary_category, original_value, display_ord)
                    token_cache[cache_key] = meta
                decision_tokens[idx] = meta
                mask_idx += 1

            sanitized_prompt = _build_sanitized_prompt(prompt, sorted_decisions, decision_tokens)
            summaries = _build_summaries(sorted_decisions, decision_tokens)
            permit_allow = snapshot.forced_override_action is PolicyAction.ALLOW or (
                ev.masked_count == 0 and ev.allowed_count > 0 and ev.blocked_count == 0
            )
            issued_placeholders = {m.placeholder for m in token_cache.values()}

            egress_res = self._egress_guard.verify(
                request_id, sanitized_prompt, protected_originals, issued_placeholders, snapshot, permit_allow
            )
            gateway_pre_ms = _elapsed_ms(start_ns)

            if not egress_res.passed:
                vault.purge_request(request_id)
                e2e_ms = _elapsed_ms(start_ns)
                if opts.persist_audit and db is not None:
                    self._audit_service.record(
                        db,
                        AuditRecordInput(
                            request_id, user_id, username, user_role, self._ai_provider.mode, False,
                            sorted_decisions, "ERROR", egress_res.status, "NOT_INVOKED",
                            0, len(token_cache), 0, e2e_ms, prompt_digest, "EGRESS_GUARD_FAILURE",
                        ),
                    )
                logger.warning(
                    "Gateway EGRESS_FAIL [requestId=%s, status=%s, leaked=%s, residual=%s]",
                    request_id, egress_res.status, egress_res.known_originals_leaked, egress_res.residual_detections,
                )
                return GatewayResult(
                    request_id, "ERROR", self._ai_provider.mode, False,
                    "[Withheld by Egress Guard]",
                    "[REDACTED_FAILED_PAYLOAD]" if egress_res.serialized_payload else "",
                    False, egress_res.status, egress_res.known_originals_leaked,
                    "NOT_INVOKED", 0,
                    "[Protectial Egress Guard] Transmission halted because a protected value or residual sensitive entity survived sanitisation.",
                    len(token_cache), 0, 0,
                    _ns_to_ms(det_res.detector_latency_ns), gateway_pre_ms, e2e_ms,
                    prompt_digest, summaries, [], [],
                )

            provider_resp = self._ai_provider.generate(
                ProviderRequest(request_id, sanitized_prompt, opts.fixture_mode)
            )

            if opts.simulate_expired_token_before_restore_for_test:
                vault.purge_request(request_id)

            resp_res = self._response_guard.inspect_and_restore(
                provider_resp.content, request_id, user_id, snapshot, vault, self._max_response_chars
            )

            if not resp_res.delivered:
                verdict = "BLOCK"
            elif ev.masked_count > 0 or resp_res.response_leaks_caught > 0:
                verdict = "MASK"
            else:
                verdict = "ALLOW"

            e2e_ms = _elapsed_ms(start_ns)
            if opts.persist_audit and db is not None:
                self._audit_service.record(
                    db,
                    AuditRecordInput(
                        request_id, user_id, username, user_role, provider_resp.provider_mode, True,
                        sorted_decisions, verdict, egress_res.status, resp_res.status,
                        resp_res.response_leaks_caught, len(token_cache), resp_res.restored_count,
                        e2e_ms, prompt_digest, None if resp_res.delivered else resp_res.status,
                    ),
                )

            return GatewayResult(
                request_id, verdict, provider_resp.provider_mode, True,
                sanitized_prompt, egress_res.serialized_payload,
                True, egress_res.status, 0,
                resp_res.status, resp_res.response_leaks_caught,
                resp_res.final_response,
                len(token_cache), resp_res.restored_count, resp_res.rejected_token_count,
                _ns_to_ms(det_res.detector_latency_ns), gateway_pre_ms, e2e_ms,
                prompt_digest, summaries, resp_res.response_decisions, resp_res.restoration_events,
            )
        except ValueError:
            raise
        except Exception as exc:
            vault.purge_request(request_id)
            e2e_ms = _elapsed_ms(start_ns)
            logger.error("Gateway fail-closed error [requestId=%s, type=%s]", request_id, type(exc).__name__)
            if opts.persist_audit and db is not None:
                try:
                    self._audit_service.record(
                        db,
                        AuditRecordInput(
                            request_id, user_id, username, user_role, self._ai_provider.mode, False,
                            [], "ERROR", "FAIL_CLOSED_ERROR", "NOT_INVOKED",
                            0, 0, 0, e2e_ms, prompt_digest, "GATEWAY_FAIL_CLOSED",
                        ),
                    )
                except Exception as audit_exc:
                    logger.warning(
                        "Fail-closed audit write failed [requestId=%s, type=%s]",
                        request_id,
                        type(audit_exc).__name__,
                    )
            return GatewayResult(
                request_id, "ERROR", self._ai_provider.mode, False,
                "[Withheld — fail-closed]", "",
                False, "FAIL_CLOSED_ERROR", 0,
                "NOT_INVOKED", 0,
                "[Protectial Gateway] Request failed closed because a required security control was unavailable.",
                0, 0, 0, 0, e2e_ms, e2e_ms, prompt_digest, [], [], [],
            )


def _build_sanitized_prompt(
    original: str,
    sorted_decisions: list[PolicyDecision],
    decision_tokens: dict[int, TokenEntryMeta],
) -> str:
    out = original
    for idx in range(len(sorted_decisions) - 1, -1, -1):
        d = sorted_decisions[idx]
        meta = decision_tokens.get(idx)
        if d.action is PolicyAction.MASK and meta is not None:
            out = out[: d.start_offset] + meta.placeholder + out[d.end_offset :]
    return out


def _build_summaries(
    decisions: list[PolicyDecision],
    decision_tokens: dict[int, TokenEntryMeta],
) -> list[DecisionSummary]:
    summaries: list[DecisionSummary] = []
    for idx, d in enumerate(decisions):
        meta = decision_tokens.get(idx)
        summaries.append(
            DecisionSummary(
                category=d.primary_category.value,
                start_offset=d.start_offset,
                end_offset=d.end_offset,
                span_length=d.end_offset - d.start_offset,
                action=d.action.value,
                display_ordinal=meta.display_ordinal if meta else None,
                placeholder=meta.placeholder if meta else None,
                validator_status=d.validator_status,
                normalization_evidence=d.normalization_evidence,
                reason=d.reason,
                overlap_match_count=len(d.evidence),
            )
        )
    return summaries


def _elapsed_ms(start_ns: int) -> int:
    return max(0, (time.perf_counter_ns() - start_ns) // 1_000_000)


def _ns_to_ms(ns: int) -> int:
    return max(0, round(ns / 1_000_000.0))
