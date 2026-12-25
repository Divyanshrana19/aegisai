from __future__ import annotations

import logging
import time
import uuid
from dataclasses import dataclass, field

from sqlalchemy.orm import Session

from app.audit.service import AuditHmacService, AuditRecordInput, AuditService
from app.core.enums import EntityCategory, FixtureMode, PolicyAction
from app.core.logging import request_id_ctx
from app.core.metrics import MetricsCollector
from app.detection.engine import DetectionEngine
from app.detection.models import DetectionConfig
from app.policy.engine import PolicyEngine
from app.policy.models import PolicyDecision, PolicyRuleSnapshot
from app.policy.service import PolicyService
from app.provider.base import AiProvider, ProviderError, ProviderRequest
from app.provider.registry import ProviderRegistry
from app.rag.service import RetrievedChunk, format_untrusted_context_block
from app.security.guards import EgressGuard, ResponseGuard, RestorationEvent
from app.tokenization.vault import TokenEntryMeta, TokenVault
from app.tools.registry import GovernedToolRegistry, ToolDecision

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
class StageTimings:
    detection_ms: float = 0.0
    policy_ms: float = 0.0
    tokenization_ms: float = 0.0
    egress_ms: float = 0.0
    provider_ms: float = 0.0
    response_guard_ms: float = 0.0
    total_ms: float = 0.0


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
    is_mock: bool = True
    model: str = "mock-offline-v1"
    error_code: str | None = None
    prompt_tokens: int = 0
    completion_tokens: int = 0
    rag_sources: list[dict[str, object]] = field(default_factory=list)
    tool_decisions: list[dict[str, object]] = field(default_factory=list)
    stage_timings: StageTimings = field(default_factory=StageTimings)


@dataclass(frozen=True)
class GatewayExecutionOptions:
    policy_snapshot_override: PolicyRuleSnapshot | None = None
    vault_override: TokenVault | None = None
    provider_name: str | None = None
    model_override: str | None = None
    fixture_mode: FixtureMode = FixtureMode.NORMAL
    persist_audit: bool = True
    inject_sanitization_defect_for_test: bool = False
    simulate_expired_token_before_restore_for_test: bool = False
    extra_protected_originals: tuple[str, ...] = field(default_factory=tuple)
    rag_chunks: tuple[RetrievedChunk, ...] = ()
    enable_governed_tools: bool = False


class GatewayOrchestrator:
    """Fail-closed outbound, fail-safe inbound 16-step per-request security pipeline."""

    def __init__(
        self,
        detection_engine: DetectionEngine,
        policy_engine: PolicyEngine,
        policy_service: PolicyService,
        default_vault: TokenVault,
        egress_guard: EgressGuard,
        response_guard: ResponseGuard,
        ai_provider: AiProvider | None = None,
        audit_service: AuditService | None = None,
        hmac_service: AuditHmacService | None = None,
        max_prompt_chars: int = 8000,
        max_response_chars: int = 16000,
        provider_registry: ProviderRegistry | None = None,
        tool_registry: GovernedToolRegistry | None = None,
        metrics: MetricsCollector | None = None,
    ) -> None:
        self._detection_engine = detection_engine
        self._policy_engine = policy_engine
        self._policy_service = policy_service
        self._default_vault = default_vault
        self._egress_guard = egress_guard
        self._response_guard = response_guard
        if provider_registry is not None:
            self._registry = provider_registry
        elif ai_provider is not None:
            self._registry = ProviderRegistry({ai_provider.mode: ai_provider}, default_provider=ai_provider.mode)
        else:
            raise ValueError("Either provider_registry or ai_provider is required.")
        self._audit_service = audit_service or AuditService()
        self._hmac_service = hmac_service
        self._max_prompt_chars = max_prompt_chars
        self._max_response_chars = max_response_chars
        self._tool_registry = tool_registry
        self._metrics = metrics or MetricsCollector()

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
        token_ctx = request_id_ctx.set(request_id)
        self._metrics.inc("requests_total")

        if not prompt or not prompt.strip():
            request_id_ctx.reset(token_ctx)
            raise ValueError("Prompt must not be empty.")
        if len(prompt) > self._max_prompt_chars:
            request_id_ctx.reset(token_ctx)
            raise ValueError(f"Prompt exceeds maximum allowed length of {self._max_prompt_chars} characters.")

        vault = opts.vault_override or self._default_vault
        prompt_digest = self._hmac_service.compute_digest_hex(prompt) if self._hmac_service else ""
        selected_mode = (opts.provider_name or self._registry.default_provider).upper()

        try:
            # Fail closed on policy load
            if opts.policy_snapshot_override is not None:
                snapshot = opts.policy_snapshot_override
            else:
                if db is None:
                    raise RuntimeError("Database session unavailable for policy loading.")
                snapshot = self._policy_service.load_current_snapshot(db)

            # Resolve provider explicitly (does NOT invoke provider yet)
            try:
                provider = self._registry.get(opts.provider_name)
                selected_mode = provider.mode
            except ProviderError as p_err:
                return self._record_provider_error(
                    db, request_id, user_id, username, user_role, selected_mode,
                    prompt_digest, start_ns, p_err, opts.persist_audit,
                )

            # Steps 4-5: Normalize & detect
            t0 = time.perf_counter_ns()
            det_res = self._detection_engine.detect(
                prompt,
                DetectionConfig.full_engine(),
                snapshot.restricted_terms,
                snapshot.custom_patterns,
            )
            det_ms_f = (time.perf_counter_ns() - t0) / 1_000_000.0
            self._metrics.observe_ms("detection", det_ms_f)

            # Step 6: Policy evaluation
            t0 = time.perf_counter_ns()
            ev = self._policy_engine.evaluate(det_res.detections, snapshot)
            pol_ms_f = (time.perf_counter_ns() - t0) / 1_000_000.0
            self._metrics.observe_ms("policy", pol_ms_f)

            # Step 7: BLOCK short-circuits strictly before tokenisation & provider invocation
            if ev.overall_action is PolicyAction.BLOCK:
                total_ms_f = (time.perf_counter_ns() - start_ns) / 1_000_000.0
                e2e_ms = int(max(0, total_ms_f))
                summaries = _build_summaries(ev.decisions, {})
                self._metrics.inc("verdict_block")
                self._metrics.observe_ms("total", total_ms_f)
                if opts.persist_audit and db is not None:
                    self._audit_service.record(
                        db,
                        AuditRecordInput(
                            request_id, user_id, username, user_role, provider.mode, False,
                            ev.decisions, "BLOCK", "BLOCKED_PRE_PROVIDER", "NOT_INVOKED",
                            0, 0, 0, e2e_ms, prompt_digest, None,
                        ),
                    )
                logger.info("Gateway BLOCK [detections=%s, latencyMs=%s]", len(ev.decisions), e2e_ms)
                return GatewayResult(
                    request_id, "BLOCK", provider.mode, False,
                    "[Blocked before provider invocation — no outbound payload prepared]",
                    "", True, "BLOCKED_PRE_PROVIDER", 0,
                    "NOT_INVOKED", 0,
                    f"[Protectial Gateway] Request blocked by policy before calling the AI provider. "
                    f"Detected {ev.blocked_count} blocking finding(s).",
                    0, 0, 0, int(round(det_ms_f)), e2e_ms, e2e_ms, prompt_digest,
                    summaries, [], [],
                    is_mock=provider.is_mock, model=opts.model_override or provider.default_model,
                    stage_timings=StageTimings(det_ms_f, pol_ms_f, 0.0, 0.0, 0.0, 0.0, total_ms_f),
                )

            # Step 7b: Request-scoped AES-256-GCM tokenization
            t0 = time.perf_counter_ns()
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
                    meta = vault.store(
                        request_id, user_id, d.primary_category, original_value, f"{d.primary_category.value}_{nxt}"
                    )
                    token_cache[cache_key] = meta
                decision_tokens[idx] = meta
                mask_idx += 1

            sanitized_prompt = _build_sanitized_prompt(prompt, sorted_decisions, decision_tokens)
            summaries = _build_summaries(sorted_decisions, decision_tokens)
            tok_ms_f = (time.perf_counter_ns() - t0) / 1_000_000.0
            self._metrics.observe_ms("tokenization", tok_ms_f)

            # Step 8: Optional RAG untrusted context (re-inspected by EgressGuard!)
            rag_sources = [
                {
                    "documentId": c.document_id,
                    "chunkIndex": c.chunk_index,
                    "title": c.title,
                    "sourceName": c.source_name,
                    "score": c.score,
                    "injectionSuspected": c.injection_suspected,
                    "redactedEntityCount": c.redacted_entity_count,
                }
                for c in opts.rag_chunks
            ]
            system_instruction = format_untrusted_context_block(list(opts.rag_chunks)) if opts.rag_chunks else ""
            # Check combined outbound text (prompt + any retrieved context)
            combined_outbound = (
                f"{sanitized_prompt}\n\n{system_instruction}" if system_instruction else sanitized_prompt
            )

            permit_allow = snapshot.forced_override_action is PolicyAction.ALLOW or (
                ev.masked_count == 0 and ev.allowed_count > 0 and ev.blocked_count == 0
            )
            issued_placeholders = {m.placeholder for m in token_cache.values()}

            # Step 9: EgressGuard against exact serialized payload
            t0 = time.perf_counter_ns()
            egress_res = self._egress_guard.verify(
                request_id, combined_outbound, protected_originals, issued_placeholders, snapshot, permit_allow
            )
            eg_ms_f = (time.perf_counter_ns() - t0) / 1_000_000.0
            self._metrics.observe_ms("egress", eg_ms_f)
            gateway_pre_ms = _elapsed_ms(start_ns)

            if not egress_res.passed:
                vault.purge_request(request_id)
                total_ms_f = (time.perf_counter_ns() - start_ns) / 1_000_000.0
                e2e_ms = int(max(0, total_ms_f))
                self._metrics.inc("egress_failures")
                self._metrics.inc("verdict_error")
                if opts.persist_audit and db is not None:
                    self._audit_service.record(
                        db,
                        AuditRecordInput(
                            request_id, user_id, username, user_role, provider.mode, False,
                            sorted_decisions, "ERROR", egress_res.status, "NOT_INVOKED",
                            0, len(token_cache), 0, e2e_ms, prompt_digest, "EGRESS_GUARD_FAILURE",
                        ),
                    )
                logger.warning(
                    "Gateway EGRESS_FAIL [status=%s, leaked=%s, residual=%s]",
                    egress_res.status, egress_res.known_originals_leaked, egress_res.residual_detections,
                )
                return GatewayResult(
                    request_id, "ERROR", provider.mode, False,
                    "[Withheld by Egress Guard]",
                    "[REDACTED_FAILED_PAYLOAD]" if egress_res.serialized_payload else "",
                    False, egress_res.status, egress_res.known_originals_leaked,
                    "NOT_INVOKED", 0,
                    "[Protectial Egress Guard] Transmission halted because a protected value or residual sensitive entity survived sanitisation.",
                    len(token_cache), 0, 0,
                    int(round(det_ms_f)), gateway_pre_ms, e2e_ms, prompt_digest,
                    summaries, [], [],
                    is_mock=provider.is_mock, model=opts.model_override or provider.default_model,
                    error_code="EGRESS_GUARD_FAILURE",
                    rag_sources=rag_sources,
                    stage_timings=StageTimings(det_ms_f, pol_ms_f, tok_ms_f, eg_ms_f, 0.0, 0.0, total_ms_f),
                )

            # Step 10: Invoke selected provider (NO silent fallback to a different provider!)
            tools_defs = (
                self._tool_registry.definitions()
                if opts.enable_governed_tools and self._tool_registry is not None
                else ()
            )
            t0 = time.perf_counter_ns()
            self._metrics.inc("provider_calls")
            try:
                provider_resp = provider.generate(
                    ProviderRequest(
                        request_id=request_id,
                        sanitized_prompt=sanitized_prompt,
                        fixture_mode=opts.fixture_mode,
                        system_instruction=system_instruction,
                        model=opts.model_override,
                        tools=tools_defs,
                    )
                )
            except ProviderError as p_err:
                vault.purge_request(request_id)
                return self._record_provider_error(
                    db, request_id, user_id, username, user_role, provider.mode,
                    prompt_digest, start_ns, p_err, opts.persist_audit,
                    provider_invoked=True, summaries=summaries,
                    det_ms=det_ms_f, pol_ms=pol_ms_f, tok_ms=tok_ms_f, eg_ms=eg_ms_f,
                    tokenised_count=len(token_cache),
                )
            prov_ms_f = (time.perf_counter_ns() - t0) / 1_000_000.0
            self._metrics.observe_ms("provider", prov_ms_f)

            # Optional test hook for Canary C-08
            if opts.simulate_expired_token_before_restore_for_test:
                vault.purge_request(request_id)

            # Step 11-14: Governed tool-call validation (if provider requested tools)
            tool_decisions_out: list[dict[str, object]] = []
            if provider_resp.tool_calls and self._tool_registry is not None and db is not None:
                for tc in provider_resp.tool_calls:
                    td: ToolDecision = self._tool_registry.evaluate_and_execute(
                        db, tc, user_id=user_id, user_role=user_role, request_blocked=False
                    )
                    self._metrics.inc("tool_allowed" if td.allowed else "tool_rejected")
                    tool_decisions_out.append(
                        {
                            "toolName": td.tool_name,
                            "allowed": td.allowed,
                            "status": td.status,
                            "reason": td.reason,
                            "output": td.sanitized_output,
                        }
                    )

            # Step 11-15: ResponseGuard strictly BEFORE restoration
            t0 = time.perf_counter_ns()
            resp_res = self._response_guard.inspect_and_restore(
                provider_resp.content, request_id, user_id, snapshot, vault, self._max_response_chars
            )
            rg_ms_f = (time.perf_counter_ns() - t0) / 1_000_000.0
            self._metrics.observe_ms("response_guard", rg_ms_f)

            if resp_res.response_leaks_caught > 0:
                self._metrics.inc("response_leaks_caught", resp_res.response_leaks_caught)

            if not resp_res.delivered:
                verdict = "BLOCK"
                self._metrics.inc("verdict_block")
            elif ev.masked_count > 0 or resp_res.response_leaks_caught > 0:
                verdict = "MASK"
                self._metrics.inc("verdict_mask")
            else:
                verdict = "ALLOW"
                self._metrics.inc("verdict_allow")

            total_ms_f = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            e2e_ms = int(max(0, total_ms_f))
            self._metrics.observe_ms("total", total_ms_f)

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
                int(round(det_ms_f)), gateway_pre_ms, e2e_ms, prompt_digest,
                summaries, resp_res.response_decisions, resp_res.restoration_events,
                is_mock=provider_resp.is_mock,
                model=provider_resp.model,
                prompt_tokens=provider_resp.usage.prompt_tokens,
                completion_tokens=provider_resp.usage.completion_tokens,
                rag_sources=rag_sources,
                tool_decisions=tool_decisions_out,
                stage_timings=StageTimings(det_ms_f, pol_ms_f, tok_ms_f, eg_ms_f, prov_ms_f, rg_ms_f, total_ms_f),
            )
        except ValueError:
            raise
        except Exception as exc:
            vault.purge_request(request_id)
            total_ms_f = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            e2e_ms = int(max(0, total_ms_f))
            self._metrics.inc("verdict_error")
            logger.error("Gateway fail-closed error [type=%s]", type(exc).__name__)
            if opts.persist_audit and db is not None:
                try:
                    self._audit_service.record(
                        db,
                        AuditRecordInput(
                            request_id, user_id, username, user_role, selected_mode, False,
                            [], "ERROR", "FAIL_CLOSED_ERROR", "NOT_INVOKED",
                            0, 0, 0, e2e_ms, prompt_digest, "GATEWAY_FAIL_CLOSED",
                        ),
                    )
                except Exception as audit_exc:
                    logger.warning("Fail-closed audit write failed [type=%s]", type(audit_exc).__name__)
            return GatewayResult(
                request_id, "ERROR", selected_mode, False,
                "[Withheld — fail-closed]", "",
                False, "FAIL_CLOSED_ERROR", 0,
                "NOT_INVOKED", 0,
                "[Protectial Gateway] Request failed closed because a required security control was unavailable.",
                0, 0, 0, 0, e2e_ms, e2e_ms, prompt_digest, [], [], [],
                error_code="GATEWAY_FAIL_CLOSED",
                stage_timings=StageTimings(total_ms=total_ms_f),
            )
        finally:
            request_id_ctx.reset(token_ctx)

    def _record_provider_error(
        self,
        db: Session | None,
        request_id: str,
        user_id: int,
        username: str,
        user_role: str,
        provider_mode: str,
        prompt_digest: str,
        start_ns: int,
        p_err: ProviderError,
        persist_audit: bool,
        *,
        provider_invoked: bool = False,
        summaries: list[DecisionSummary] | None = None,
        det_ms: float = 0.0,
        pol_ms: float = 0.0,
        tok_ms: float = 0.0,
        eg_ms: float = 0.0,
        tokenised_count: int = 0,
    ) -> GatewayResult:
        total_ms_f = (time.perf_counter_ns() - start_ns) / 1_000_000.0
        e2e_ms = int(max(0, total_ms_f))
        self._metrics.inc("provider_errors")
        self._metrics.inc("verdict_error")
        if persist_audit and db is not None:
            try:
                self._audit_service.record(
                    db,
                    AuditRecordInput(
                        request_id, user_id, username, user_role, provider_mode, provider_invoked,
                        [], "ERROR", "PROVIDER_UNAVAILABLE", "PROVIDER_ERROR",
                        0, tokenised_count, 0, e2e_ms, prompt_digest, p_err.code.value,
                    ),
                )
            except Exception as audit_exc:
                logger.warning("Provider-error audit write failed [type=%s]", type(audit_exc).__name__)
        return GatewayResult(
            request_id, "ERROR", provider_mode, provider_invoked,
            "[Provider call failed — no silent fallback performed]", "",
            True, "PROVIDER_ERROR", 0,
            p_err.code.value, 0,
            f"[Protectial Gateway] Provider error ({p_err.code.value}): {p_err}",
            tokenised_count, 0, 0,
            int(round(det_ms)), e2e_ms, e2e_ms, prompt_digest,
            summaries or [], [], [],
            is_mock=(provider_mode == "MOCK_LLM"),
            error_code=p_err.code.value,
            stage_timings=StageTimings(det_ms, pol_ms, tok_ms, eg_ms, 0.0, 0.0, total_ms_f),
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
    return [
        DecisionSummary(
            category=d.primary_category.value,
            start_offset=d.start_offset,
            end_offset=d.end_offset,
            span_length=d.end_offset - d.start_offset,
            action=d.action.value,
            display_ordinal=decision_tokens[idx].display_ordinal if idx in decision_tokens else None,
            placeholder=decision_tokens[idx].placeholder if idx in decision_tokens else None,
            validator_status=d.validator_status,
            normalization_evidence=d.normalization_evidence,
            reason=d.reason,
            overlap_match_count=len(d.evidence),
        )
        for idx, d in enumerate(decisions)
    ]


def _elapsed_ms(start_ns: int) -> int:
    return max(0, (time.perf_counter_ns() - start_ns) // 1_000_000)
