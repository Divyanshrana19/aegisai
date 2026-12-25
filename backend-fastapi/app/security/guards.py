from __future__ import annotations

import json
from dataclasses import dataclass

from app.core.enums import PolicyAction
from app.detection.checksums import strip_separators
from app.detection.engine import DetectionEngine
from app.detection.models import DetectionConfig
from app.policy.engine import PolicyEngine
from app.policy.models import PolicyDecision, PolicyRuleSnapshot
from app.tokenization.vault import PLACEHOLDER_PATTERN, TokenVault


@dataclass(frozen=True)
class EgressCheckResult:
    passed: bool
    status: str
    known_originals_leaked: int
    residual_detections: int
    serialized_payload: str

    def __str__(self) -> str:
        return (
            f"EgressCheckResult(passed={self.passed}, status={self.status}, "
            f"known_originals_leaked={self.known_originals_leaked}, "
            f"residual_detections={self.residual_detections})"
        )


@dataclass(frozen=True)
class RestorationEvent:
    placeholder: str
    status: str
    restored: bool
    category: str | None


@dataclass(frozen=True)
class ResponseGuardResult:
    delivered: bool
    status: str
    final_response: str
    response_leaks_caught: int
    restored_count: int
    rejected_token_count: int
    response_decisions: list[PolicyDecision]
    restoration_events: list[RestorationEvent]


class EgressGuard:
    """Checks the exact final serialized JSON payload before provider invocation."""

    def __init__(self, detection_engine: DetectionEngine, policy_engine: PolicyEngine) -> None:
        self._detection_engine = detection_engine
        self._policy_engine = policy_engine

    def verify(
        self,
        request_id: str,
        outbound_prompt: str,
        protected_originals: list[str],
        issued_placeholders: set[str],
        policy_snapshot: PolicyRuleSnapshot,
        permit_policy_allowed_exposure: bool,
    ) -> EgressCheckResult:
        try:
            serialized = json.dumps(
                {"requestId": request_id, "prompt": outbound_prompt or ""},
                ensure_ascii=False,
                separators=(",", ":"),
            )
        except Exception:
            return EgressCheckResult(False, "EGRESS_SERIALIZATION_ERROR", 0, 0, "")

        leaked_originals = 0
        if protected_originals:
            compact_serialized = strip_separators(serialized)
            for orig in protected_originals:
                if not orig:
                    continue
                if orig in serialized:
                    leaked_originals += 1
                else:
                    compact_orig = strip_separators(orig)
                    if len(compact_orig) >= 10 and compact_orig in compact_serialized:
                        leaked_originals += 1

        residual_count = 0
        if not permit_policy_allowed_exposure:
            # Exempt ONLY server-issued placeholders for this exact request
            scan_text = outbound_prompt or ""
            for ph in issued_placeholders:
                if ph:
                    scan_text = scan_text.replace(ph, " ")
            residual = self._detection_engine.detect(
                scan_text,
                DetectionConfig.full_engine(),
                policy_snapshot.restricted_terms,
                policy_snapshot.custom_patterns,
            )
            ev = self._policy_engine.evaluate(residual.detections, policy_snapshot)
            residual_count = ev.blocked_count + ev.masked_count

        if leaked_originals > 0:
            return EgressCheckResult(
                False, "EGRESS_BLOCKED_ORIGINAL_SURVIVED", leaked_originals, residual_count, serialized
            )
        if residual_count > 0:
            return EgressCheckResult(
                False, "EGRESS_BLOCKED_RESIDUAL_ENTITY", 0, residual_count, serialized
            )
        if permit_policy_allowed_exposure:
            return EgressCheckResult(True, "POLICY_PERMITTED_ALLOW", 0, 0, serialized)
        return EgressCheckResult(True, "EGRESS_VERIFIED_CLEAN", 0, 0, serialized)


class ResponseGuard:
    """Inbound guard: strictly scans provider output BEFORE authorised restoration."""

    def __init__(self, detection_engine: DetectionEngine, policy_engine: PolicyEngine) -> None:
        self._detection_engine = detection_engine
        self._policy_engine = policy_engine

    def inspect_and_restore(
        self,
        raw_provider_response: str | None,
        request_id: str,
        user_id: int,
        policy_snapshot: PolicyRuleSnapshot,
        token_vault: TokenVault,
        max_response_chars: int,
    ) -> ResponseGuardResult:
        try:
            if raw_provider_response is None:
                return ResponseGuardResult(True, "RESPONSE_EMPTY", "", 0, 0, 0, [], [])
            if len(raw_provider_response) > max_response_chars:
                return ResponseGuardResult(
                    False,
                    "RESPONSE_REJECTED_SIZE_LIMIT",
                    "[Protectial Response Guard] Provider response exceeded the configured size limit and was withheld.",
                    0, 0, 0, [], [],
                )

            ph_spans = [(m.start(), m.end()) for m in PLACEHOLDER_PATTERN.finditer(raw_provider_response)]
            detection_res = self._detection_engine.detect(
                raw_provider_response,
                DetectionConfig.full_engine(),
                policy_snapshot.restricted_terms,
                policy_snapshot.custom_patterns,
            )
            filtered = [
                d
                for d in detection_res.detections
                if d.category.value != "HIGH_ENTROPY_CANDIDATE"
                or not _is_inside_any_span(d.start_offset, d.end_offset, ph_spans)
            ]
            ev = self._policy_engine.evaluate(filtered, policy_snapshot)

            if ev.overall_action is PolicyAction.BLOCK:
                return ResponseGuardResult(
                    False,
                    "RESPONSE_BLOCKED_BY_POLICY",
                    "[Protectial Response Guard] Provider response was blocked because it contained policy-restricted sensitive content.",
                    ev.blocked_count + ev.masked_count,
                    0, 0,
                    ev.decisions,
                    [],
                )

            redacted = raw_provider_response
            leaks_caught = 0
            if ev.masked_count > 0:
                redacted = _apply_non_restorable_redactions(raw_provider_response, ev.decisions)
                leaks_caught = ev.masked_count

            events: list[RestorationEvent] = []
            restored_count = 0
            rejected_count = 0

            def _replace_placeholder(match: object) -> str:
                nonlocal restored_count, rejected_count
                placeholder = str(match.group(0))  # type: ignore[attr-defined]
                rr = token_vault.restore(placeholder, request_id, user_id)
                events.append(
                    RestorationEvent(
                        placeholder=placeholder,
                        status=rr.status,
                        restored=rr.restored,
                        category=rr.category.value if rr.category else None,
                    )
                )
                if rr.restored and rr.value is not None:
                    restored_count += 1
                    return rr.value
                rejected_count += 1
                return placeholder

            final_text = PLACEHOLDER_PATTERN.sub(_replace_placeholder, redacted)

            if leaks_caught > 0:
                status = "RESPONSE_MASKED_LEAK_CAUGHT"
            elif rejected_count > 0:
                status = "RESPONSE_UNRESOLVED_PLACEHOLDERS"
            elif restored_count > 0:
                status = "RESPONSE_INSPECTED_AND_RESTORED"
            else:
                status = "RESPONSE_INSPECTED_CLEAN"

            return ResponseGuardResult(
                True,
                status,
                final_text,
                leaks_caught,
                restored_count,
                rejected_count,
                ev.decisions,
                events,
            )
        except Exception:
            return ResponseGuardResult(
                False,
                "RESPONSE_GUARD_FAILURE",
                "[Protectial Response Guard] Response inspection failed safely. Output was withheld.",
                0, 0, 0, [], [],
            )


def _is_inside_any_span(start: int, end: int, spans: list[tuple[int, int]]) -> bool:
    return any(start >= lo and end <= hi for lo, hi in spans)


def _apply_non_restorable_redactions(text: str, decisions: list[PolicyDecision]) -> str:
    mask_decisions = sorted(
        (d for d in decisions if d.action is PolicyAction.MASK),
        key=lambda d: d.start_offset,
        reverse=True,
    )
    out = text
    for d in mask_decisions:
        marker = f"[REDACTED_{d.primary_category.value}]"
        out = out[: d.start_offset] + marker + out[d.end_offset :]
    return out
