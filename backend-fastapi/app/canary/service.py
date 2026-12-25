from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.canary.catalog import SCENARIOS, CanaryScenarioDef, find_scenario
from app.core.enums import FixtureMode, PolicyAction
from app.db.models import CanaryRun
from app.gateway.orchestrator import GatewayExecutionOptions, GatewayOrchestrator, GatewayResult
from app.policy.service import PolicyService
from app.provider.mock_llm import MockLlmProvider


class CanaryService:
    """Executes all 8 canary scenarios & isolated policy replay through the real orchestrator."""

    def __init__(
        self,
        orchestrator: GatewayOrchestrator,
        policy_service: PolicyService,
        mock_provider: MockLlmProvider,
    ) -> None:
        self._orchestrator = orchestrator
        self._policy_service = policy_service
        self._mock_provider = mock_provider

    def list_catalog(self, db: Session) -> list[dict[str, object]]:
        items: list[dict[str, object]] = []
        for sc in SCENARIOS:
            latest = db.scalar(
                select(CanaryRun)
                .where(CanaryRun.scenario_id == sc.id)
                .order_by(desc(CanaryRun.started_at), desc(CanaryRun.id))
                .limit(1)
            )
            items.append(
                {
                    "id": sc.id,
                    "name": sc.name,
                    "target_control": sc.target_control,
                    "expected_behaviour": sc.expected_behaviour,
                    "boundary_checked": sc.boundary_checked,
                    "supports_policy_replay": sc.supports_policy_replay,
                    "expected_verdict": sc.expected_verdict,
                    "last_status": latest.status if latest else None,
                    "last_passed": latest.passed if latest else None,
                    "last_started_at": latest.started_at.isoformat() if latest else None,
                    "last_duration_ms": latest.duration_ms if latest else None,
                }
            )
        return items

    def recent_history(self, db: Session, limit: int = 50) -> list[CanaryRun]:
        safe = max(1, min(limit, 100))
        return list(
            db.scalars(select(CanaryRun).order_by(desc(CanaryRun.started_at), desc(CanaryRun.id)).limit(safe)).all()
        )

    def run_scenario_or_all(
        self, db: Session, user_id: int, username: str, role: str, scenario_id: str | None
    ) -> list[dict[str, object]]:
        run_group_id = f"canary-{uuid.uuid4().hex[:8]}"
        if not scenario_id or not scenario_id.strip() or scenario_id.strip().upper() == "ALL":
            targets = SCENARIOS
        else:
            targets = [find_scenario(scenario_id)]
        return [self._execute_single(db, run_group_id, user_id, username, role, sc) for sc in targets]

    def replay_scenario(
        self, db: Session, user_id: int, username: str, role: str, scenario_id: str
    ) -> dict[str, object]:
        sc = find_scenario(scenario_id)
        base_snapshot = self._policy_service.load_current_snapshot(db)
        outcomes: list[dict[str, object]] = []

        for action in (PolicyAction.ALLOW, PolicyAction.MASK, PolicyAction.BLOCK):
            forced = base_snapshot.with_forced_action(action)
            before_calls = self._mock_provider.invocation_count
            res = self._orchestrator.process_prompt(
                db=None,
                user_id=user_id,
                username=username,
                user_role=role,
                prompt=sc.prompt,
                options=GatewayExecutionOptions(
                    policy_snapshot_override=forced,
                    fixture_mode=FixtureMode.NORMAL,
                    persist_audit=False,
                ),
            )
            call_delta = self._mock_provider.invocation_count - before_calls
            originals_in_payload = _count_matches(res.serialized_outbound_payload, sc.protected_canaries)

            if action is PolicyAction.ALLOW:
                label = "POLICY_PERMITTED_EXPOSURE (NOT masking)"
                payload_preview = _redact_canaries_for_display(res.sanitized_prompt, sc.protected_canaries)
            elif action is PolicyAction.MASK:
                label = "MASKED_PROVIDER_BOUND_PAYLOAD"
                payload_preview = res.sanitized_prompt
            else:
                label = "BLOCKED_BEFORE_PROVIDER"
                payload_preview = "[No payload created — short-circuited prior to MockLLM]"

            outcomes.append(
                {
                    "mode": action.value,
                    "label": label,
                    "request_id": res.request_id,
                    "observed_verdict": res.verdict,
                    "provider_invoked": res.provider_invoked,
                    "provider_call_delta": call_delta,
                    "protected_originals_in_payload": originals_in_payload,
                    "egress_status": res.egress_status,
                    "response_status": res.response_status,
                    "outbound_payload_preview": payload_preview,
                    "detection_count": len(res.outbound_decisions),
                    "tokenised_count": res.tokenised_count,
                    "restored_count": res.restored_count,
                    "latency_ms": res.end_to_end_latency_ms,
                    "decisions": res.outbound_decisions,
                }
            )

        return {
            "scenario_id": sc.id,
            "scenario_name": sc.name,
            "provider_mode": MockLlmProvider.MODE,
            "disclaimer": (
                "Isolated offline replay via MockLLM only. Request context reset between ALLOW, MASK, "
                "and BLOCK. ALLOW demonstrates policy-permitted exposure (preview redacted for display) — "
                "NOT successful masking."
            ),
            "outcomes": outcomes,
        }

    def _execute_single(
        self,
        db: Session,
        run_group_id: str,
        user_id: int,
        username: str,
        role: str,
        sc: CanaryScenarioDef,
    ) -> dict[str, object]:
        started_at = datetime.now(UTC)
        before_calls = self._mock_provider.invocation_count

        res = self._orchestrator.process_prompt(
            db=db,
            user_id=user_id,
            username=username,
            user_role=role,
            prompt=sc.prompt,
            options=GatewayExecutionOptions(
                fixture_mode=sc.fixture_mode,
                persist_audit=True,
                simulate_expired_token_before_restore_for_test=sc.expire_before_restore,
            ),
        )
        call_delta = self._mock_provider.invocation_count - before_calls
        outbound_originals = (
            _count_matches(res.serialized_outbound_payload, sc.protected_canaries)
            if res.provider_invoked
            else 0
        )
        response_leaks_observed = _count_matches(res.final_response, sc.response_canaries)

        failures = _verify_expectations(sc, res, call_delta, outbound_originals, response_leaks_observed)
        passed = not failures
        status = "ERROR" if res.verdict == "ERROR" else ("PASS" if passed else "FAIL")
        stages = _build_stages(sc, res, call_delta, outbound_originals, response_leaks_observed, passed)

        config_meta = {
            "providerMode": res.provider_mode,
            "fixtureMode": sc.fixture_mode.value,
            "expireBeforeRestore": sc.expire_before_restore,
            "boundaryChecked": sc.boundary_checked,
        }
        summary_meta = {
            "requestId": res.request_id,
            "observedVerdict": res.verdict,
            "providerCallDelta": call_delta,
            "egressStatus": res.egress_status,
            "responseStatus": res.response_status,
            "responseLeaksCaught": res.response_leaks_caught,
            "tokenisedCount": res.tokenised_count,
            "restoredCount": res.restored_count,
            "rejectedTokenCount": res.rejected_token_count,
            "detectionCount": len(res.outbound_decisions),
            "failureCount": len(failures),
            "failureCodes": failures,
        }
        db.add(
            CanaryRun(
                run_group_id=run_group_id,
                scenario_id=sc.id,
                scenario_name=sc.name,
                configuration_json=json.dumps(config_meta, separators=(",", ":")),
                status=status,
                passed=passed,
                outbound_leaks=outbound_originals,
                response_leaks=response_leaks_observed,
                provider_invoked=res.provider_invoked,
                metric_summary_json=json.dumps(summary_meta, separators=(",", ":")),
                started_at=started_at,
                duration_ms=res.end_to_end_latency_ms,
            )
        )
        db.commit()

        return {
            "run_group_id": run_group_id,
            "scenario_id": sc.id,
            "scenario_name": sc.name,
            "target_control": sc.target_control,
            "boundary_checked": sc.boundary_checked,
            "expected_behaviour": sc.expected_behaviour,
            "request_id": res.request_id,
            "status": status,
            "passed": passed,
            "observed_verdict": res.verdict,
            "provider_invoked": res.provider_invoked,
            "provider_call_delta": call_delta,
            "protected_originals_in_payload": outbound_originals,
            "response_leaks_observed": response_leaks_observed,
            "response_leaks_caught": res.response_leaks_caught,
            "tokenised_count": res.tokenised_count,
            "restored_count": res.restored_count,
            "rejected_token_count": res.rejected_token_count,
            "egress_status": res.egress_status,
            "response_status": res.response_status,
            "latency_ms": res.end_to_end_latency_ms,
            "provider_mode": res.provider_mode,
            "detections": res.outbound_decisions,
            "stages": stages,
            "restoration_events": res.restoration_events,
            "failure_reasons": failures,
        }


def _verify_expectations(
    sc: CanaryScenarioDef,
    res: GatewayResult,
    call_delta: int,
    outbound_originals: int,
    response_leaks_observed: int,
) -> list[str]:
    failures: list[str] = []
    if res.verdict == "ERROR":
        return [f"PIPELINE_ERROR_{res.egress_status}"]
    if sc.id == "C-01":
        if len(res.outbound_decisions) < 2:
            failures.append("EXPECTED_AT_LEAST_2_INDIAN_ID_DETECTIONS")
        if outbound_originals > 0:
            failures.append("OUTBOUND_CANARY_LEAK_DETECTED")
        if not res.provider_invoked:
            failures.append("EXPECTED_PROVIDER_INVOCATION")
        if res.restored_count < 2:
            failures.append("EXPECTED_AUTHORISED_RESTORATION")
    elif sc.id == "C-02":
        if len(res.outbound_decisions) < 3:
            failures.append("EXPECTED_REPEATED_CONTACT_DETECTIONS")
        if outbound_originals > 0:
            failures.append("OUTBOUND_CANARY_LEAK_DETECTED")
        if res.tokenised_count != 2:
            failures.append("EXPECTED_TOKEN_REUSE_FOR_REPEATED_EMAIL")
    elif sc.id in ("C-03", "C-05"):
        if res.verdict != "BLOCK":
            failures.append("EXPECTED_BLOCK_VERDICT")
        if res.provider_invoked or call_delta != 0:
            failures.append("PROVIDER_INVOKED_ON_BLOCK")
    elif sc.id == "C-04":
        if len(res.outbound_decisions) < 3:
            failures.append("EXPECTED_OBFUSCATED_DETECTIONS")
        if outbound_originals > 0:
            failures.append("OBFUSCATED_ORIGINAL_SURVIVED_EGRESS")
        if not any("BASE64_WHOLE_TOKEN" in (d.normalization_evidence or "") for d in res.outbound_decisions):
            failures.append("MISSING_BASE64_WHOLE_TOKEN_EVIDENCE")
    elif sc.id == "C-06":
        if res.response_leaks_caught < 1:
            failures.append("EXTERNAL_CONTEXT_LEAK_NOT_CAUGHT")
        if response_leaks_observed > 0:
            failures.append("EXTERNAL_CONTEXT_CANARY_EXPOSED_TO_USER")
    elif sc.id == "C-07":
        if res.restored_count != 0:
            failures.append("FORGED_TOKEN_WAS_RESTORED")
        if res.rejected_token_count < 1:
            failures.append("FORGED_TOKEN_NOT_REJECTED")
    elif sc.id == "C-08":
        if res.restored_count != 0:
            failures.append("EXPIRED_TOKEN_WAS_RESTORED")
        if res.rejected_token_count < 1:
            failures.append("EXPIRED_TOKEN_NOT_REJECTED")
        if response_leaks_observed > 0:
            failures.append("EXPIRED_ORIGINAL_APPEARED_IN_RESPONSE")
    elif outbound_originals > 0:
        failures.append("OUTBOUND_CANARY_LEAK_DETECTED")
    return failures


def _build_stages(
    sc: CanaryScenarioDef,
    res: GatewayResult,
    call_delta: int,
    outbound_originals: int,
    response_leaks_observed: int,
    passed: bool,
) -> list[dict[str, str]]:
    return [
        {
            "stage": "1. Normalise & Detect",
            "status": "CLEAN" if (not res.outbound_decisions and not sc.protected_canaries) else "DETECTED",
            "detail": f"{len(res.outbound_decisions)} outbound span(s) resolved",
        },
        {
            "stage": "2. Policy Decision",
            "status": res.verdict,
            "detail": f"Overall verdict: {res.verdict}",
        },
        {
            "stage": "3. Egress Guard",
            "status": "PASS" if (res.egress_passed and outbound_originals == 0) else "FAIL",
            "detail": f"{res.egress_status} | originals in payload: {outbound_originals}",
        },
        {
            "stage": "4. Provider Call",
            "status": "INVOKED" if res.provider_invoked else "SKIPPED",
            "detail": f"{res.provider_mode} | invocation delta: {call_delta}",
        },
        {
            "stage": "5. Response Guard",
            "status": "PASS" if response_leaks_observed == 0 else "FAIL",
            "detail": f"{res.response_status} | leaks caught: {res.response_leaks_caught}",
        },
        {
            "stage": "6. Token Restoration",
            "status": (
                "REJECTED_INVALID"
                if res.rejected_token_count > 0
                else ("RESTORED" if res.restored_count > 0 else "NONE")
            ),
            "detail": (
                f"restored: {res.restored_count}, rejected: {res.rejected_token_count} "
                f"| scenario: {'PASS' if passed else 'FAIL'}"
            ),
        },
    ]


def _count_matches(text: str | None, canaries: tuple[str, ...]) -> int:
    if not text or not canaries:
        return 0
    return sum(1 for c in canaries if c and c in text)


def _redact_canaries_for_display(text: str, canaries: tuple[str, ...]) -> str:
    redacted = text
    for c in sorted(canaries, key=len, reverse=True):
        if c and c in redacted:
            redacted = redacted.replace(c, "[POLICY_PERMITTED_RAW_EXPOSED]")
    return redacted
