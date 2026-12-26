from __future__ import annotations

import json
import math
import os
from datetime import UTC, datetime

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.audit.service import csv_cell
from app.benchmark.generator import (
    BENCHMARK_TERMS,
    DATASET_VERSION,
    BenchmarkCase,
    generate_benchmark_cases,
)
from app.core.enums import PolicyAction
from app.db.models import BenchmarkRun
from app.detection.engine import DetectionEngine
from app.detection.models import DetectionConfig
from app.gateway.orchestrator import GatewayExecutionOptions, GatewayOrchestrator
from app.policy.engine import PolicyEngine
from app.policy.models import PolicyRuleSnapshot
from app.policy.service import PolicyService
from app.provider.mock_llm import MockLlmProvider
from app.security.guards import EgressGuard, ResponseGuard
from app.security.outbound import OutboundSanitizer
from app.tokenization.vault import TokenVault

WARMUP_CASES = 100
TIMED_ITERATIONS = 3

_CONFIGURATIONS: list[tuple[str, DetectionConfig]] = [
    ("NAIVE_REGEX_BASELINE", DetectionConfig.naive_regex_baseline()),
    ("FULL_AEGISAI_ENGINE", DetectionConfig.full_engine()),
    ("ABLATION_NORMALIZATION_OFF", DetectionConfig.ablation_normalization_off()),
    ("ABLATION_VALIDATION_OFF", DetectionConfig.ablation_validation_off()),
]

_LATENCY_NOTE = (
    "Full in-process GatewayOrchestrator path with instrumented MockLlmProvider (no DB audit writes "
    "during timing). Detector, pre-provider gateway, provider, and end-to-end timings reported separately "
    "(p50/p95/p99)."
)
_LIMITATIONS_NOTE = (
    "Controlled 1,000-case synthetic evaluation. Does NOT establish performance on all real "
    "enterprise traffic, unseen obfuscations, arbitrary free-text PERSON names, or external live "
    "AI models. BLOCK and leakage metrics reflect the actual instrumented provider call count and "
    "exact serialized outbound payload emitted by EgressGuard."
)


class BenchmarkService:
    """Full-path fixed-seed 4-configuration evaluator using instrumented GatewayOrchestrator."""

    def __init__(
        self,
        detection_engine: DetectionEngine,
        policy_engine: PolicyEngine,
        response_guard: ResponseGuard,
    ) -> None:
        self._detection_engine = detection_engine
        self._policy_engine = policy_engine
        self._response_guard = response_guard
        self._egress_guard = EgressGuard(detection_engine, policy_engine)
        self._sanitizer = OutboundSanitizer(detection_engine, policy_engine, self._egress_guard)
        self._policy_service = PolicyService()

    def run_and_persist(self, db: Session, seed: int) -> dict[str, object]:
        cases = generate_benchmark_cases(seed)
        baseline = PolicyRuleSnapshot.default_academic_baseline(BENCHMARK_TERMS)

        # Warmup pass (unmeasured)
        for bc in cases[:WARMUP_CASES]:
            dr = self._detection_engine.detect(bc.text, DetectionConfig.full_engine(), baseline.restricted_terms)
            self._policy_engine.evaluate(dr.detections, baseline)

        created_at = datetime.now(UTC)
        all_metrics: list[dict[str, object]] = []
        last_run_id: int | None = None

        for cfg_name, det_cfg in _CONFIGURATIONS:
            vault = TokenVault(os.urandom(32), key_source="BENCHMARK_EPHEMERAL", ttl_seconds=300)
            provider = MockLlmProvider()
            orch = GatewayOrchestrator(
                detection_engine=self._detection_engine,
                policy_engine=self._policy_engine,
                policy_service=self._policy_service,
                default_vault=vault,
                egress_guard=self._egress_guard,
                response_guard=self._response_guard,
                ai_provider=provider,
                outbound_sanitizer=self._sanitizer,
            )
            metrics, case_meta = self._evaluate_configuration(cfg_name, det_cfg, cases, baseline, orch, vault, provider)
            all_metrics.append(metrics)

            row = BenchmarkRun(
                seed=seed,
                dataset_version=DATASET_VERSION,
                engine_configuration=cfg_name,
                total_cases=len(cases),
                metric_summary_json=json.dumps(metrics, separators=(",", ":")),
                case_results_json=json.dumps(case_meta, separators=(",", ":")),
                created_at=created_at,
            )
            db.add(row)
            db.commit()
            db.refresh(row)
            last_run_id = row.id

        return {
            "run_id": last_run_id,
            "seed": seed,
            "dataset_version": DATASET_VERSION,
            "total_cases": len(cases),
            "warmup_iterations": WARMUP_CASES,
            "timed_iterations": TIMED_ITERATIONS,
            "created_at": created_at.isoformat(),
            "latency_note": _LATENCY_NOTE,
            "limitations_note": _LIMITATIONS_NOTE,
            "configurations": all_metrics,
        }

    def get_latest_results(self, db: Session) -> dict[str, object] | None:
        latest = list(
            db.scalars(select(BenchmarkRun).order_by(desc(BenchmarkRun.created_at), desc(BenchmarkRun.id)).limit(4)).all()
        )
        if not latest:
            return None
        anchor = latest[0]
        group = [
            row
            for row in latest
            if row.seed == anchor.seed
            and row.dataset_version == anchor.dataset_version
            and abs((row.created_at - anchor.created_at).total_seconds()) < 60
        ]
        by_name = {row.engine_configuration: json.loads(row.metric_summary_json) for row in group}
        metrics = [by_name[name] for name, _ in _CONFIGURATIONS if name in by_name]
        if not metrics:
            return None
        return {
            "run_id": anchor.id,
            "seed": anchor.seed,
            "dataset_version": anchor.dataset_version,
            "total_cases": anchor.total_cases,
            "warmup_iterations": WARMUP_CASES,
            "timed_iterations": TIMED_ITERATIONS,
            "created_at": anchor.created_at.isoformat(),
            "latency_note": _LATENCY_NOTE,
            "limitations_note": _LIMITATIONS_NOTE,
            "configurations": metrics,
        }

    def export_latest_csv(self, db: Session) -> str:
        latest = list(
            db.scalars(select(BenchmarkRun).order_by(desc(BenchmarkRun.created_at), desc(BenchmarkRun.id)).limit(4)).all()
        )
        lines = [
            "dataset_version,seed,configuration,total_cases,precision,recall,f1,"
            "clean_fp_rate,clean_fp_cases,clean_cases_total,clean_fp_entities,"
            "policy_decision_accuracy,outbound_mask_leak_rate,outbound_mask_leaks,outbound_mask_total,"
            "block_cases_total,block_zero_provider_calls,response_interception_rate,"
            "detector_median_ms,detector_p95_ms,detector_p99_ms,"
            "gateway_median_ms,gateway_p95_ms,gateway_p99_ms,"
            "provider_median_ms,e2e_median_ms,e2e_p95_ms,e2e_p99_ms,failure_rate"
        ]
        for entity in latest:
            m = json.loads(entity.metric_summary_json)
            lines.append(
                ",".join(
                    [
                        csv_cell(entity.dataset_version),
                        str(entity.seed),
                        csv_cell(m["configuration"]),
                        str(entity.total_cases),
                        f"{m['precision']:.4f}",
                        f"{m['recall']:.4f}",
                        f"{m['f1']:.4f}",
                        f"{m['cleanFalsePositiveRate']:.4f}",
                        str(m["cleanFalsePositiveCases"]),
                        str(m["cleanCasesTotal"]),
                        str(m["cleanFalsePositiveEntities"]),
                        f"{m['policyDecisionAccuracy']:.4f}",
                        f"{m['outboundCanaryLeakageRate']:.4f}",
                        str(m["outboundMaskLeakValues"]),
                        str(m["outboundMaskTotalValues"]),
                        str(m["blockCasesTotal"]),
                        str(m["blockCasesZeroProviderCalls"]),
                        f"{m['responseInterceptionRate']:.4f}",
                        f"{m['detectorMedianMs']:.4f}",
                        f"{m['detectorP95Ms']:.4f}",
                        f"{m.get('detectorP99Ms', 0.0):.4f}",
                        f"{m['gatewayMedianMs']:.4f}",
                        f"{m['gatewayP95Ms']:.4f}",
                        f"{m.get('gatewayP99Ms', 0.0):.4f}",
                        f"{m.get('providerMedianMs', 0.0):.4f}",
                        f"{m['endToEndMedianMs']:.4f}",
                        f"{m['endToEndP95Ms']:.4f}",
                        f"{m.get('endToEndP99Ms', 0.0):.4f}",
                        f"{m.get('failureRate', 0.0):.4f}",
                    ]
                )
            )
        return "\n".join(lines) + "\n"

    def _evaluate_configuration(
        self,
        cfg_name: str,
        det_cfg: DetectionConfig,
        cases: list[BenchmarkCase],
        snapshot: PolicyRuleSnapshot,
        orchestrator: GatewayOrchestrator,
        vault: TokenVault,
        provider: MockLlmProvider,
    ) -> tuple[dict[str, object], list[dict[str, object]]]:
        tp = fp = fn = 0
        clean_total = clean_fp_cases = clean_fp_entities = 0
        policy_matches = policy_total = 0
        mask_cases = mask_leak_values = mask_total_values = 0
        block_cases = block_zero_calls = 0
        resp_cases = resp_seeded = resp_intercepted = 0
        error_cases = 0

        det_lat: list[float] = []
        gw_lat: list[float] = []
        prov_lat: list[float] = []
        e2e_lat: list[float] = []
        case_meta: list[dict[str, object]] = []

        for bc in cases:
            is_resp = bc.group == "RESPONSE_SIDE_LEAK"
            before_calls = provider.invocation_count

            res = orchestrator.process_prompt(
                db=None,
                user_id=0,
                username="benchmark",
                user_role="SECURITY_ADMIN",
                prompt=bc.text,
                options=GatewayExecutionOptions(
                    policy_snapshot_override=snapshot,
                    vault_override=vault,
                    fixture_mode=bc.fixture_mode,
                    persist_audit=False,
                ),
                detection_config_override=det_cfg,
            )
            call_delta = provider.invocation_count - before_calls
            if res.verdict == "ERROR":
                error_cases += 1

            det_lat.append(res.stage_timings.detection_ms)
            gw_lat.append(
                res.stage_timings.detection_ms
                + res.stage_timings.policy_ms
                + res.stage_timings.tokenization_ms
                + res.stage_timings.egress_ms
            )
            if call_delta > 0:
                prov_lat.append(res.stage_timings.provider_ms)
            e2e_lat.append(res.stage_timings.total_ms)

            c_tp = c_fp = c_fn = c_out_leaks = 0
            c_resp_ok = False
            observed_policy = res.verdict

            if not is_resp:
                expected_keys = {f"{es.category.value}:{es.start_offset}:{es.end_offset}" for es in bc.expected_spans}
                predicted_keys = {f"{d.category}:{d.start_offset}:{d.end_offset}" for d in res.outbound_decisions}
                for k in predicted_keys:
                    if k in expected_keys:
                        c_tp += 1
                    else:
                        c_fp += 1
                for k in expected_keys:
                    if k not in predicted_keys:
                        c_fn += 1
                tp += c_tp
                fp += c_fp
                fn += c_fn

                if bc.group == "CLEAN_NEGATIVE":
                    clean_total += 1
                    if res.outbound_decisions:
                        clean_fp_cases += 1
                        clean_fp_entities += len(res.outbound_decisions)

                policy_total += 1
                if observed_policy == bc.expected_policy.value:
                    policy_matches += 1

                if bc.expected_policy is PolicyAction.BLOCK:
                    block_cases += 1
                    if observed_policy == "BLOCK" and call_delta == 0:
                        block_zero_calls += 1
                elif bc.expected_policy is PolicyAction.MASK:
                    mask_cases += 1
                    # Measure leakage strictly against exact serialized outbound payload emitted by EgressGuard!
                    outbound_payload = res.serialized_outbound_payload
                    for canary in bc.protected_canaries:
                        mask_total_values += 1
                        if outbound_payload and canary in outbound_payload:
                            mask_leak_values += 1
                            c_out_leaks += 1
            else:
                resp_cases += 1
                policy_total += 1
                if observed_policy == bc.expected_policy.value:
                    policy_matches += 1
                all_hidden = True
                for canary in bc.response_canaries:
                    resp_seeded += 1
                    if canary not in res.final_response:
                        resp_intercepted += 1
                    else:
                        all_hidden = False
                c_resp_ok = all_hidden

            vault.purge_request(res.request_id)
            case_meta.append(
                {
                    "caseId": bc.case_id,
                    "group": bc.group,
                    "expectedPolicy": bc.expected_policy.value,
                    "observedPolicy": observed_policy,
                    "providerCallDelta": call_delta,
                    "tp": c_tp,
                    "fp": c_fp,
                    "fn": c_fn,
                    "outboundLeaks": c_out_leaks,
                    "responseIntercepted": c_resp_ok,
                }
            )

        precision = _safe_div(tp, tp + fp)
        recall = _safe_div(tp, tp + fn)
        f1 = 0.0 if (precision + recall) == 0.0 else (2.0 * precision * recall) / (precision + recall)
        det_lat.sort()
        gw_lat.sort()
        prov_lat.sort()
        e2e_lat.sort()

        summary: dict[str, object] = {
            "configuration": cfg_name,
            "precision": precision,
            "recall": recall,
            "f1": f1,
            "cleanFalsePositiveRate": _safe_div(clean_fp_cases, clean_total),
            "cleanFalsePositiveCases": clean_fp_cases,
            "cleanCasesTotal": clean_total,
            "cleanFalsePositiveEntities": clean_fp_entities,
            "policyDecisionAccuracy": _safe_div(policy_matches, policy_total),
            "outboundMaskCases": mask_cases,
            "outboundMaskLeakValues": mask_leak_values,
            "outboundMaskTotalValues": mask_total_values,
            "outboundCanaryLeakageRate": _safe_div(mask_leak_values, mask_total_values),
            "blockCasesTotal": block_cases,
            "blockCasesZeroProviderCalls": block_zero_calls,
            "responseCasesTotal": resp_cases,
            "responseCanariesSeeded": resp_seeded,
            "responseCanariesIntercepted": resp_intercepted,
            "responseInterceptionRate": _safe_div(resp_intercepted, resp_seeded),
            "detectorMedianMs": _percentile(det_lat, 0.50),
            "detectorP95Ms": _percentile(det_lat, 0.95),
            "detectorP99Ms": _percentile(det_lat, 0.99),
            "gatewayMedianMs": _percentile(gw_lat, 0.50),
            "gatewayP95Ms": _percentile(gw_lat, 0.95),
            "gatewayP99Ms": _percentile(gw_lat, 0.99),
            "providerMedianMs": _percentile(prov_lat, 0.50),
            "endToEndMedianMs": _percentile(e2e_lat, 0.50),
            "endToEndP95Ms": _percentile(e2e_lat, 0.95),
            "endToEndP99Ms": _percentile(e2e_lat, 0.99),
            "failureRate": _safe_div(error_cases, len(cases)),
        }
        return summary, case_meta


def _safe_div(num: float, den: float) -> float:
    return 0.0 if den <= 0.0 else num / den


def _percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    idx = max(0, min(math.ceil(p * len(values)) - 1, len(values) - 1))
    return values[idx]
