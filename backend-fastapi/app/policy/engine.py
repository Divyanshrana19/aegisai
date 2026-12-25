from __future__ import annotations

from dataclasses import dataclass

from app.core.enums import EntityCategory, PolicyAction
from app.detection.models import Detection
from app.policy.models import (
    EvidenceItem,
    PolicyDecision,
    PolicyEvaluationResult,
    PolicyRuleSnapshot,
)

_SPECIFICITY: dict[EntityCategory, int] = {
    EntityCategory.PRIVATE_KEY: 100,
    EntityCategory.JWT: 95,
    EntityCategory.API_CREDENTIAL: 92,
    EntityCategory.PASSWORD_ASSIGNMENT: 90,
    EntityCategory.PAYMENT_CARD: 85,
    EntityCategory.AADHAAR_LIKE: 82,
    EntityCategory.PAN: 80,
    EntityCategory.IFSC: 75,
    EntityCategory.EMAIL: 74,
    EntityCategory.UPI_ID: 72,
    EntityCategory.INDIAN_MOBILE: 70,
    EntityCategory.CUSTOM_PATTERN: 68,
    EntityCategory.RESTRICTED_TERM: 65,
    EntityCategory.MEDICAL_PHI_CONTEXT: 62,
    EntityCategory.DATE_OF_BIRTH: 60,
    EntityCategory.PHYSICAL_ADDRESS_CONTEXT: 55,
    EntityCategory.PERSON_NAME_CONTEXT: 50,
    EntityCategory.HIGH_ENTROPY_CANDIDATE: 30,
}


@dataclass(frozen=True)
class _Evaluated:
    detection: Detection
    action: PolicyAction
    priority: int
    reason: str


class PolicyEngine:
    """Deterministic overlap resolution and BLOCK > MASK > ALLOW policy precedence."""

    def evaluate(
        self, detections: list[Detection], snapshot: PolicyRuleSnapshot
    ) -> PolicyEvaluationResult:
        if not detections:
            return PolicyEvaluationResult(PolicyAction.ALLOW, [], 0, 0, 0)

        evaluated = [self._evaluate_single(d, snapshot) for d in detections]
        evaluated.sort(
            key=lambda e: (
                e.detection.start_offset,
                -e.detection.end_offset,
                -e.action.severity,
                -_SPECIFICITY.get(e.detection.category, 10),
                e.detection.category.value,
            )
        )

        resolved: list[PolicyDecision] = []
        cluster: list[_Evaluated] = []
        cluster_start = -1
        cluster_end = -1

        for item in evaluated:
            s = item.detection.start_offset
            end = item.detection.end_offset
            if not cluster:
                cluster = [item]
                cluster_start = s
                cluster_end = end
            elif s < cluster_end:
                cluster.append(item)
                cluster_end = max(cluster_end, end)
            else:
                resolved.append(self._resolve_cluster(cluster, cluster_start, cluster_end))
                cluster = [item]
                cluster_start = s
                cluster_end = end
        if cluster:
            resolved.append(self._resolve_cluster(cluster, cluster_start, cluster_end))

        overall = PolicyAction.ALLOW
        blocked = masked = allowed = 0
        for pd in resolved:
            overall = PolicyAction.higher_severity(overall, pd.action)
            if pd.action is PolicyAction.BLOCK:
                blocked += 1
            elif pd.action is PolicyAction.MASK:
                masked += 1
            else:
                allowed += 1

        return PolicyEvaluationResult(overall, resolved, blocked, masked, allowed)

    def _evaluate_single(self, d: Detection, snapshot: PolicyRuleSnapshot) -> _Evaluated:
        if snapshot.forced_override_action is not None:
            return _Evaluated(
                detection=d,
                action=snapshot.forced_override_action,
                priority=100,
                reason=f"POLICY_REPLAY_OVERRIDE_{snapshot.forced_override_action.value}",
            )
        rule = snapshot.policy_for(d.category)
        if rule is None:
            # Fail-safe default for unconfigured categories: MASK
            return _Evaluated(d, PolicyAction.MASK, 50, "DEFAULT_FALLBACK_NO_RULE")
        if not rule.enabled:
            return _Evaluated(d, PolicyAction.ALLOW, rule.priority, f"RULE_DISABLED_{d.category.value}")
        if (
            d.category in (EntityCategory.RESTRICTED_TERM, EntityCategory.CUSTOM_PATTERN)
            and d.term_action_override is not None
        ):
            return _Evaluated(
                d,
                d.term_action_override,
                rule.priority,
                f"{d.category.value}_POLICY_{d.term_action_override.value}",
            )
        return _Evaluated(
            d,
            rule.action,
            rule.priority,
            f"CATEGORY_POLICY_{d.category.value}_{rule.action.value}",
        )

    def _resolve_cluster(self, cluster: list[_Evaluated], start: int, end: int) -> PolicyDecision:
        winning_action = PolicyAction.ALLOW
        for e in cluster:
            winning_action = PolicyAction.higher_severity(winning_action, e.action)

        candidates = [e for e in cluster if e.action is winning_action]
        winner = max(
            candidates,
            key=lambda e: (
                _SPECIFICITY.get(e.detection.category, 10),
                e.priority,
                e.detection.end_offset - e.detection.start_offset,
                e.detection.category.value,
            ),
        )
        reason = (
            winner.reason
            if len(cluster) == 1
            else (
                f"OVERLAP_PRECEDENCE_{winning_action.value}_FROM_{winner.detection.category.value}"
                f"_({len(cluster)}_MATCHES)"
            )
        )
        evidence = [
            EvidenceItem(
                category=e.detection.category,
                start_offset=e.detection.start_offset,
                end_offset=e.detection.end_offset,
                action=e.action,
                validator_status=e.detection.validator_status,
                normalization_evidence=e.detection.normalization_evidence,
                source_view=e.detection.source_view,
            )
            for e in cluster
        ]
        return PolicyDecision(
            primary_category=winner.detection.category,
            start_offset=start,
            end_offset=end,
            action=winning_action,
            priority=winner.priority,
            validator_status=winner.detection.validator_status,
            normalization_evidence=_merge_evidence_tags(cluster),
            reason=reason,
            evidence=evidence,
        )


def _merge_evidence_tags(cluster: list[_Evaluated]) -> str:
    tags: list[str] = []
    for e in cluster:
        ev = e.detection.normalization_evidence
        if ev and ev != "NONE":
            for part in ev.split(","):
                if part and part not in tags:
                    tags.append(part)
    return ",".join(tags) if tags else "NONE"
