from __future__ import annotations

from dataclasses import dataclass, field

from app.core.enums import EntityCategory, PolicyAction
from app.db.seed import DEFAULT_POLICIES
from app.detection.models import CustomPatternRule, RestrictedTermRule


@dataclass(frozen=True)
class CategoryPolicy:
    category: EntityCategory
    action: PolicyAction
    priority: int
    enabled: bool
    description: str


@dataclass(frozen=True)
class PolicyRuleSnapshot:
    policies: dict[EntityCategory, CategoryPolicy]
    restricted_terms: list[RestrictedTermRule]
    custom_patterns: list[CustomPatternRule] = field(default_factory=list)
    forced_override_action: PolicyAction | None = None

    def policy_for(self, category: EntityCategory) -> CategoryPolicy | None:
        return self.policies.get(category)

    def with_forced_action(self, action: PolicyAction) -> PolicyRuleSnapshot:
        return PolicyRuleSnapshot(
            policies=self.policies,
            restricted_terms=self.restricted_terms,
            custom_patterns=self.custom_patterns,
            forced_override_action=action,
        )

    @classmethod
    def default_academic_baseline(
        cls,
        restricted_terms: list[RestrictedTermRule],
        custom_patterns: list[CustomPatternRule] | None = None,
    ) -> PolicyRuleSnapshot:
        policies = {
            EntityCategory(cat): CategoryPolicy(
                category=EntityCategory(cat),
                action=PolicyAction(act),
                priority=prio,
                enabled=en,
                description=desc,
            )
            for cat, act, prio, en, desc in DEFAULT_POLICIES
        }
        return cls(
            policies=policies,
            restricted_terms=list(restricted_terms),
            custom_patterns=list(custom_patterns or []),
        )


@dataclass(frozen=True)
class EvidenceItem:
    category: EntityCategory
    start_offset: int
    end_offset: int
    action: PolicyAction
    validator_status: str
    normalization_evidence: str
    source_view: str


@dataclass(frozen=True)
class PolicyDecision:
    primary_category: EntityCategory
    start_offset: int
    end_offset: int
    action: PolicyAction
    priority: int
    validator_status: str
    normalization_evidence: str
    reason: str
    evidence: list[EvidenceItem]


@dataclass(frozen=True)
class PolicyEvaluationResult:
    overall_action: PolicyAction
    decisions: list[PolicyDecision]
    blocked_count: int
    masked_count: int
    allowed_count: int
