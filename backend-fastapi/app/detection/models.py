from __future__ import annotations

from dataclasses import dataclass, field

from app.core.enums import EntityCategory, PolicyAction, TermMatchMode


@dataclass(frozen=True)
class DetectionConfig:
    enable_normalization: bool = True
    enable_validation: bool = True
    enable_entropy: bool = True
    enable_restricted_terms: bool = True
    enable_contextual: bool = True
    enable_custom_patterns: bool = True
    jurisdiction: str = "IN"
    enabled_categories: frozenset[EntityCategory] | None = None
    entropy_min_length: int = 20
    entropy_min_bits: float = 4.2

    @classmethod
    def full_engine(cls) -> DetectionConfig:
        return cls()

    @classmethod
    def naive_regex_baseline(cls) -> DetectionConfig:
        return cls(
            enable_normalization=False,
            enable_validation=False,
            enable_entropy=False,
            enable_restricted_terms=True,
            enable_contextual=False,
            enable_custom_patterns=False,
        )

    @classmethod
    def ablation_normalization_off(cls) -> DetectionConfig:
        return cls(
            enable_normalization=False,
            enable_validation=True,
            enable_entropy=True,
            enable_restricted_terms=True,
            enable_contextual=True,
            enable_custom_patterns=True,
        )

    @classmethod
    def ablation_validation_off(cls) -> DetectionConfig:
        return cls(
            enable_normalization=True,
            enable_validation=False,
            enable_entropy=True,
            enable_restricted_terms=True,
            enable_contextual=True,
            enable_custom_patterns=True,
        )


@dataclass(frozen=True)
class RestrictedTermRule:
    id: int
    term: str
    match_mode: TermMatchMode
    action: PolicyAction
    enabled: bool
    description: str


@dataclass(frozen=True)
class CustomPatternRule:
    id: int
    name: str
    pattern: str
    action: PolicyAction
    enabled: bool
    jurisdiction: str
    description: str


@dataclass(frozen=True)
class Detection:
    category: EntityCategory
    start_offset: int
    end_offset: int
    matched_text: str = field(repr=False)
    validator_status: str
    confidence: float
    normalization_evidence: str
    source_view: str
    term_action_override: PolicyAction | None
    rule_detail: str

    def __str__(self) -> str:
        return (
            f"Detection(category={self.category.value}, span={self.start_offset}:{self.end_offset}, "
            f"status={self.validator_status}, evidence={self.normalization_evidence})"
        )


@dataclass(frozen=True)
class DetectionResult:
    detections: list[Detection]
    detector_latency_ns: int
    base64_candidates_inspected: int
