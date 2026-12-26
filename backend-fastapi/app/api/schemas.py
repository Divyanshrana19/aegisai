from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import Field

from app.auth.schemas import CamelModel
from app.core.enums import (
    DocumentVisibility,
    EntityCategory,
    FixtureMode,
    PolicyAction,
    TermMatchMode,
)


class ChatRequest(CamelModel):
    prompt: str = Field(min_length=1, max_length=8000)
    provider: str | None = Field(default=None, max_length=24)
    model: str | None = Field(default=None, max_length=80)
    use_rag: bool = False
    rag_top_k: int = Field(default=3, ge=1, le=10)
    enable_governed_tools: bool = False
    fixture_mode: FixtureMode = FixtureMode.NORMAL


class StageTimingsDto(CamelModel):
    detection_ms: float
    policy_ms: float
    tokenization_ms: float
    egress_ms: float
    provider_ms: float
    response_guard_ms: float
    total_ms: float


class DecisionSummaryDto(CamelModel):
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


class RestorationEventDto(CamelModel):
    placeholder: str
    status: str
    restored: bool
    category: str | None


class PrivacyReceiptDto(CamelModel):
    masked_count: int
    blocked: bool
    egress_verified: bool
    response_inspected: bool


class GatewayResultDto(CamelModel):
    request_id: str
    verdict: str
    provider_mode: str
    provider_invoked: bool
    is_mock: bool
    model: str
    error_code: str | None
    prompt_tokens: int
    completion_tokens: int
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
    outbound_decisions: list[DecisionSummaryDto]
    restoration_events: list[RestorationEventDto]
    rag_sources: list[dict[str, object]]
    tool_decisions: list[dict[str, object]]
    stage_timings: StageTimingsDto
    privacy_receipt: PrivacyReceiptDto


class ProviderStatusDto(CamelModel):
    id: str
    configured: bool
    is_mock: bool
    default_model: str
    invocation_count: int
    is_default: bool


class CategoryBreakdownDto(CamelModel):
    category: str
    count: int


class RecentActivityItemDto(CamelModel):
    request_id: str
    timestamp: str
    verdict: str
    detection_count: int
    response_leaks_caught: int
    egress_status: str
    latency_ms: int
    provider_mode: str


class OverviewSummaryDto(CamelModel):
    total_requests: int
    allowed_count: int
    masked_count: int
    blocked_count: int
    error_count: int
    response_leaks_caught: int
    median_latency_ms: int
    p95_latency_ms: int
    provider_mode: str
    provider_invocation_count: int
    active_vault_entries: int
    vault_key_source: str
    category_breakdown: list[CategoryBreakdownDto]
    recent_activity: list[RecentActivityItemDto]


class PolicyRuleCreateRequest(CamelModel):
    category: EntityCategory
    action: PolicyAction
    priority: int = Field(default=80, ge=0, le=1000)
    enabled: bool = True
    description: str = Field(min_length=1, max_length=512)


class PolicyRuleUpdateRequest(CamelModel):
    action: PolicyAction
    priority: int = Field(ge=0, le=1000)
    enabled: bool
    description: str = Field(min_length=1, max_length=512)


class PolicyRuleDto(CamelModel):
    id: int
    category: str
    action: str
    priority: int
    enabled: bool
    description: str
    updated_at: datetime


class RestrictedTermCreateRequest(CamelModel):
    term: str = Field(min_length=2, max_length=200)
    match_mode: TermMatchMode
    action: PolicyAction
    enabled: bool = True
    description: str = Field(min_length=1, max_length=512)


class RestrictedTermUpdateRequest(CamelModel):
    action: PolicyAction
    enabled: bool
    description: str = Field(min_length=1, max_length=512)


class RestrictedTermDto(CamelModel):
    id: int
    term: str
    match_mode: str
    action: str
    enabled: bool
    description: str
    created_at: datetime
    updated_at: datetime


class CustomPatternCreateRequest(CamelModel):
    name: str = Field(min_length=2, max_length=64, pattern=r"^[A-Z0-9_]+$")
    pattern: str = Field(min_length=2, max_length=160)
    action: PolicyAction = PolicyAction.BLOCK
    jurisdiction: str = Field(default="GLOBAL", max_length=16)
    enabled: bool = True
    description: str = Field(min_length=1, max_length=512)


class CustomPatternDto(CamelModel):
    id: int
    name: str
    pattern: str
    action: str
    jurisdiction: str
    enabled: bool
    description: str
    created_at: datetime
    updated_at: datetime


class RagDocumentUploadRequest(CamelModel):
    title: str = Field(min_length=1, max_length=200)
    filename: str = Field(min_length=5, max_length=200)
    visibility: DocumentVisibility = DocumentVisibility.ORG
    content_text: str | None = None
    content_base64: str | None = None


class RagDocumentDto(CamelModel):
    id: int
    owner_user_id: int
    title: str
    source_name: str
    doc_type: str
    visibility: str
    content_sha256: str
    embedding_provider: str
    chunk_count: int
    sanitized_chunk_count: int
    blocked_chunk_count: int
    injection_flagged_count: int
    byte_size: int
    created_at: datetime


class RagSearchRequest(CamelModel):
    query: str = Field(min_length=1, max_length=500)
    top_k: int = Field(default=3, ge=1, le=10)
    min_score: float = Field(default=0.05, ge=0.0, le=1.0)


class RagSearchResultDto(CamelModel):
    document_id: int
    chunk_id: int
    title: str
    source_name: str
    chunk_index: int
    visibility: str
    score: float
    sanitized_text: str
    injection_suspected: bool
    redacted_entity_count: int


class ToolDefinitionDto(CamelModel):
    name: str
    description: str
    parameters_schema: dict[str, Any]


class ToolEvaluateRequest(CamelModel):
    tool_name: str = Field(min_length=1, max_length=64)
    arguments: dict[str, Any] = Field(default_factory=dict)


class ToolDecisionDto(CamelModel):
    tool_name: str
    allowed: bool
    status: str
    reason: str
    sanitized_output: dict[str, Any] | None


class AuditEventDto(CamelModel):
    id: int
    request_id: str
    user_id: int
    username: str
    user_role: str
    created_at: datetime
    provider_mode: str
    provider_invoked: bool
    detection_categories_json: str
    detection_count: int
    policy_decisions_json: str
    final_verdict: str
    egress_status: str
    response_status: str
    response_leaks_caught: int
    tokenised_count: int
    restored_count: int
    latency_ms: int
    prompt_hmac_digest: str | None
    error_code: str | None


class CanaryRunRequest(CamelModel):
    scenario_id: str = Field(default="ALL", min_length=1, max_length=16)


class CanaryHistoryDto(CamelModel):
    id: int
    run_group_id: str
    scenario_id: str
    scenario_name: str
    configuration_json: str
    status: str
    passed: bool
    outbound_leaks: int
    response_leaks: int
    provider_invoked: bool
    metric_summary_json: str
    started_at: datetime
    duration_ms: int


class StageResultDto(CamelModel):
    stage: str
    status: str
    detail: str


class ScenarioCatalogItemDto(CamelModel):
    id: str
    name: str
    target_control: str
    expected_behaviour: str
    boundary_checked: str
    supports_policy_replay: bool
    expected_verdict: str
    last_status: str | None
    last_passed: bool | None
    last_started_at: str | None
    last_duration_ms: int | None


class CanaryExecutionResultDto(CamelModel):
    run_group_id: str
    scenario_id: str
    scenario_name: str
    target_control: str
    boundary_checked: str
    expected_behaviour: str
    request_id: str
    status: str
    passed: bool
    observed_verdict: str
    provider_invoked: bool
    provider_call_delta: int
    protected_originals_in_payload: int
    response_leaks_observed: int
    response_leaks_caught: int
    tokenised_count: int
    restored_count: int
    rejected_token_count: int
    egress_status: str
    response_status: str
    latency_ms: int
    provider_mode: str
    detections: list[DecisionSummaryDto]
    stages: list[StageResultDto]
    restoration_events: list[RestorationEventDto]
    failure_reasons: list[str]


class PolicyReplayOutcomeDto(CamelModel):
    mode: str
    label: str
    request_id: str
    observed_verdict: str
    provider_invoked: bool
    provider_call_delta: int
    protected_originals_in_payload: int
    egress_status: str
    response_status: str
    outbound_payload_preview: str
    detection_count: int
    tokenised_count: int
    restored_count: int
    latency_ms: int
    decisions: list[DecisionSummaryDto]


class PolicyReplayResponseDto(CamelModel):
    scenario_id: str
    scenario_name: str
    provider_mode: str
    disclaimer: str
    outcomes: list[PolicyReplayOutcomeDto]


class BenchmarkRunRequest(CamelModel):
    seed: int = Field(default=20261210, ge=1, le=2_147_483_647)


class BenchmarkConfigMetricsDto(CamelModel):
    configuration: str
    precision: float
    recall: float
    f1: float
    clean_false_positive_rate: float
    clean_false_positive_cases: int
    clean_cases_total: int
    clean_false_positive_entities: int
    policy_decision_accuracy: float
    outbound_mask_cases: int
    outbound_mask_leak_values: int
    outbound_mask_total_values: int
    outbound_canary_leakage_rate: float
    block_cases_total: int
    block_cases_zero_provider_calls: int
    response_cases_total: int
    response_canaries_seeded: int
    response_canaries_intercepted: int
    response_interception_rate: float
    detector_median_ms: float
    detector_p95_ms: float
    detector_p99_ms: float = 0.0
    gateway_median_ms: float
    gateway_p95_ms: float
    gateway_p99_ms: float = 0.0
    provider_median_ms: float = 0.0
    end_to_end_median_ms: float
    end_to_end_p95_ms: float
    end_to_end_p99_ms: float = 0.0
    failure_rate: float = 0.0


class BenchmarkRunSummaryDto(CamelModel):
    run_id: int | None
    seed: int
    dataset_version: str
    total_cases: int
    warmup_iterations: int
    timed_iterations: int
    created_at: str
    latency_note: str
    limitations_note: str
    configurations: list[BenchmarkConfigMetricsDto]
