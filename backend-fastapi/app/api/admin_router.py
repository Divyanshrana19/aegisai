from __future__ import annotations

from dataclasses import asdict

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import PlainTextResponse
from sqlalchemy import desc, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.auth_router import _check_rate_limit
from app.api.schemas import (
    AuditEventDto,
    BenchmarkRunRequest,
    BenchmarkRunSummaryDto,
    CanaryExecutionResultDto,
    CanaryHistoryDto,
    CanaryRunRequest,
    CustomPatternCreateRequest,
    CustomPatternDto,
    PolicyReplayResponseDto,
    PolicyRuleCreateRequest,
    PolicyRuleDto,
    PolicyRuleUpdateRequest,
    RestrictedTermCreateRequest,
    RestrictedTermDto,
    RestrictedTermUpdateRequest,
    ScenarioCatalogItemDto,
)
from app.auth.deps import get_db_dep, get_settings_dep, require_admin, require_csrf
from app.core.config import Settings
from app.db.models import AuditEvent, CustomPattern, PolicyRule, RestrictedTerm, User
from app.detection.contextual import validate_safe_custom_regex

router = APIRouter(prefix="/api/admin", tags=["admin"])


# ---- Operational Metrics ----
@router.get("/metrics")
def operational_metrics(
    request: Request,
    _admin: User = Depends(require_admin),
) -> dict[str, object]:
    snap: dict[str, object] = dict(request.app.state.metrics.snapshot())
    snap["providers"] = request.app.state.provider_registry.status_summary()
    snap["embeddingProvider"] = request.app.state.rag_service._embedding_provider.mode
    return snap


# ---- Policies ----
@router.get("/policies", response_model=list[PolicyRuleDto])
def list_policies(
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db_dep),
) -> list[PolicyRuleDto]:
    rows = db.scalars(select(PolicyRule).order_by(desc(PolicyRule.priority), PolicyRule.category)).all()
    return [PolicyRuleDto.model_validate(r) for r in rows]


@router.post(
    "/policies",
    response_model=PolicyRuleDto,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_csrf)],
)
def create_policy(
    payload: PolicyRuleCreateRequest,
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db_dep),
) -> PolicyRuleDto:
    rule = PolicyRule(
        category=payload.category.value,
        action=payload.action.value,
        priority=payload.priority,
        enabled=payload.enabled,
        description=payload.description.strip(),
    )
    db.add(rule)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Policy rule for category {payload.category.value} already exists.",
        ) from exc
    db.refresh(rule)
    return PolicyRuleDto.model_validate(rule)


@router.put("/policies/{policy_id}", response_model=PolicyRuleDto, dependencies=[Depends(require_csrf)])
def update_policy(
    policy_id: int,
    payload: PolicyRuleUpdateRequest,
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db_dep),
) -> PolicyRuleDto:
    rule = db.get(PolicyRule, policy_id)
    if rule is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Policy rule not found.")
    rule.action = payload.action.value
    rule.priority = payload.priority
    rule.enabled = payload.enabled
    rule.description = payload.description.strip()
    db.commit()
    db.refresh(rule)
    return PolicyRuleDto.model_validate(rule)


# ---- Restricted Terms ----
@router.get("/restricted-terms", response_model=list[RestrictedTermDto])
def list_restricted_terms(
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db_dep),
) -> list[RestrictedTermDto]:
    rows = db.scalars(select(RestrictedTerm).order_by(RestrictedTerm.id)).all()
    return [RestrictedTermDto.model_validate(r) for r in rows]


@router.post(
    "/restricted-terms",
    response_model=RestrictedTermDto,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_csrf)],
)
def create_restricted_term(
    payload: RestrictedTermCreateRequest,
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db_dep),
) -> RestrictedTermDto:
    term_text = payload.term.strip()
    if len(term_text) < 2:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Term must be at least 2 characters.")
    row = RestrictedTerm(
        term=term_text,
        match_mode=payload.match_mode.value,
        action=payload.action.value,
        enabled=payload.enabled,
        description=payload.description.strip(),
    )
    db.add(row)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Restricted term with this match mode already exists.",
        ) from exc
    db.refresh(row)
    return RestrictedTermDto.model_validate(row)


@router.put("/restricted-terms/{term_id}", response_model=RestrictedTermDto, dependencies=[Depends(require_csrf)])
def update_restricted_term(
    term_id: int,
    payload: RestrictedTermUpdateRequest,
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db_dep),
) -> RestrictedTermDto:
    row = db.get(RestrictedTerm, term_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Restricted term not found.")
    row.action = payload.action.value
    row.enabled = payload.enabled
    row.description = payload.description.strip()
    db.commit()
    db.refresh(row)
    return RestrictedTermDto.model_validate(row)


@router.delete(
    "/restricted-terms/{term_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(require_csrf)],
)
def delete_restricted_term(
    term_id: int,
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db_dep),
) -> Response:
    row = db.get(RestrictedTerm, term_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Restricted term not found.")
    db.delete(row)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# ---- Custom Regex Patterns (ReDoS-guarded) ----
@router.get("/custom-patterns", response_model=list[CustomPatternDto])
def list_custom_patterns(
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db_dep),
) -> list[CustomPatternDto]:
    rows = db.scalars(select(CustomPattern).order_by(CustomPattern.id)).all()
    return [CustomPatternDto.model_validate(r) for r in rows]


@router.post(
    "/custom-patterns",
    response_model=CustomPatternDto,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_csrf)],
)
def create_custom_pattern(
    payload: CustomPatternCreateRequest,
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db_dep),
) -> CustomPatternDto:
    validate_safe_custom_regex(payload.pattern)
    row = CustomPattern(
        name=payload.name.strip().upper(),
        pattern=payload.pattern.strip(),
        action=payload.action.value,
        jurisdiction=payload.jurisdiction.strip().upper() or "GLOBAL",
        enabled=payload.enabled,
        description=payload.description.strip(),
    )
    db.add(row)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Custom pattern name already exists.") from exc
    db.refresh(row)
    return CustomPatternDto.model_validate(row)


@router.delete(
    "/custom-patterns/{pattern_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(require_csrf)],
)
def delete_custom_pattern(
    pattern_id: int,
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db_dep),
) -> Response:
    row = db.get(CustomPattern, pattern_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Custom pattern not found.")
    db.delete(row)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# ---- Audit ----
@router.get("/audit", response_model=list[AuditEventDto])
def list_audit(
    request: Request,
    verdict: str | None = Query(default=None, max_length=16),
    search: str | None = Query(default=None, max_length=120),
    limit: int = Query(default=100, ge=1, le=500),
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db_dep),
) -> list[AuditEventDto]:
    rows = request.app.state.audit_service.search(db, verdict, search, limit)
    return [AuditEventDto.model_validate(r) for r in rows]


@router.get("/audit/export")
def export_audit_csv(
    request: Request,
    verdict: str | None = Query(default=None, max_length=16),
    search: str | None = Query(default=None, max_length=120),
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db_dep),
) -> PlainTextResponse:
    csv_body = request.app.state.audit_service.export_metadata_csv(db, verdict, search)
    return PlainTextResponse(
        content=csv_body,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="aegisai-audit-metadata.csv"'},
    )


@router.get("/audit/{event_id}", response_model=AuditEventDto)
def get_audit_event(
    event_id: int,
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db_dep),
) -> AuditEventDto:
    row = db.get(AuditEvent, event_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit event not found.")
    return AuditEventDto.model_validate(row)


# ---- Canary Leakage Lab ----
@router.get("/canary/scenarios", response_model=list[ScenarioCatalogItemDto])
def list_canary_scenarios(
    request: Request,
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db_dep),
) -> list[ScenarioCatalogItemDto]:
    items = request.app.state.canary_service.list_catalog(db)
    return [ScenarioCatalogItemDto.model_validate(it) for it in items]


@router.post("/canary/run", response_model=list[CanaryExecutionResultDto], dependencies=[Depends(require_csrf)])
def run_canary(
    request: Request,
    payload: CanaryRunRequest,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db_dep),
    settings: Settings = Depends(get_settings_dep),
) -> list[CanaryExecutionResultDto]:
    if settings.rate_limit_enabled:
        _check_rate_limit(request, request.app.state.limiter, settings.rate_limit_admin_heavy, f"canary:{admin.id}")
    results = request.app.state.canary_service.run_scenario_or_all(
        db, admin.id, admin.username, admin.role, payload.scenario_id
    )
    out: list[CanaryExecutionResultDto] = []
    for item in results:
        norm = dict(item)
        norm["detections"] = [asdict(d) for d in item["detections"]]  # type: ignore[union-attr]
        norm["restoration_events"] = [asdict(e) for e in item["restoration_events"]]  # type: ignore[union-attr]
        out.append(CanaryExecutionResultDto.model_validate(norm))
    return out


@router.post("/canary/replay", response_model=PolicyReplayResponseDto, dependencies=[Depends(require_csrf)])
def replay_canary(
    request: Request,
    payload: CanaryRunRequest,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db_dep),
    settings: Settings = Depends(get_settings_dep),
) -> PolicyReplayResponseDto:
    if settings.rate_limit_enabled:
        _check_rate_limit(request, request.app.state.limiter, settings.rate_limit_admin_heavy, f"replay:{admin.id}")
    res = request.app.state.canary_service.replay_scenario(
        db, admin.id, admin.username, admin.role, payload.scenario_id
    )
    outcomes = []
    for o in res["outcomes"]:  # type: ignore[union-attr]
        co = dict(o)
        co["decisions"] = [asdict(d) for d in o["decisions"]]
        outcomes.append(co)
    data = dict(res)
    data["outcomes"] = outcomes
    return PolicyReplayResponseDto.model_validate(data)


@router.get("/canary/history", response_model=list[CanaryHistoryDto])
def canary_history(
    request: Request,
    limit: int = Query(default=50, ge=1, le=100),
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db_dep),
) -> list[CanaryHistoryDto]:
    rows = request.app.state.canary_service.recent_history(db, limit)
    return [CanaryHistoryDto.model_validate(r) for r in rows]


# ---- Benchmark ----
@router.post("/benchmark/run", response_model=BenchmarkRunSummaryDto, dependencies=[Depends(require_csrf)])
def run_benchmark(
    request: Request,
    payload: BenchmarkRunRequest,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db_dep),
    settings: Settings = Depends(get_settings_dep),
) -> BenchmarkRunSummaryDto:
    if settings.rate_limit_enabled:
        _check_rate_limit(request, request.app.state.limiter, settings.rate_limit_admin_heavy, f"bench:{admin.id}")
    summary = request.app.state.benchmark_service.run_and_persist(db, payload.seed)
    return BenchmarkRunSummaryDto.model_validate(summary)


@router.get("/benchmark/results", response_model=BenchmarkRunSummaryDto | None)
def latest_benchmark_results(
    request: Request,
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db_dep),
) -> BenchmarkRunSummaryDto | None:
    summary = request.app.state.benchmark_service.get_latest_results(db)
    if summary is None:
        return None
    return BenchmarkRunSummaryDto.model_validate(summary)


@router.get("/benchmark/export")
def export_benchmark_csv(
    request: Request,
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db_dep),
) -> PlainTextResponse:
    csv_body = request.app.state.benchmark_service.export_latest_csv(db)
    return PlainTextResponse(
        content=csv_body,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="aegisai-benchmark-summary.csv"'},
    )
