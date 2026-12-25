from __future__ import annotations

import json
import math
from dataclasses import asdict

from fastapi import APIRouter, Depends, Request
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.api.auth_router import _check_rate_limit
from app.api.schemas import (
    CategoryBreakdownDto,
    ChatRequest,
    GatewayResultDto,
    OverviewSummaryDto,
    PrivacyReceiptDto,
    RecentActivityItemDto,
)
from app.auth.deps import get_current_user, get_db_dep, get_settings_dep, require_csrf
from app.core.config import Settings
from app.db.models import AuditEvent, User

router = APIRouter(prefix="/api", tags=["workspace"])


@router.post("/chat", response_model=GatewayResultDto, dependencies=[Depends(require_csrf)])
def chat(
    request: Request,
    payload: ChatRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db_dep),
    settings: Settings = Depends(get_settings_dep),
) -> GatewayResultDto:
    if settings.rate_limit_enabled:
        _check_rate_limit(request, request.app.state.limiter, settings.rate_limit_chat, f"chat:{user.id}")

    res = request.app.state.orchestrator.process_prompt(
        db=db,
        user_id=user.id,
        username=user.username,
        user_role=user.role,
        prompt=payload.prompt,
    )
    data = asdict(res)
    data["privacy_receipt"] = PrivacyReceiptDto(
        masked_count=res.tokenised_count,
        blocked=res.verdict == "BLOCK",
        egress_verified=res.egress_passed,
        response_inspected=res.response_status != "NOT_INVOKED",
    )
    return GatewayResultDto.model_validate(data)


@router.get("/overview/summary", response_model=OverviewSummaryDto)
def overview_summary(
    request: Request,
    _user: User = Depends(get_current_user),
    db: Session = Depends(get_db_dep),
) -> OverviewSummaryDto:
    events = list(db.scalars(select(AuditEvent).order_by(desc(AuditEvent.created_at), desc(AuditEvent.id)).limit(1000)).all())

    allowed = masked = blocked = error = leaks = 0
    latencies: list[int] = []
    category_counts: dict[str, int] = {}

    for ev in events:
        if ev.final_verdict == "ALLOW":
            allowed += 1
        elif ev.final_verdict == "MASK":
            masked += 1
        elif ev.final_verdict == "BLOCK":
            blocked += 1
        else:
            error += 1
        leaks += ev.response_leaks_caught
        latencies.append(ev.latency_ms)
        try:
            items = json.loads(ev.detection_categories_json or "[]")
            for item in items:
                cat = str(item.get("category", ""))
                cnt = int(item.get("count", 0))
                if cat:
                    category_counts[cat] = category_counts.get(cat, 0) + cnt
        except (json.JSONDecodeError, TypeError, ValueError):
            category_counts.setdefault("MALFORMED_METADATA", 0)

    latencies.sort()
    median = _pct(latencies, 0.50)
    p95 = _pct(latencies, 0.95)
    breakdown = [
        CategoryBreakdownDto(category=k, count=v)
        for k, v in sorted(category_counts.items(), key=lambda kv: (-kv[1], kv[0]))
    ]
    recent = [
        RecentActivityItemDto(
            request_id=ev.request_id,
            timestamp=ev.created_at.isoformat(),
            verdict=ev.final_verdict,
            detection_count=ev.detection_count,
            response_leaks_caught=ev.response_leaks_caught,
            egress_status=ev.egress_status,
            latency_ms=ev.latency_ms,
            provider_mode=ev.provider_mode,
        )
        for ev in events[:10]
    ]

    vault = request.app.state.token_vault
    provider = request.app.state.ai_provider
    return OverviewSummaryDto(
        total_requests=len(events),
        allowed_count=allowed,
        masked_count=masked,
        blocked_count=blocked,
        error_count=error,
        response_leaks_caught=leaks,
        median_latency_ms=median,
        p95_latency_ms=p95,
        provider_mode=provider.mode,
        provider_invocation_count=provider.invocation_count,
        active_vault_entries=vault.active_entry_count(),
        vault_key_source=vault.key_source,
        category_breakdown=breakdown,
        recent_activity=recent,
    )


def _pct(sorted_vals: list[int], p: float) -> int:
    if not sorted_vals:
        return 0
    idx = max(0, min(math.ceil(p * len(sorted_vals)) - 1, len(sorted_vals) - 1))
    return sorted_vals[idx]
