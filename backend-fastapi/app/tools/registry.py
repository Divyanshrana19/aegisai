from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel, ConfigDict, ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.enums import PolicyAction, Role
from app.db.models import PolicyRule, RagDocument
from app.detection.engine import DetectionEngine
from app.detection.models import DetectionConfig
from app.policy.engine import PolicyEngine
from app.policy.service import PolicyService
from app.provider.base import ToolCallRequest, ToolDefinition


class EmptyArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RagLookupArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    limit: int = 5


@dataclass(frozen=True)
class RegisteredTool:
    definition: ToolDefinition
    args_model: type[BaseModel]
    required_role: Role | None  # None = any authenticated role
    handler: Callable[[Session, int, str, BaseModel], dict[str, Any]]


@dataclass(frozen=True)
class ToolDecision:
    tool_name: str
    allowed: bool
    status: str
    reason: str
    sanitized_output: dict[str, Any] | None


class GovernedToolRegistry:
    """Explicit allowlist tool boundary (NO shell, eval, dynamic SQL, or arbitrary execution)."""

    def __init__(
        self,
        detection_engine: DetectionEngine,
        policy_engine: PolicyEngine,
        policy_service: PolicyService,
    ) -> None:
        self._detection_engine = detection_engine
        self._policy_engine = policy_engine
        self._policy_service = policy_service
        self._tools: dict[str, RegisteredTool] = {
            "gateway_policy_summary": RegisteredTool(
                definition=ToolDefinition(
                    name="gateway_policy_summary",
                    description="Returns aggregate non-sensitive counts of enabled gateway policies.",
                    parameters_schema={"type": "object", "properties": {}, "additionalProperties": False},
                ),
                args_model=EmptyArgs,
                required_role=None,
                handler=_tool_policy_summary,
            ),
            "rag_metadata_lookup": RegisteredTool(
                definition=ToolDefinition(
                    name="rag_metadata_lookup",
                    description="Lists authorized RAG document IDs and titles (no raw content).",
                    parameters_schema={
                        "type": "object",
                        "properties": {"limit": {"type": "integer", "minimum": 1, "maximum": 20}},
                        "additionalProperties": False,
                    },
                ),
                args_model=RagLookupArgs,
                required_role=None,
                handler=_tool_rag_metadata,
            ),
        }

    def definitions(self) -> tuple[ToolDefinition, ...]:
        return tuple(t.definition for t in self._tools.values())

    def evaluate_and_execute(
        self,
        db: Session,
        request_call: ToolCallRequest,
        *,
        user_id: int,
        user_role: str,
        request_blocked: bool = False,
    ) -> ToolDecision:
        if request_blocked:
            return ToolDecision(
                request_call.name, False, "REJECTED_REQUEST_BLOCKED",
                "Tool calls are forbidden on blocked requests.", None,
            )

        reg = self._tools.get(request_call.name)
        if reg is None:
            return ToolDecision(
                request_call.name, False, "REJECTED_UNKNOWN_TOOL",
                f"Tool '{request_call.name}' is not in the explicit allowlist.", None,
            )

        if reg.required_role is not None and user_role != reg.required_role.value:
            return ToolDecision(
                request_call.name, False, "REJECTED_UNAUTHORIZED_ROLE",
                f"Role '{user_role}' cannot execute tool '{request_call.name}'.", None,
            )

        try:
            validated = reg.args_model.model_validate(request_call.arguments)
        except ValidationError:
            return ToolDecision(
                request_call.name, False, "REJECTED_INVALID_ARGUMENTS",
                "Tool arguments failed schema validation.", None,
            )

        # Inspect serialized arguments through DetectionEngine + PolicyEngine
        snapshot = self._policy_service.load_current_snapshot(db)
        arg_json = json.dumps(validated.model_dump(), separators=(",", ":"))
        det = self._detection_engine.detect(
            arg_json, DetectionConfig.full_engine(), snapshot.restricted_terms, snapshot.custom_patterns
        )
        ev = self._policy_engine.evaluate(det.detections, snapshot)
        if ev.overall_action in (PolicyAction.BLOCK, PolicyAction.MASK):
            return ToolDecision(
                request_call.name, False, "REJECTED_SENSITIVE_ARGUMENTS",
                f"Tool arguments triggered {ev.overall_action.value} policy.", None,
            )

        raw_output = reg.handler(db, user_id, user_role, validated)
        # Inspect output before returning to caller or AI provider
        out_json = json.dumps(raw_output, separators=(",", ":"))
        out_det = self._detection_engine.detect(
            out_json, DetectionConfig.full_engine(), snapshot.restricted_terms, snapshot.custom_patterns
        )
        out_ev = self._policy_engine.evaluate(out_det.detections, snapshot)
        if out_ev.overall_action is PolicyAction.BLOCK:
            return ToolDecision(
                request_call.name, False, "REJECTED_SENSITIVE_OUTPUT",
                "Tool output contained blocked sensitive data and was withheld.", None,
            )
        return ToolDecision(request_call.name, True, "EXECUTED_ALLOWED", "Allowlisted tool executed safely.", raw_output)


def _tool_policy_summary(db: Session, _uid: int, _role: str, _args: BaseModel) -> dict[str, Any]:
    total = db.scalar(select(func.count(PolicyRule.id))) or 0
    enabled = db.scalar(select(func.count(PolicyRule.id)).where(PolicyRule.enabled.is_(True))) or 0
    blocking = db.scalar(
        select(func.count(PolicyRule.id)).where(PolicyRule.enabled.is_(True), PolicyRule.action == "BLOCK")
    ) or 0
    return {"totalPolicies": int(total), "enabledPolicies": int(enabled), "blockingPolicies": int(blocking)}


def _tool_rag_metadata(db: Session, uid: int, role: str, args: BaseModel) -> dict[str, Any]:
    limit = max(1, min(int(getattr(args, "limit", 5)), 20))
    stmt = select(RagDocument.id, RagDocument.title, RagDocument.visibility, RagDocument.chunk_count)
    if role != Role.SECURITY_ADMIN.value:
        stmt = stmt.where((RagDocument.visibility == "ORG") | (RagDocument.owner_user_id == uid))
    rows = db.execute(stmt.order_by(RagDocument.id.desc()).limit(limit)).all()
    return {
        "documents": [
            {"id": int(r.id), "title": r.title, "visibility": r.visibility, "chunkCount": int(r.chunk_count)}
            for r in rows
        ]
    }
