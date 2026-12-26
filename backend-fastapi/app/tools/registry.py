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
from app.policy.models import PolicyRuleSnapshot
from app.policy.service import PolicyService
from app.provider.base import ToolCallRequest, ToolDefinition
from app.security.guards import EgressGuard
from app.security.outbound import OutboundSanitizer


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
    """Explicit allowlist tool boundary (NO shell, eval, dynamic SQL, or arbitrary execution).

    All arguments and outputs (including nested metadata, titles, and keys) are inspected through
    the shared OutboundSanitizer:
    - BLOCK: entire output withheld
    - MASK: all sensitive spans irreversibly redacted before return (never returns raw output)
    - Inspection/policy/serialization/egress failure: fail closed (output withheld)
    """

    def __init__(
        self,
        detection_engine: DetectionEngine,
        policy_engine: PolicyEngine,
        policy_service: PolicyService,
        outbound_sanitizer: OutboundSanitizer | None = None,
    ) -> None:
        self._detection_engine = detection_engine
        self._policy_engine = policy_engine
        self._policy_service = policy_service
        self._sanitizer = outbound_sanitizer or OutboundSanitizer(
            detection_engine, policy_engine, EgressGuard(detection_engine, policy_engine)
        )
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
        request_id: str = "tool-eval",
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

        # Fail closed on policy loading or argument inspection
        try:
            snapshot = self._policy_service.load_current_snapshot(db)
            arg_json = json.dumps(validated.model_dump(), ensure_ascii=False, separators=(",", ":"))
        except Exception:
            return ToolDecision(
                request_call.name, False, "REJECTED_INSPECTION_FAILURE",
                "Policy or argument inspection failed closed.", None,
            )

        arg_check = self._sanitizer.sanitize(
            arg_json, snapshot, request_id=f"{request_id}-args", user_id=user_id, redact_mode="REDACT"
        )
        if not arg_check.allowed or arg_check.verdict in ("BLOCK", "MASK", "ERROR"):
            status = "REJECTED_SENSITIVE_ARGUMENTS" if arg_check.verdict in ("BLOCK", "MASK") else "REJECTED_INSPECTION_FAILURE"
            return ToolDecision(
                request_call.name, False, status,
                f"Tool arguments rejected ({arg_check.verdict}).", None,
            )

        try:
            raw_output = reg.handler(db, user_id, user_role, validated)
            raw_json = json.dumps(raw_output, ensure_ascii=False, separators=(",", ":"))
        except Exception:
            return ToolDecision(
                request_call.name, False, "REJECTED_SERIALIZATION_FAILURE",
                "Tool execution or output serialization failed closed.", None,
            )

        # First run full-payload check (catches cross-field tokens and BLOCK rules)
        full_check = self._sanitizer.sanitize(
            raw_json, snapshot, request_id=f"{request_id}-out", user_id=user_id, redact_mode="REDACT"
        )
        if full_check.verdict == "BLOCK":
            return ToolDecision(
                request_call.name, False, "REJECTED_SENSITIVE_OUTPUT",
                "Tool output contained blocked sensitive data and was withheld.", None,
            )
        if full_check.verdict == "ERROR":
            return ToolDecision(
                request_call.name, False, "REJECTED_INSPECTION_FAILURE",
                "Tool output inspection failed closed and output was withheld.", None,
            )

        if full_check.verdict == "ALLOW":
            # Also recursively verify every leaf string/key in case JSON escaping broke a pattern boundary
            try:
                leaf_status, leaf_sanitized = _sanitize_json_tree(
                    raw_output, self._sanitizer, snapshot, f"{request_id}-leaf", user_id
                )
            except Exception:
                return ToolDecision(
                    request_call.name, False, "REJECTED_INSPECTION_FAILURE",
                    "Tool output leaf inspection failed closed.", None,
                )
            if leaf_status == "BLOCK":
                return ToolDecision(
                    request_call.name, False, "REJECTED_SENSITIVE_OUTPUT",
                    "Tool output field contained blocked sensitive data and was withheld.", None,
                )
            if leaf_status == "MASK":
                return _finalize_masked_output(
                    request_call.name,
                    leaf_sanitized,
                    full_check.protected_originals,
                    self._sanitizer,
                    snapshot,
                    request_id,
                    user_id,
                )
            return ToolDecision(
                request_call.name, True, "EXECUTED_ALLOWED", "Allowlisted tool executed safely.", raw_output
            )

        # full_check.verdict == "MASK": NEVER return raw_output!
        try:
            leaf_status, masked_tree = _sanitize_json_tree(
                raw_output, self._sanitizer, snapshot, f"{request_id}-mask", user_id
            )
        except Exception:
            return ToolDecision(
                request_call.name, False, "REJECTED_INSPECTION_FAILURE",
                "Tool output redaction failed closed and output was withheld.", None,
            )
        if leaf_status == "BLOCK":
            return ToolDecision(
                request_call.name, False, "REJECTED_SENSITIVE_OUTPUT",
                "Tool output contained blocked sensitive data and was withheld.", None,
            )
        return _finalize_masked_output(
            request_call.name,
            masked_tree,
            full_check.protected_originals,
            self._sanitizer,
            snapshot,
            request_id,
            user_id,
        )


def _finalize_masked_output(
    tool_name: str,
    masked_tree: Any,
    extra_protected: list[str],
    sanitizer: OutboundSanitizer,
    snapshot: PolicyRuleSnapshot,
    request_id: str,
    user_id: int,
) -> ToolDecision:
    if not isinstance(masked_tree, dict):
        return ToolDecision(
            tool_name, False, "REJECTED_SERIALIZATION_FAILURE",
            "Redacted tool output structure invalid.", None,
        )
    try:
        masked_json = json.dumps(masked_tree, ensure_ascii=False, separators=(",", ":"))
    except Exception:
        return ToolDecision(
            tool_name, False, "REJECTED_SERIALIZATION_FAILURE",
            "Redacted tool output failed serialization.", None,
        )
    recheck = sanitizer.sanitize(
        masked_json,
        snapshot,
        request_id=f"{request_id}-recheck",
        user_id=user_id,
        redact_mode="REDACT",
        extra_protected_originals=tuple(extra_protected),
    )
    if not recheck.allowed or recheck.verdict != "ALLOW" or not recheck.egress.passed:
        return ToolDecision(
            tool_name, False, "REJECTED_EGRESS_FAILURE",
            "Tool output could not be verified clean after redaction and was withheld.", None,
        )
    return ToolDecision(
        tool_name,
        True,
        "EXECUTED_MASKED",
        "Allowlisted tool executed; sensitive output fields were redacted before return.",
        masked_tree,
    )


def _sanitize_json_tree(
    value: Any,
    sanitizer: OutboundSanitizer,
    snapshot: PolicyRuleSnapshot,
    req_id: str,
    user_id: int,
) -> tuple[str, Any]:
    """Recursively inspect/redact every dict key and string value in a tool output payload."""
    if isinstance(value, str):
        res = sanitizer.sanitize(
            value,
            snapshot,
            request_id=req_id,
            user_id=user_id,
            redact_mode="REDACT",
            detection_config=DetectionConfig.full_engine(),
        )
        if res.verdict == "BLOCK":
            return "BLOCK", ""
        if res.verdict == "ERROR" or not res.allowed:
            raise RuntimeError(res.error_reason or "Leaf sanitization error")
        return res.verdict, res.sanitized_text
    if isinstance(value, list):
        overall = "ALLOW"
        out_list: list[Any] = []
        for idx, item in enumerate(value):
            st, clean = _sanitize_json_tree(item, sanitizer, snapshot, f"{req_id}-{idx}", user_id)
            if st == "BLOCK":
                return "BLOCK", None
            if st == "MASK":
                overall = "MASK"
            out_list.append(clean)
        return overall, out_list
    if isinstance(value, dict):
        overall = "ALLOW"
        out_dict: dict[str, Any] = {}
        for k, v in value.items():
            key_st, clean_key = _sanitize_json_tree(str(k), sanitizer, snapshot, f"{req_id}-k", user_id)
            if key_st == "BLOCK":
                return "BLOCK", None
            val_st, clean_val = _sanitize_json_tree(v, sanitizer, snapshot, f"{req_id}-v", user_id)
            if val_st == "BLOCK":
                return "BLOCK", None
            if key_st == "MASK" or val_st == "MASK":
                overall = "MASK"
            out_dict[str(clean_key)] = clean_val
        return overall, out_dict
    return "ALLOW", value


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


def _policy_action_name(action: PolicyAction) -> str:
    return action.value
