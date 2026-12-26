from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Protocol

from app.core.enums import FixtureMode


class ProviderErrorCode(StrEnum):
    MISSING_CREDENTIALS = "MISSING_CREDENTIALS"
    INVALID_CREDENTIALS = "INVALID_CREDENTIALS"
    RATE_LIMITED = "RATE_LIMITED"
    TIMEOUT = "TIMEOUT"
    PROVIDER_OUTAGE = "PROVIDER_OUTAGE"
    INVALID_RESPONSE = "INVALID_RESPONSE"
    UNSUPPORTED_MODEL = "UNSUPPORTED_MODEL"
    BAD_REQUEST = "BAD_REQUEST"
    PROVIDER_DISABLED = "PROVIDER_DISABLED"
    SAFETY_BLOCKED = "SAFETY_BLOCKED"


class ProviderError(RuntimeError):
    """Normalized provider exception (never contains API keys or raw sensitive prompts)."""

    def __init__(self, code: ProviderErrorCode, message: str, provider_mode: str, retryable: bool = False) -> None:
        super().__init__(message)
        self.code = code
        self.provider_mode = provider_mode
        self.retryable = retryable


@dataclass(frozen=True)
class ChatMessage:
    role: str  # "user" | "assistant" | "system"
    content: str


@dataclass(frozen=True)
class ToolDefinition:
    name: str
    description: str
    parameters_schema: dict[str, Any]


@dataclass(frozen=True)
class ToolCallRequest:
    id: str
    name: str
    arguments: dict[str, Any]


@dataclass(frozen=True)
class ToolResultMessage:
    tool_call_id: str
    name: str
    content_json: str


@dataclass(frozen=True)
class ToolRoundRecord:
    tool_calls: tuple[ToolCallRequest, ...]
    results: tuple[ToolResultMessage, ...]


@dataclass(frozen=True)
class TokenUsage:
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0


@dataclass(frozen=True)
class ProviderRequest:
    request_id: str
    sanitized_prompt: str
    fixture_mode: FixtureMode = FixtureMode.NORMAL
    system_instruction: str = ""
    messages: tuple[ChatMessage, ...] = ()
    model: str | None = None
    temperature: float = 0.2
    max_tokens: int = 1024
    tools: tuple[ToolDefinition, ...] = ()
    tool_history: tuple[ToolRoundRecord, ...] = ()
    structured_json: bool = False


@dataclass(frozen=True)
class ProviderResponse:
    content: str
    provider_mode: str
    latency_ms: int
    external_context_used: bool
    model: str = "mock-offline-v1"
    is_mock: bool = False
    usage: TokenUsage = field(default_factory=TokenUsage)
    tool_calls: tuple[ToolCallRequest, ...] = ()
    finish_reason: str = "STOP"


class AiProvider(Protocol):
    @property
    def mode(self) -> str: ...

    @property
    def is_mock(self) -> bool: ...

    @property
    def default_model(self) -> str: ...

    @property
    def invocation_count(self) -> int: ...

    def is_configured(self) -> bool: ...

    def generate(self, request: ProviderRequest) -> ProviderResponse: ...
