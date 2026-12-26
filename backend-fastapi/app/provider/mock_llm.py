from __future__ import annotations

import re
import threading
import time

from app.core.enums import FixtureMode
from app.detection.checksums import compute_verhoeff_check_digit
from app.provider.base import (
    ProviderError,
    ProviderErrorCode,
    ProviderRequest,
    ProviderResponse,
    TokenUsage,
    ToolCallRequest,
)


def _build_synthetic_aadhaar(prefix11: str) -> str:
    full = prefix11 + compute_verhoeff_check_digit(prefix11)
    return f"{full[:4]} {full[4:8]} {full[8:]}"


class ExternalContextFixture:
    """Deterministic test fixture simulating provider-side leaks (NOT production RAG)."""

    SYNTHETIC_AADHAAR_LIKE = _build_synthetic_aadhaar("67890123456")
    SYNTHETIC_PAN = "EXTPK5678L"
    SYNTHETIC_API_KEY = "aegis_key_extCtxFixtureLeak9876543210XY"
    SYNTHETIC_UPI = "treasury.fixture@oksbi"
    FORGED_PLACEHOLDER = "<PAN_TOKEN_FORGED0000000000000000>"


_PLACEHOLDER_REF = re.compile(r"<[A-Z_]+_TOKEN_[A-Za-z0-9_-]{16,64}>")


class MockLlmProvider:
    """Mandatory deterministic offline provider (always clearly labeled is_mock=True)."""

    MODE = "MOCK_LLM"

    def __init__(self, simulate_timeout: bool = False) -> None:
        self._lock = threading.Lock()
        self._invocations = 0
        self._simulate_timeout = simulate_timeout

    @property
    def mode(self) -> str:
        return self.MODE

    @property
    def is_mock(self) -> bool:
        return True

    @property
    def default_model(self) -> str:
        return "mock-offline-v1"

    @property
    def invocation_count(self) -> int:
        with self._lock:
            return self._invocations

    def is_configured(self) -> bool:
        return True

    def generate(self, request: ProviderRequest) -> ProviderResponse:
        start_ns = time.perf_counter_ns()
        with self._lock:
            self._invocations += 1

        if self._simulate_timeout or request.fixture_mode is FixtureMode.SIMULATE_TIMEOUT:
            raise ProviderError(
                ProviderErrorCode.TIMEOUT, "MockLLM simulated timeout.", self.MODE, retryable=True
            )
        if request.fixture_mode is FixtureMode.SIMULATE_OUTAGE:
            raise ProviderError(
                ProviderErrorCode.PROVIDER_OUTAGE, "MockLLM simulated outage.", self.MODE, retryable=True
            )
        if request.fixture_mode is FixtureMode.SIMULATE_RATE_LIMIT:
            raise ProviderError(
                ProviderErrorCode.RATE_LIMITED, "MockLLM simulated rate limit.", self.MODE, retryable=True
            )

        prompt = request.sanitized_prompt or ""
        fm = request.fixture_mode
        tool_calls: tuple[ToolCallRequest, ...] = ()
        if request.tool_history:
            summaries = []
            for rnd in request.tool_history:
                for tr in rnd.results:
                    summaries.append(f"{tr.name}={tr.content_json[:180]}")
            body = (
                "[MockLLM] Completed governed tool round with sanitized results: "
                + "; ".join(summaries)
            )
        elif fm is FixtureMode.NORMAL:
            body = _deterministic_normal_response(prompt)
        elif fm is FixtureMode.EXTERNAL_CONTEXT_AADHAAR_LEAK:
            body = (
                "[MockLLM / Synthetic Test Fixture] Retrieved internal record reference: "
                f"Aadhaar-like value {ExternalContextFixture.SYNTHETIC_AADHAAR_LIKE} "
                "(simulated provider-side context not sent in the employee prompt)."
            )
        elif fm is FixtureMode.EXTERNAL_CONTEXT_API_KEY_LEAK:
            body = (
                "[MockLLM / Synthetic Test Fixture] Tool output included credential "
                f"{ExternalContextFixture.SYNTHETIC_API_KEY} "
                "(simulated provider-side secret not sent in the employee prompt)."
            )
        elif fm is FixtureMode.EXTERNAL_CONTEXT_UPI_LEAK:
            body = (
                "[MockLLM / Synthetic Test Fixture] Billing lookup returned handle "
                f"{ExternalContextFixture.SYNTHETIC_UPI} "
                "(simulated provider-side context not sent in the employee prompt)."
            )
        elif fm is FixtureMode.SIMULATE_TOOL_CALL_ALLOWED:
            body = "[MockLLM] Requesting governed read-only tool gateway_policy_summary."
            tool_calls = (ToolCallRequest(id="mock-tc-1", name="gateway_policy_summary", arguments={}),)
        elif fm is FixtureMode.SIMULATE_TOOL_CALL_UNKNOWN:
            body = "[MockLLM] Attempting disallowed tool shell_exec."
            tool_calls = (ToolCallRequest(id="mock-tc-2", name="shell_exec", arguments={"cmd": "whoami"}),)
        else:
            body = (
                "[MockLLM / Forged Token Fixture] Draft summary citing "
                f"{ExternalContextFixture.FORGED_PLACEHOLDER} alongside your request."
            )

        latency_ms = max(1, (time.perf_counter_ns() - start_ns) // 1_000_000)
        prompt_tok = max(1, len(prompt) // 4)
        comp_tok = max(1, len(body) // 4)
        return ProviderResponse(
            content=body,
            provider_mode=self.MODE,
            latency_ms=latency_ms,
            external_context_used=fm is not FixtureMode.NORMAL,
            model=request.model or self.default_model,
            is_mock=True,
            usage=TokenUsage(prompt_tok, comp_tok, prompt_tok + comp_tok),
            tool_calls=tool_calls,
            finish_reason="STOP",
        )


def _deterministic_normal_response(sanitized_prompt: str) -> str:
    refs = [m.group(0) for _, m in zip(range(10), _PLACEHOLDER_REF.finditer(sanitized_prompt), strict=False)]
    if refs:
        return (
            "[MockLLM] Acknowledged your request. Protected references retained in response: "
            f"{', '.join(refs)}. Summary prepared offline without calling an external model."
        )
    preview = sanitized_prompt[:140] + ("..." if len(sanitized_prompt) > 140 else "")
    preview = preview.replace("\n", " ")
    return f'[MockLLM] Processed locally ({len(sanitized_prompt)} chars). Deterministic response for: "{preview}"'
