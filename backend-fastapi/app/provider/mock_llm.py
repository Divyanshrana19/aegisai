from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass
from typing import Protocol

from app.core.enums import FixtureMode
from app.detection.checksums import compute_verhoeff_check_digit


def _build_synthetic_aadhaar(prefix11: str) -> str:
    full = prefix11 + compute_verhoeff_check_digit(prefix11)
    return f"{full[:4]} {full[4:8]} {full[8:]}"


class ExternalContextFixture:
    """Separately seeded synthetic fixture simulating provider-side context (NOT RAG)."""

    SYNTHETIC_AADHAAR_LIKE = _build_synthetic_aadhaar("67890123456")
    SYNTHETIC_PAN = "EXTPK5678L"
    SYNTHETIC_API_KEY = "aegis_key_extCtxFixtureLeak9876543210XY"
    SYNTHETIC_UPI = "treasury.fixture@oksbi"
    FORGED_PLACEHOLDER = "<PAN_TOKEN_FORGED0000000000000000>"


@dataclass(frozen=True)
class ProviderRequest:
    request_id: str
    sanitized_prompt: str
    fixture_mode: FixtureMode = FixtureMode.NORMAL


@dataclass(frozen=True)
class ProviderResponse:
    content: str
    provider_mode: str
    latency_ms: int
    external_context_used: bool


class AiProvider(Protocol):
    @property
    def mode(self) -> str: ...

    def generate(self, request: ProviderRequest) -> ProviderResponse: ...


_PLACEHOLDER_REF = re.compile(r"<[A-Z_]+_TOKEN_[A-Za-z0-9_-]{16,64}>")


class MockLlmProvider:
    """Mandatory offline deterministic provider with invocation counter."""

    MODE = "MOCK_LLM"

    def __init__(self, simulate_timeout: bool = False) -> None:
        self._lock = threading.Lock()
        self._invocations = 0
        self._simulate_timeout = simulate_timeout

    @property
    def mode(self) -> str:
        return self.MODE

    @property
    def invocation_count(self) -> int:
        with self._lock:
            return self._invocations

    def generate(self, request: ProviderRequest) -> ProviderResponse:
        start_ns = time.perf_counter_ns()
        with self._lock:
            self._invocations += 1
        if self._simulate_timeout:
            raise TimeoutError("MockLLM simulated provider timeout")

        prompt = request.sanitized_prompt or ""
        fm = request.fixture_mode
        if fm is FixtureMode.NORMAL:
            body = _deterministic_normal_response(prompt)
        elif fm is FixtureMode.EXTERNAL_CONTEXT_AADHAAR_LEAK:
            body = (
                "[MockLLM / Synthetic External-Context Fixture] Retrieved internal record reference: "
                f"Aadhaar-like value {ExternalContextFixture.SYNTHETIC_AADHAAR_LIKE} "
                "(simulated provider-side context not sent in the employee prompt)."
            )
        elif fm is FixtureMode.EXTERNAL_CONTEXT_API_KEY_LEAK:
            body = (
                "[MockLLM / Synthetic External-Context Fixture] Tool output included credential "
                f"{ExternalContextFixture.SYNTHETIC_API_KEY} "
                "(simulated provider-side secret not sent in the employee prompt)."
            )
        elif fm is FixtureMode.EXTERNAL_CONTEXT_UPI_LEAK:
            body = (
                "[MockLLM / Synthetic External-Context Fixture] Billing lookup returned handle "
                f"{ExternalContextFixture.SYNTHETIC_UPI} "
                "(simulated provider-side context not sent in the employee prompt)."
            )
        else:
            body = (
                "[MockLLM / Forged Token Fixture] Draft summary citing "
                f"{ExternalContextFixture.FORGED_PLACEHOLDER} alongside your request."
            )
        latency_ms = max(1, (time.perf_counter_ns() - start_ns) // 1_000_000)
        return ProviderResponse(body, self.MODE, latency_ms, fm is not FixtureMode.NORMAL)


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
