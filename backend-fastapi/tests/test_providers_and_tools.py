from __future__ import annotations

import json
import os

import httpx
import pytest

from app.audit.service import AuditHmacService, AuditService
from app.core.enums import FixtureMode
from app.detection.engine import DetectionEngine
from app.gateway.orchestrator import GatewayExecutionOptions, GatewayOrchestrator
from app.policy.engine import PolicyEngine
from app.policy.models import PolicyRuleSnapshot
from app.policy.service import PolicyService
from app.provider.base import ProviderError, ProviderErrorCode, ProviderRequest
from app.provider.gemini import GeminiProvider
from app.provider.mock_llm import MockLlmProvider
from app.provider.openai_adapter import OpenAiProvider
from app.provider.registry import ProviderRegistry
from app.security.guards import EgressGuard, ResponseGuard
from app.tokenization.vault import TokenVault
from tests.conftest import login_as


def test_gemini_adapter_contract_and_error_normalization():
    captured_headers: dict[str, str] = {}
    captured_url = ""

    def ok_handler(request: httpx.Request) -> httpx.Response:
        nonlocal captured_url
        captured_url = str(request.url)
        captured_headers.update(dict(request.headers))
        return httpx.Response(
            200,
            json={
                "candidates": [
                    {
                        "content": {
                            "parts": [
                                {"text": "Gemini safe summary."},
                                {"functionCall": {"name": "gateway_policy_summary", "args": {}}},
                            ]
                        },
                        "finishReason": "STOP",
                    }
                ],
                "usageMetadata": {"promptTokenCount": 12, "candidatesTokenCount": 7, "totalTokenCount": 19},
            },
        )

    gem = GeminiProvider(
        enabled=True,
        api_key="fake-gemini-key-for-contract-test",
        model="gemini-2.0-flash",
        transport=httpx.MockTransport(ok_handler),
    )
    resp = gem.generate(ProviderRequest("r1", "hello", system_instruction="ctx"))
    assert "fake-gemini-key" not in captured_url
    assert captured_headers.get("x-goog-api-key") == "fake-gemini-key-for-contract-test"
    assert resp.content == "Gemini safe summary."
    assert resp.is_mock is False
    assert resp.usage.total_tokens == 19
    assert resp.tool_calls[0].name == "gateway_policy_summary"

    # 429 rate limit normalization
    gem_429 = GeminiProvider(
        enabled=True, api_key="k",
        transport=httpx.MockTransport(lambda _r: httpx.Response(429, json={})),
    )
    with pytest.raises(ProviderError) as exc:
        gem_429.generate(ProviderRequest("r2", "hi"))
    assert exc.value.code is ProviderErrorCode.RATE_LIMITED

    # 401 invalid credentials
    gem_401 = GeminiProvider(
        enabled=True, api_key="bad",
        transport=httpx.MockTransport(lambda _r: httpx.Response(401, json={})),
    )
    with pytest.raises(ProviderError) as exc2:
        gem_401.generate(ProviderRequest("r3", "hi"))
    assert exc2.value.code is ProviderErrorCode.INVALID_CREDENTIALS

    # Timeout
    def timeout_handler(_r: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timeout")

    gem_to = GeminiProvider(enabled=True, api_key="k", transport=httpx.MockTransport(timeout_handler))
    with pytest.raises(ProviderError) as exc3:
        gem_to.generate(ProviderRequest("r4", "hi"))
    assert exc3.value.code is ProviderErrorCode.TIMEOUT

    # Safety block
    gem_sb = GeminiProvider(
        enabled=True, api_key="k",
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"promptFeedback": {"blockReason": "SAFETY"}})),
    )
    with pytest.raises(ProviderError) as exc4:
        gem_sb.generate(ProviderRequest("r5", "hi"))
    assert exc4.value.code is ProviderErrorCode.SAFETY_BLOCKED


def test_openai_adapter_contract_and_error_normalization():
    captured_auth = ""

    def ok_handler(request: httpx.Request) -> httpx.Response:
        nonlocal captured_auth
        captured_auth = request.headers.get("authorization", "")
        return httpx.Response(
            200,
            json={
                "model": "gpt-4o-mini",
                "choices": [
                    {
                        "message": {
                            "content": "OpenAI safe answer.",
                            "tool_calls": [
                                {
                                    "id": "call_1",
                                    "function": {"name": "rag_metadata_lookup", "arguments": json.dumps({"limit": 3})},
                                }
                            ],
                        },
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
            },
        )

    oai = OpenAiProvider(
        enabled=True,
        api_key="fake-openai-key-for-contract-test",
        transport=httpx.MockTransport(ok_handler),
    )
    resp = oai.generate(ProviderRequest("r1", "hello", structured_json=True))
    assert captured_auth == "Bearer fake-openai-key-for-contract-test"
    assert resp.content == "OpenAI safe answer."
    assert resp.usage.total_tokens == 15
    assert resp.tool_calls[0].arguments == {"limit": 3}

    oai_500 = OpenAiProvider(
        enabled=True, api_key="k",
        transport=httpx.MockTransport(lambda _r: httpx.Response(503, text="down")),
    )
    with pytest.raises(ProviderError) as exc:
        oai_500.generate(ProviderRequest("r2", "hi"))
    assert exc.value.code is ProviderErrorCode.PROVIDER_OUTAGE


def test_zero_silent_fallback_and_block_zero_calls_on_instrumented_providers():
    det = DetectionEngine()
    pol = PolicyEngine()
    vault = TokenVault(os.urandom(32))
    gem = GeminiProvider(
        enabled=True, api_key="k",
        transport=httpx.MockTransport(lambda _r: httpx.Response(503, text="outage")),
    )
    oai = OpenAiProvider(
        enabled=True, api_key="k",
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"choices": [{"message": {"content": "x"}}]})),
    )
    mock = MockLlmProvider()
    reg = ProviderRegistry({"GEMINI": gem, "OPENAI": oai, "MOCK_LLM": mock}, default_provider="GEMINI")
    orch = GatewayOrchestrator(
        det, pol, PolicyService(), vault, EgressGuard(det, pol), ResponseGuard(det, pol),
        audit_service=AuditService(), hmac_service=AuditHmacService(os.urandom(32)),
        provider_registry=reg,
    )
    snap = PolicyRuleSnapshot.default_academic_baseline([])

    # BLOCK invokes ZERO providers across registry
    blocked = orch.process_prompt(
        None, 1, "u", "EMPLOYEE", "Key aegis_key_neverCallAnyProvider123456",
        GatewayExecutionOptions(policy_snapshot_override=snap, persist_audit=False),
    )
    assert blocked.verdict == "BLOCK"
    assert gem.invocation_count == 0
    assert oai.invocation_count == 0
    assert mock.invocation_count == 0

    # GEMINI failure returns ERROR and MUST NOT silently call OPENAI or MOCK_LLM
    failed = orch.process_prompt(
        None, 1, "u", "EMPLOYEE", "Ordinary safe prompt.",
        GatewayExecutionOptions(policy_snapshot_override=snap, persist_audit=False, provider_name="GEMINI"),
    )
    assert failed.verdict == "ERROR"
    assert failed.error_code == "PROVIDER_OUTAGE"
    assert gem.invocation_count == 1
    assert oai.invocation_count == 0
    assert mock.invocation_count == 0


def test_governed_tools_allowlist_and_simulated_provider_failures(client):
    h = login_as(client, "test_admin", "AdmTest#Synthetic2026")
    tools = client.get("/api/tools").json()
    assert {t["name"] for t in tools} == {"gateway_policy_summary", "rag_metadata_lookup"}

    ok = client.post("/api/tools/evaluate", json={"toolName": "gateway_policy_summary", "arguments": {}}, headers=h)
    assert ok.status_code == 200
    assert ok.json()["allowed"] is True
    assert ok.json()["sanitizedOutput"]["totalPolicies"] == 18

    bad_tool = client.post("/api/tools/evaluate", json={"toolName": "shell_exec", "arguments": {"cmd": "id"}}, headers=h)
    assert bad_tool.status_code == 200
    assert bad_tool.json()["allowed"] is False
    assert bad_tool.json()["status"] == "REJECTED_UNKNOWN_TOOL"

    bad_args = client.post("/api/tools/evaluate", json={"toolName": "gateway_policy_summary", "arguments": {"extra": "x"}}, headers=h)
    assert bad_args.json()["status"] == "REJECTED_INVALID_ARGUMENTS"

    # Gateway simulated provider timeout
    timeout_res = client.post(
        "/api/chat",
        json={"prompt": "Hello", "fixtureMode": FixtureMode.SIMULATE_TIMEOUT.value},
        headers=h,
    )
    assert timeout_res.status_code == 200
    assert timeout_res.json()["verdict"] == "ERROR"
    assert timeout_res.json()["errorCode"] == "TIMEOUT"

    # Gateway simulated allowed vs disallowed tool calls
    sim_ok = client.post(
        "/api/chat",
        json={"prompt": "Summarize policies", "enableGovernedTools": True, "fixtureMode": FixtureMode.SIMULATE_TOOL_CALL_ALLOWED.value},
        headers=h,
    )
    assert sim_ok.json()["toolDecisions"][0]["allowed"] is True

    sim_bad = client.post(
        "/api/chat",
        json={"prompt": "Run shell", "enableGovernedTools": True, "fixtureMode": FixtureMode.SIMULATE_TOOL_CALL_UNKNOWN.value},
        headers=h,
    )
    assert sim_bad.json()["toolDecisions"][0]["allowed"] is False
    assert sim_bad.json()["toolDecisions"][0]["status"] == "REJECTED_UNKNOWN_TOOL"
