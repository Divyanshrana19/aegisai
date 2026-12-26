from __future__ import annotations

import json
import os
from unittest.mock import patch

import httpx
import pytest

from app.benchmark.service import BenchmarkService
from app.core.enums import DocumentVisibility, Role
from app.db.models import RagDocument
from app.detection.checksums import compute_verhoeff_check_digit
from app.detection.contextual import (
    CUSTOM_PATTERN_MAX_INPUT_LEN,
    CUSTOM_PATTERN_MAX_MATCHES,
    CustomPatternTimeoutError,
    detect_custom_patterns,
    find_custom_pattern_matches,
    validate_safe_custom_regex,
)
from app.detection.engine import DetectionEngine
from app.detection.models import CustomPatternRule
from app.gateway.orchestrator import GatewayExecutionOptions, GatewayOrchestrator
from app.normalization.normalizer import NormalizationConfig, TextNormalizer
from app.policy.engine import PolicyEngine
from app.policy.models import PolicyRuleSnapshot
from app.policy.service import PolicyService
from app.provider.base import (
    ProviderError,
    ProviderErrorCode,
    ToolCallRequest,
)
from app.provider.gemini import GeminiProvider
from app.provider.mock_llm import MockLlmProvider
from app.provider.openai_adapter import OpenAiProvider
from app.provider.registry import ProviderRegistry
from app.rag.embeddings import (
    GeminiEmbeddingProvider,
    LocalHashEmbeddingProvider,
    OpenAiEmbeddingProvider,
)
from app.rag.service import RagQueryBlockedError, RagService
from app.security.guards import EgressGuard, ResponseGuard
from app.security.outbound import OutboundSanitizer
from app.tokenization.vault import TokenVault
from app.tools.registry import GovernedToolRegistry, RegisteredTool
from tests.conftest import login_as


def _synthetic_aadhaar(prefix11: str = "45678901234") -> str:
    full = prefix11 + compute_verhoeff_check_digit(prefix11)
    return f"{full[:4]} {full[4:8]} {full[8:]}"


class _SpyEmbeddingProvider:
    MODE = "LOCAL_HASH"
    DIMS = 128

    def __init__(self) -> None:
        self._inner = LocalHashEmbeddingProvider()
        self.calls: list[str] = []

    @property
    def mode(self) -> str:
        return self.MODE

    @property
    def dimensions(self) -> int:
        return self.DIMS

    @property
    def invocation_count(self) -> int:
        return len(self.calls)

    def embed(self, text: str) -> list[float]:
        self.calls.append(text)
        return self._inner.embed(text)


# ---- Defect 3.1: RAG Query Embedding Bypass ----
def test_rag_query_privacy_sanitizes_mask_and_blocks_before_embedding(client):
    h_adm = login_as(client, "test_admin", "AdmTest#Synthetic2026")
    app = client.app
    spy_emb = _SpyEmbeddingProvider()
    orig_rag: RagService = app.state.rag_service
    orig_emb = orig_rag._embedding_provider
    orig_rag._embedding_provider = spy_emb
    spy_llm = MockLlmProvider()
    orig_reg: ProviderRegistry = app.state.provider_registry
    orig_orch: GatewayOrchestrator = app.state.orchestrator
    orig_providers = orig_reg._providers
    orig_reg._providers = {**orig_providers, "MOCK_LLM": spy_llm}

    try:
        # Ingest harmless ORG doc first
        ing = client.post(
            "/api/rag/documents",
            json={
                "title": "Retention Guide",
                "filename": "retention.md",
                "visibility": "ORG",
                "contentText": "Standard retention window is 30 days for workspace metadata.",
            },
            headers=h_adm,
        )
        assert ing.status_code == 201
        doc_id = ing.json()["id"]
        spy_emb.calls.clear()

        # 1. Direct /api/rag/search BLOCK -> HTTP 403 and ZERO embedding calls
        blocked_search = client.post(
            "/api/rag/search",
            json={"query": "retention for key aegis_key_neverSendToEmbeddings99999"},
            headers=h_adm,
        )
        assert blocked_search.status_code == 403
        assert spy_emb.invocation_count == 0

        # 2. Direct /api/rag/search MASK -> embedding receives ONLY redacted query
        raw_email = "alice.synthetic@example.in"
        masked_search = client.post(
            "/api/rag/search",
            json={"query": f"retention window for {raw_email}", "topK": 3},
            headers=h_adm,
        )
        assert masked_search.status_code == 200
        assert spy_emb.invocation_count == 1
        assert raw_email not in spy_emb.calls[0]
        assert "[REDACTED_EMAIL]" in spy_emb.calls[0]

        # 3. /api/chat with useRag=True & BLOCK -> ZERO embedding calls AND ZERO LLM calls
        spy_emb.calls.clear()
        llm_before = spy_llm.invocation_count
        chat_block = client.post(
            "/api/chat",
            json={
                "prompt": "retention with aegis_key_chatRagBlockSecret12345678",
                "useRag": True,
            },
            headers=h_adm,
        )
        assert chat_block.status_code == 200
        assert chat_block.json()["verdict"] == "BLOCK"
        assert spy_emb.invocation_count == 0
        assert spy_llm.invocation_count == llm_before

        # 4. /api/chat with useRag=True & MASK -> embedding receives redacted text (NO raw email, NO vault token!)
        spy_emb.calls.clear()
        raw_pan = "ABCPK1234F"
        chat_mask = client.post(
            "/api/chat",
            json={
                "prompt": f"Summarize retention window for {raw_email} PAN {raw_pan}",
                "useRag": True,
            },
            headers=h_adm,
        )
        assert chat_mask.status_code == 200
        assert spy_emb.invocation_count == 1
        sent_to_emb = spy_emb.calls[0]
        assert raw_email not in sent_to_emb
        assert raw_pan not in sent_to_emb
        assert "_TOKEN_" not in sent_to_emb
        assert "[REDACTED_EMAIL]" in sent_to_emb
        assert "[REDACTED_PAN]" in sent_to_emb

        # Cleanup doc
        assert client.delete(f"/api/rag/documents/{doc_id}", headers=h_adm).status_code == 204
    finally:
        orig_rag._embedding_provider = orig_emb
        orig_reg._providers = orig_providers
        app.state.orchestrator = orig_orch


def test_external_embedding_adapters_contract_and_error_handling():
    def ok_oai(req: httpx.Request) -> httpx.Response:
        assert req.headers.get("authorization") == "Bearer test-oai-key"
        return httpx.Response(200, json={"data": [{"embedding": [3.0, 4.0]}]})

    oai = OpenAiEmbeddingProvider(api_key="test-oai-key", expected_dimensions=2, transport=httpx.MockTransport(ok_oai))
    vec = oai.embed("sanitized text")
    assert len(vec) == 2
    assert abs(vec[0] - 0.6) < 1e-6 and abs(vec[1] - 0.8) < 1e-6

    def ok_gem(req: httpx.Request) -> httpx.Response:
        assert req.headers.get("x-goog-api-key") == "test-gem-key"
        assert "test-gem-key" not in str(req.url)
        return httpx.Response(200, json={"embedding": {"values": [1.0, 0.0, 0.0]}})

    gem = GeminiEmbeddingProvider(api_key="test-gem-key", expected_dimensions=3, transport=httpx.MockTransport(ok_gem))
    assert gem.embed("sanitized text") == [1.0, 0.0, 0.0]

    # Non-finite vector rejected
    bad_oai = OpenAiEmbeddingProvider(
        api_key="k",
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"data": [{"embedding": ["nan", 1.0]}]})),
    )
    with pytest.raises(ProviderError) as exc:
        bad_oai.embed("x")
    assert exc.value.code is ProviderErrorCode.INVALID_RESPONSE

    # 429 rate-limit normalized cleanly (no fallback)
    rl_gem = GeminiEmbeddingProvider(
        api_key="k",
        transport=httpx.MockTransport(lambda _r: httpx.Response(429, json={})),
    )
    with pytest.raises(ProviderError) as exc2:
        rl_gem.embed("x")
    assert exc2.value.code is ProviderErrorCode.RATE_LIMITED


def test_rag_embedding_provider_mismatch_and_blocked_direct_service(client):
    app = client.app
    sf = app.state.session_factory
    with sf() as db:
        # Persist a doc stamped with a different embedding provider ("OPENAI")
        doc = RagDocument(
            owner_user_id=1,
            title="Foreign Embedding Doc",
            source_name="foreign.txt",
            doc_type="TXT",
            visibility=DocumentVisibility.ORG.value,
            content_sha256="0" * 64,
            embedding_provider="OPENAI",
            chunk_count=1,
            byte_size=10,
        )
        db.add(doc)
        db.flush()
        # Local hash search must NOT score a chunk created by OPENAI embeddings
        hits = app.state.rag_service.search(db, user_id=1, role=Role.SECURITY_ADMIN.value, query="foreign embedding")
        assert all(h.document_id != doc.id for h in hits)
        with pytest.raises(RagQueryBlockedError):
            app.state.rag_service.search(
                db, user_id=1, role=Role.SECURITY_ADMIN.value,
                query="leak aegis_key_blockedDirectRagService12345",
            )
        db.delete(doc)
        db.commit()


# ---- Defect 3.2: MASK Policy Bypass in Governed Tool Outputs ----
def test_governed_tool_masks_sensitive_outputs_nested_fields_and_keys(client):
    app = client.app
    det = DetectionEngine()
    pol = PolicyEngine()
    ps = PolicyService()
    san = OutboundSanitizer(det, pol, EgressGuard(det, pol))
    reg = GovernedToolRegistry(det, pol, ps, san)

    raw_email = "leak.owner@example.in"
    raw_pan = "ABCPK1234F"
    raw_aadhaar = _synthetic_aadhaar()
    raw_secret = "aegis_key_toolBlockedSecret9876543210X"

    from app.tools.registry import EmptyArgs

    reg._tools["mask_probe"] = RegisteredTool(
        definition=reg.definitions()[0],
        args_model=EmptyArgs,
        required_role=None,
        handler=lambda _db, _u, _r, _a: {
            "title": f"Owner contact {raw_email}",
            "nested": [{"pan": raw_pan, "uid": raw_aadhaar}],
            f"key_{raw_email}": "meta",
        },
    )
    reg._tools["block_probe"] = RegisteredTool(
        definition=reg.definitions()[0],
        args_model=EmptyArgs,
        required_role=None,
        handler=lambda _db, _u, _r, _a: {"metadata": {"title": f"Secret {raw_secret}"}},
    )
    reg._tools["fail_probe"] = RegisteredTool(
        definition=reg.definitions()[0],
        args_model=EmptyArgs,
        required_role=None,
        handler=lambda _db, _u, _r, _a: {"bad": object()},  # non-serializable!
    )

    with app.state.session_factory() as db:
        masked = reg.evaluate_and_execute(
            db, ToolCallRequest("t1", "mask_probe", {}), user_id=1, user_role=Role.SECURITY_ADMIN.value
        )
        assert masked.allowed is True
        assert masked.status == "EXECUTED_MASKED"
        assert masked.sanitized_output is not None
        dump = json.dumps(masked.sanitized_output)
        assert raw_email not in dump
        assert raw_pan not in dump
        assert raw_aadhaar not in dump
        assert "[REDACTED_EMAIL]" in dump
        assert "[REDACTED_PAN]" in dump
        assert "[REDACTED_AADHAAR_LIKE]" in dump

        blocked = reg.evaluate_and_execute(
            db, ToolCallRequest("t2", "block_probe", {}), user_id=1, user_role=Role.SECURITY_ADMIN.value
        )
        assert blocked.allowed is False
        assert blocked.status == "REJECTED_SENSITIVE_OUTPUT"
        assert blocked.sanitized_output is None

        failed = reg.evaluate_and_execute(
            db, ToolCallRequest("t3", "fail_probe", {}), user_id=1, user_role=Role.SECURITY_ADMIN.value
        )
        assert failed.allowed is False
        assert failed.status == "REJECTED_SERIALIZATION_FAILURE"
        assert failed.sanitized_output is None


# ---- Defect 3.3: Custom Regex ReDoS Protection ----
@pytest.mark.parametrize(
    "bad_pattern",
    [
        r"(a|aa)+$",
        r"(a+)+$",
        r"((a)*)+",
        r"([a-z]|a)+",
        r"(.*|x)+",
        r"(a|a)+",
        r"(a{1,5}){2,}",
        r"(\w+)\1",
        r"(?=foo)bar",
        r"(?!foo)bar",
        r"(?<=foo)bar",
        r"(?<!foo)bar",
        r"a{1,999}",
        r"(abc",
        r"x" * 161,
    ],
)
def test_custom_pattern_rejects_adversarial_redos_patterns(bad_pattern: str):
    with pytest.raises(ValueError):
        validate_safe_custom_regex(bad_pattern)


def test_custom_pattern_bounds_and_timeout_fail_closed():
    # Match count cap
    spans = find_custom_pattern_matches(r"AB-\d{2}", " ".join(f"AB-{i:02d}" for i in range(80)))
    assert len(spans) == CUSTOM_PATTERN_MAX_MATCHES

    # Input length bound
    with pytest.raises(ValueError, match="limit"):
        find_custom_pattern_matches(r"AB-\d{2}", "x" * (CUSTOM_PATTERN_MAX_INPUT_LEN + 1))

    from app.core.enums import PolicyAction

    # Simulated regex timeout MUST raise CustomPatternTimeoutError and fail closed in gateway
    view = TextNormalizer().normalize("badge BDG-1234 test", NormalizationConfig.full()).primary_view
    rule = CustomPatternRule(1, "EMP_BADGE", r"BDG-\d{4}", PolicyAction.BLOCK, True, "GLOBAL", "Badge")
    with patch("app.detection.contextual.find_custom_pattern_matches", side_effect=TimeoutError("boom")):
        with pytest.raises(TimeoutError):
            detect_custom_patterns("badge BDG-1234 test", view, [rule], [])

    det = DetectionEngine()
    pol = PolicyEngine()
    vault = TokenVault(os.urandom(32))
    spy = MockLlmProvider()
    orch = GatewayOrchestrator(
        det, pol, PolicyService(), vault, EgressGuard(det, pol), ResponseGuard(det, pol),
        ai_provider=spy,
    )
    snap = PolicyRuleSnapshot.default_academic_baseline([], custom_patterns=[rule])
    with patch(
        "app.detection.contextual.find_custom_pattern_matches",
        side_effect=CustomPatternTimeoutError("timeout"),
    ):
        res = orch.process_prompt(
            None, 1, "u", "EMPLOYEE", "badge BDG-1234 test",
            GatewayExecutionOptions(policy_snapshot_override=snap, persist_audit=False),
        )
    assert res.verdict == "ERROR"
    assert res.provider_invoked is False
    assert spy.invocation_count == 0


# ---- Stage 3.1: Bounded Tool-Call Roundtrip (Gemini + OpenAI + Mock) ----
def test_complete_bounded_tool_call_cycle_gemini_and_openai(client):
    app = client.app
    det = DetectionEngine()
    pol = PolicyEngine()
    ps = PolicyService()
    san = OutboundSanitizer(det, pol, EgressGuard(det, pol))
    tools = GovernedToolRegistry(det, pol, ps, san)

    # 1. Gemini 2-round cycle: functionCall -> functionResponse -> final text
    gem_payloads: list[dict] = []

    def gem_handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content)
        gem_payloads.append(body)
        if len(gem_payloads) == 1:
            return httpx.Response(
                200,
                json={
                    "candidates": [{"content": {"parts": [{"functionCall": {"name": "gateway_policy_summary", "args": {}}}]}}],
                    "usageMetadata": {"promptTokenCount": 5, "candidatesTokenCount": 3, "totalTokenCount": 8},
                },
            )
        return httpx.Response(
            200,
            json={
                "candidates": [{"content": {"parts": [{"text": "Policy count confirmed from sanitized tool result."}]}}],
                "usageMetadata": {"promptTokenCount": 9, "candidatesTokenCount": 6, "totalTokenCount": 15},
            },
        )

    gem = GeminiProvider(enabled=True, api_key="k", transport=httpx.MockTransport(gem_handler))
    orch_g = GatewayOrchestrator(
        det, pol, ps, TokenVault(os.urandom(32)), EgressGuard(det, pol), ResponseGuard(det, pol),
        ai_provider=gem, tool_registry=tools, outbound_sanitizer=san, max_tool_rounds=2,
    )
    with app.state.session_factory() as db:
        res_g = orch_g.process_prompt(
            db, 1, "adm", "SECURITY_ADMIN", "Check policies",
            GatewayExecutionOptions(enable_governed_tools=True, persist_audit=False),
        )
    assert len(gem_payloads) == 2
    assert any(p.get("role") == "user" and any("functionResponse" in part for part in p.get("parts", [])) for p in gem_payloads[1]["contents"])
    assert res_g.final_response == "Policy count confirmed from sanitized tool result."
    assert res_g.prompt_tokens == 14
    assert res_g.tool_decisions[0]["allowed"] is True

    # 2. OpenAI infinite tool loop is strictly capped at max_tool_rounds=2
    oai_calls = 0

    def oai_loop(_req: httpx.Request) -> httpx.Response:
        nonlocal oai_calls
        oai_calls += 1
        return httpx.Response(
            200,
            json={
                "choices": [{
                    "message": {
                        "content": None,
                        "tool_calls": [{
                            "id": f"call_{oai_calls}",
                            "function": {"name": "gateway_policy_summary", "arguments": "{}"},
                        }],
                    }
                }],
                "usage": {"prompt_tokens": 4, "completion_tokens": 2, "total_tokens": 6},
            },
        )

    oai = OpenAiProvider(enabled=True, api_key="k", transport=httpx.MockTransport(oai_loop))
    orch_o = GatewayOrchestrator(
        det, pol, ps, TokenVault(os.urandom(32)), EgressGuard(det, pol), ResponseGuard(det, pol),
        ai_provider=oai, tool_registry=tools, outbound_sanitizer=san, max_tool_rounds=2,
    )
    with app.state.session_factory() as db:
        res_o = orch_o.process_prompt(
            db, 1, "adm", "SECURITY_ADMIN", "Loop check",
            GatewayExecutionOptions(enable_governed_tools=True, persist_audit=False),
        )
    # 1 initial call + 2 bounded tool rounds = 3 total calls max!
    assert oai_calls == 3
    assert len(res_o.tool_decisions) == 2


# ---- Stage 3.2: Full-Path Benchmark Verification ----
def test_benchmark_uses_full_gateway_path_with_p99_and_real_block_count(client):
    app = client.app
    det = DetectionEngine()
    pol = PolicyEngine()
    svc = BenchmarkService(det, pol, ResponseGuard(det, pol))
    with app.state.session_factory() as db:
        out = svc.run_and_persist(db, seed=42)
    configs = {c["configuration"]: c for c in out["configurations"]}  # type: ignore[index]
    full = configs["FULL_AEGISAI_ENGINE"]
    assert full["blockCasesTotal"] > 0
    assert full["blockCasesZeroProviderCalls"] == full["blockCasesTotal"]
    assert full["outboundMaskLeakValues"] == 0
    assert "detectorP99Ms" in full
    assert "gatewayP99Ms" in full
    assert "endToEndP99Ms" in full
    assert "failureRate" in full
    assert "providerMedianMs" in full
    assert full["failureRate"] == 0.0
