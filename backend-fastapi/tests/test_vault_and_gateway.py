from __future__ import annotations

import os

from app.audit.service import AuditHmacService, AuditService, csv_cell
from app.core.enums import EntityCategory, FixtureMode
from app.detection.engine import DetectionEngine
from app.gateway.orchestrator import GatewayExecutionOptions, GatewayOrchestrator
from app.policy.engine import PolicyEngine
from app.policy.models import PolicyRuleSnapshot
from app.policy.service import PolicyService
from app.provider.mock_llm import ExternalContextFixture, MockLlmProvider
from app.security.guards import EgressGuard, ResponseGuard
from app.tokenization.vault import TokenVault
from tests.conftest import login_as


def test_token_vault_roundtrip_aad_tamper_and_expiry():
    now = [1000.0]
    vault = TokenVault(os.urandom(32), ttl_seconds=10, clock=lambda: now[0])
    m1 = vault.store("req-1", 42, EntityCategory.EMAIL, "alice@example.in", "EMAIL_1")
    m2 = vault.store("req-1", 42, EntityCategory.EMAIL, "alice@example.in", "EMAIL_2")
    assert m1.token_id != m2.token_id
    assert vault._get_nonce_for_test(m1.token_id) != vault._get_nonce_for_test(m2.token_id)

    ok = vault.restore(m1.placeholder, "req-1", 42)
    assert ok.restored and ok.value == "alice@example.in"
    assert vault.restore(m1.placeholder, "req-2", 42).status == "CROSS_REQUEST_REJECTED"
    assert vault.restore(m1.placeholder, "req-1", 99).status == "CROSS_USER_REJECTED"
    assert vault.restore("<PAN_TOKEN_FORGED0000000000000000>", "req-1", 42).status == "UNKNOWN_OR_EXPIRED_TOKEN"

    # Tamper ciphertext -> GCM tag fails
    vault._tamper_ciphertext_for_test(m1.token_id)
    assert vault.restore(m1.placeholder, "req-1", 42).status == "INTEGRITY_CHECK_FAILED"

    # Expiry cleanup
    now[0] += 11.0
    assert vault.restore(m2.placeholder, "req-1", 42).status == "UNKNOWN_OR_EXPIRED_TOKEN"
    assert vault.active_entry_count() == 0


def test_gateway_mask_block_egress_defect_and_fail_closed():
    det = DetectionEngine()
    pol = PolicyEngine()
    vault = TokenVault(os.urandom(32), ttl_seconds=300)
    provider = MockLlmProvider()
    orch = GatewayOrchestrator(
        det, pol, PolicyService(), vault,
        EgressGuard(det, pol), ResponseGuard(det, pol),
        provider, AuditService(), AuditHmacService(os.urandom(32)),
    )
    snap = PolicyRuleSnapshot.default_academic_baseline([])

    # MASK flow: provider sees placeholder only, user receives restored value
    masked = orch.process_prompt(
        None, 1, "emp", "EMPLOYEE", "Email user.secret@example.in now.",
        GatewayExecutionOptions(policy_snapshot_override=snap, persist_audit=False),
    )
    assert masked.verdict == "MASK"
    assert masked.provider_invoked is True
    assert "user.secret@example.in" not in masked.serialized_outbound_payload
    assert "user.secret@example.in" in masked.final_response

    # BLOCK flow: zero provider invocations
    before = provider.invocation_count
    blocked = orch.process_prompt(
        None, 1, "emp", "EMPLOYEE", "Key aegis_key_unitTestBlock1234567890X",
        GatewayExecutionOptions(policy_snapshot_override=snap, persist_audit=False),
    )
    assert blocked.verdict == "BLOCK"
    assert blocked.provider_invoked is False
    assert provider.invocation_count == before

    # Injected sanitisation defect -> EgressGuard halts transmission before provider call
    defect = orch.process_prompt(
        None, 1, "emp", "EMPLOYEE", "Email leak.defect@example.in now.",
        GatewayExecutionOptions(policy_snapshot_override=snap, persist_audit=False, inject_sanitization_defect_for_test=True),
    )
    assert defect.verdict == "ERROR"
    assert defect.egress_passed is False
    assert defect.provider_invoked is False
    assert provider.invocation_count == before

    # External-context leak caught by ResponseGuard
    ext = orch.process_prompt(
        None, 1, "emp", "EMPLOYEE", "Fetch onboarding summary.",
        GatewayExecutionOptions(
            policy_snapshot_override=snap, persist_audit=False,
            fixture_mode=FixtureMode.EXTERNAL_CONTEXT_AADHAAR_LEAK,
        ),
    )
    assert ext.response_leaks_caught >= 1
    assert ExternalContextFixture.SYNTHETIC_AADHAAR_LIKE not in ext.final_response

    # Fail-closed when db is None and no snapshot override
    fc = orch.process_prompt(
        None, 1, "emp", "EMPLOYEE", "Ordinary prompt.",
        GatewayExecutionOptions(policy_snapshot_override=None, persist_audit=False),
    )
    assert fc.verdict == "ERROR"
    assert fc.provider_invoked is False


def test_audit_and_csv_contain_no_plaintext_and_neutralize_formulas(client):
    h = login_as(client, "test_admin", "AdmTest#Synthetic2026")
    secret_email = "never.audit.this@example.in"
    secret_aadhaar = "4912 3456 7893"
    resp = client.post(
        "/api/chat",
        json={"prompt": f"Process Aadhaar {secret_aadhaar} and email {secret_email}."},
        headers=h,
    )
    assert resp.status_code == 200
    assert resp.json()["verdict"] == "MASK"

    audit = client.get("/api/admin/audit", headers=h)
    assert audit.status_code == 200
    assert secret_email not in audit.text
    assert secret_aadhaar not in audit.text
    assert "491234567893" not in audit.text

    export = client.get("/api/admin/audit/export", headers=h)
    assert export.status_code == 200
    assert secret_email not in export.text
    assert secret_aadhaar not in export.text

    assert csv_cell("=CMD()").startswith("\"'=")
    assert csv_cell("@SUM(A1)").startswith("\"'@")
