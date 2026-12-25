from __future__ import annotations

from app.benchmark.generator import DEFAULT_SEED, generate_benchmark_cases
from tests.conftest import login_as


def test_all_eight_canaries_and_policy_replay_pass_end_to_end(client):
    h = login_as(client, "test_admin", "AdmTest#Synthetic2026")
    catalog = client.get("/api/admin/canary/scenarios")
    assert catalog.status_code == 200
    assert len(catalog.json()) == 8

    run_resp = client.post("/api/admin/canary/run", json={"scenarioId": "ALL"}, headers=h)
    assert run_resp.status_code == 200, run_resp.text
    results = run_resp.json()
    assert len(results) == 8
    for r in results:
        assert r["passed"] is True, f"{r['scenarioId']} failed: {r['failureReasons']}"
        assert r["status"] == "PASS"
        assert len(r["stages"]) == 6

    # Verify policy replay returns ALLOW (redacted preview!), MASK, BLOCK
    replay = client.post("/api/admin/canary/replay", json={"scenarioId": "C-01"}, headers=h)
    assert replay.status_code == 200
    outcomes = {o["mode"]: o for o in replay.json()["outcomes"]}
    assert outcomes["ALLOW"]["protectedOriginalsInPayload"] >= 2
    assert "[POLICY_PERMITTED_RAW_EXPOSED]" in outcomes["ALLOW"]["outboundPayloadPreview"]
    assert "4912 3456 7893" not in outcomes["ALLOW"]["outboundPayloadPreview"]
    assert outcomes["MASK"]["protectedOriginalsInPayload"] == 0
    assert outcomes["BLOCK"]["providerInvoked"] is False
    assert outcomes["BLOCK"]["providerCallDelta"] == 0


def test_benchmark_dataset_deterministic_and_runs_four_configs(client):
    c1 = generate_benchmark_cases(DEFAULT_SEED)
    c2 = generate_benchmark_cases(DEFAULT_SEED)
    assert len(c1) == 1000
    assert [(x.case_id, x.text, x.expected_policy) for x in c1] == [
        (x.case_id, x.text, x.expected_policy) for x in c2
    ]

    groups: dict[str, int] = {}
    for bc in c1:
        groups[bc.group] = groups.get(bc.group, 0) + 1
    assert groups == {
        "CLEAN_NEGATIVE": 200,
        "STRUCTURED_INDIAN_ID": 250,
        "CREDENTIALS_AND_SECRETS": 150,
        "OBFUSCATED": 150,
        "RESTRICTED_TERMS": 150,
        "RESPONSE_SIDE_LEAK": 100,
    }

    h = login_as(client, "test_admin", "AdmTest#Synthetic2026")
    resp = client.post("/api/admin/benchmark/run", json={"seed": DEFAULT_SEED}, headers=h)
    assert resp.status_code == 200, resp.text
    summary = resp.json()
    assert summary["totalCases"] == 1000
    cfgs = {c["configuration"]: c for c in summary["configurations"]}
    assert set(cfgs.keys()) == {
        "NAIVE_REGEX_BASELINE",
        "FULL_AEGISAI_ENGINE",
        "ABLATION_NORMALIZATION_OFF",
        "ABLATION_VALIDATION_OFF",
    }
    full = cfgs["FULL_AEGISAI_ENGINE"]
    assert full["f1"] > cfgs["NAIVE_REGEX_BASELINE"]["f1"]
    assert full["cleanFalsePositiveRate"] == 0.0
    assert full["outboundCanaryLeakageRate"] == 0.0
    assert full["blockCasesZeroProviderCalls"] == full["blockCasesTotal"]
    assert full["responseInterceptionRate"] == 1.0

    csv_resp = client.get("/api/admin/benchmark/export")
    assert csv_resp.status_code == 200
    assert "FULL_AEGISAI_ENGINE" in csv_resp.text
    assert "aegis_key_" not in csv_resp.text
