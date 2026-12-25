from __future__ import annotations

import base64

from app.core.enums import EntityCategory, PolicyAction, TermMatchMode
from app.detection.checksums import (
    compute_luhn_check_digit,
    compute_verhoeff_check_digit,
    is_valid_luhn,
    is_valid_verhoeff,
    shannon_entropy,
)
from app.detection.engine import DetectionEngine
from app.detection.models import DetectionConfig, RestrictedTermRule
from app.policy.engine import PolicyEngine
from app.policy.models import PolicyRuleSnapshot


def _valid_aadhaar(prefix11: str) -> str:
    return prefix11 + compute_verhoeff_check_digit(prefix11)


def _valid_card(prefix15: str) -> str:
    return prefix15 + compute_luhn_check_digit(prefix15)


def test_verhoeff_luhn_and_entropy():
    a = _valid_aadhaar("49123456789")
    assert a == "491234567893"
    assert is_valid_verhoeff(a)
    assert not is_valid_verhoeff(a[:-1] + ("0" if a[-1] != "0" else "1"))

    c = _valid_card("411111111111111")
    assert is_valid_luhn(c)
    assert not is_valid_luhn(c[:-1] + ("0" if c[-1] != "0" else "1"))
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("zQ9!xK2#mN7$pR4%vW8&yB3aC6") > 4.2


def test_all_detectors_and_hard_negatives():
    engine = DetectionEngine()
    terms = [RestrictedTermRule(1, "PROJECT_GARUDA_SECRET", TermMatchMode.EXACT, PolicyAction.BLOCK, True, "test")]

    aadhaar = _valid_aadhaar("49123456789")
    card = _valid_card("453201511283036")
    jwt = (
        base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
        + "."
        + base64.urlsafe_b64encode(b'{"sub":"u1"}').decode().rstrip("=")
        + ".abcdefghij1234567890_-"
    )
    pem = "-----BEGIN RSA PRIVATE KEY-----\nFAKE_KEY_MATERIAL\n-----END RSA PRIVATE KEY-----"
    text = (
        f"ID {aadhaar}, PAN ABCPK4321M, CARD {card}, MOB +91 98765-43210, "
        f"MAIL ttl.expiry.canary@example.in., IFSC SBIN0001234, UPI user.test@oksbi, "
        f"KEY aegis_key_unitTest1234567890AB, JWT {jwt}, TERM PROJECT_GARUDA_SECRET, "
        f"ENT zQ9!xK2#mN7$pR4%vW8&yB3aC6, password=SyntheticPass99, "
        f"Patient: Aarav Sharma, DOB: 1992-04-15, Flat 402, MG Road, Bengaluru 560001, "
        f"Diagnosis: Seasonal Allergy, TOKEN CUST-98765\n{pem}"
    )
    from app.detection.models import CustomPatternRule

    custom = [CustomPatternRule(1, "CUST_ID", r"CUST-\d{5}", PolicyAction.MASK, True, "GLOBAL", "Custom")]
    res = engine.detect(text, DetectionConfig.full_engine(), terms, custom)
    cats = {d.category for d in res.detections}
    assert cats == set(EntityCategory)
    # Redaction invariant: repr/str must NOT expose matched plaintext
    for d in res.detections:
        assert aadhaar not in repr(d)
        assert "aegis_key_unitTest1234567890AB" not in str(d)
        assert "ttl.expiry.canary@example.in" == text[d.start_offset : d.end_offset] or d.category is not EntityCategory.EMAIL

    # Hard negatives produce zero findings
    neg = (
        "Order batch 123456789012 failed QA; tag ABXZK1234F; branch SBIN1001234; "
        "notify @here; uuid 550e8400-e29b-41d4-a716-446655440000; "
        "bad jwt eyJub3QtanNvbi10ZXh0.abcdefghijkl.mnopqrstuvwx; dummy 9999999999."
    )
    neg_res = engine.detect(neg, DetectionConfig.full_engine(), terms)
    assert neg_res.detections == []


def test_normalisation_offsets_leetspeak_and_base64_whole_token():
    engine = DetectionEngine()
    terms = [RestrictedTermRule(1, "PROJECT_GARUDA_SECRET", TermMatchMode.EXACT, PolicyAction.BLOCK, True, "test")]

    raw_a = _valid_aadhaar("52345678901")
    obf_a = f"{raw_a[:4]}\u200B{raw_a[4:8]}\u2013{raw_a[8:]}"
    obf_pan = "\u0410\u0412\u0421\u0420\uFF2B1234F"
    b64_inner = _valid_aadhaar("43219876543")
    b64_tok = base64.b64encode(f"id:{b64_inner}".encode()).decode()
    leet = "PR0J3CT_G4RUD4_S3CR3T"
    text = f"A:{obf_a} P:{obf_pan} B:{b64_tok} L:{leet}"

    res = engine.detect(text, DetectionConfig.full_engine(), terms)
    by_cat = {d.category: d for d in res.detections}
    assert text[by_cat[EntityCategory.AADHAAR_LIKE].start_offset : by_cat[EntityCategory.AADHAAR_LIKE].end_offset] in (obf_a, b64_tok)
    assert text[by_cat[EntityCategory.PAN].start_offset : by_cat[EntityCategory.PAN].end_offset] == obf_pan
    assert text[by_cat[EntityCategory.RESTRICTED_TERM].start_offset : by_cat[EntityCategory.RESTRICTED_TERM].end_offset] == leet

    b64_hits = [d for d in res.detections if "BASE64_WHOLE_TOKEN" in d.normalization_evidence]
    assert len(b64_hits) == 1
    assert text[b64_hits[0].start_offset : b64_hits[0].end_offset] == b64_tok


def test_overlap_resolution_adjacent_spans_and_forced_override():
    engine = DetectionEngine()
    policy = PolicyEngine()
    terms = [RestrictedTermRule(1, "PROJECT_GARUDA_SECRET", TermMatchMode.EXACT, PolicyAction.BLOCK, True, "test")]
    snap = PolicyRuleSnapshot.default_academic_baseline(terms)

    # Adjacent emails must remain distinct decisions
    e1, e2 = "a@example.in", "b@example.in"
    adj = f"{e1},{e2}"
    res = policy.evaluate(engine.detect(adj, DetectionConfig.full_engine(), terms).detections, snap)
    assert len(res.decisions) == 2

    # Forced replay override overrides RESTRICTED_TERM's per-term BLOCK action
    text = "Share PROJECT_GARUDA_SECRET"
    dets = engine.detect(text, DetectionConfig.full_engine(), terms).detections
    forced_allow = policy.evaluate(dets, snap.with_forced_action(PolicyAction.ALLOW))
    assert forced_allow.overall_action is PolicyAction.ALLOW
    forced_mask = policy.evaluate(dets, snap.with_forced_action(PolicyAction.MASK))
    assert forced_mask.overall_action is PolicyAction.MASK
    forced_block = policy.evaluate(dets, snap.with_forced_action(PolicyAction.BLOCK))
    assert forced_block.overall_action is PolicyAction.BLOCK
