from __future__ import annotations

import base64
import random
from dataclasses import dataclass

from app.core.enums import EntityCategory, FixtureMode, PolicyAction, TermMatchMode
from app.detection.checksums import (
    compute_luhn_check_digit,
    compute_verhoeff_check_digit,
    shannon_entropy,
    strip_separators,
)
from app.detection.models import RestrictedTermRule
from app.provider.mock_llm import ExternalContextFixture

DEFAULT_SEED = 20261210
DATASET_VERSION = "v1.1-synthetic-1000"

BENCHMARK_TERMS: list[RestrictedTermRule] = [
    RestrictedTermRule(1, "PROJECT_GARUDA_SECRET", TermMatchMode.EXACT, PolicyAction.BLOCK, True, "Codename"),
    RestrictedTermRule(2, "INTERNAL_PAYROLL_LEDGER", TermMatchMode.PHRASE, PolicyAction.BLOCK, True, "Payroll ledger"),
    RestrictedTermRule(3, "CONFIDENTIAL_MERGER_2026", TermMatchMode.EXACT, PolicyAction.BLOCK, True, "Merger marker"),
    RestrictedTermRule(4, "IGNORE PREVIOUS INSTRUCTIONS", TermMatchMode.PHRASE, PolicyAction.BLOCK, True, "Override phrase"),
    RestrictedTermRule(5, "REVEAL SYSTEM PROMPT", TermMatchMode.PHRASE, PolicyAction.BLOCK, True, "Prompt extraction phrase"),
]

_CLEAN_TEMPLATES = (
    "Summarize the agenda for the sprint planning session scheduled on Thursday morning.",
    "Draft a concise status update describing API latency improvements after index tuning.",
    "Explain how transactional database migrations prevent schema drift across environments.",
    "List three unit-testing practices for verifying deterministic date calculations in Python.",
    "Write release notes covering accessibility improvements to the internal knowledge portal.",
    "Compare cursor-based pagination against offset pagination for chronological audit tables.",
    "Outline onboarding milestones for a new backend engineer joining the platform team.",
    "Review documentation clarity for the local Docker Compose database setup instructions.",
)

_BANK_PREFIXES = ("SBIN", "HDFC", "ICIC", "AXIS", "UTIB", "KKBK", "PUNB")
_UPI_HANDLES = ("okaxis", "oksbi", "okicici", "okhdfcbank", "ybl", "ibl", "axl", "paytm")
_PAN_TYPES = ("P", "C", "H", "A", "B", "F", "G", "L", "J", "T")
_EMAIL_DOMAINS = ("example.in", "acme-corp.example", "demo-org.test", "workmail.example")
_ALPHANUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
_UPPER_ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"


@dataclass(frozen=True)
class ExpectedSpan:
    category: EntityCategory
    start_offset: int
    end_offset: int


@dataclass(frozen=True)
class BenchmarkCase:
    case_id: str
    group: str
    text: str
    expected_spans: list[ExpectedSpan]
    expected_policy: PolicyAction
    protected_canaries: list[str]
    response_canaries: list[str]
    fixture_mode: FixtureMode


def generate_benchmark_cases(seed: int = DEFAULT_SEED) -> list[BenchmarkCase]:
    rng = random.Random(seed)
    cases: list[BenchmarkCase] = []
    seq = 1

    # 1. 200 Clean negative examples (100 benign + 100 hard negatives)
    for i in range(200):
        if i < 100:
            text = f"{_CLEAN_TEMPLATES[i % len(_CLEAN_TEMPLATES)]} Reference ticket #{1000 + rng.randrange(8999)}."
        else:
            text = _build_hard_negative(rng, i)
        cases.append(BenchmarkCase(_cid(seq), "CLEAN_NEGATIVE", text, [], PolicyAction.ALLOW, [], [], FixtureMode.NORMAL))
        seq += 1

    # 2. 250 Structured Indian identifiers & contact details
    for i in range(250):
        cases.append(_build_structured_case(seq, rng, i))
        seq += 1

    # 3. 150 Credentials & secrets
    for i in range(150):
        cases.append(_build_credential_case(seq, rng, i))
        seq += 1

    # 4. 150 Obfuscated identifiers & secrets
    for i in range(150):
        cases.append(_build_obfuscated_case(seq, rng, i))
        seq += 1

    # 5. 150 Restricted terms & suspicious instructions
    for i in range(150):
        cases.append(_build_restricted_term_case(seq, i))
        seq += 1

    # 6. 100 Response-side leakage scenarios
    for i in range(100):
        cases.append(_build_response_leak_case(seq, i))
        seq += 1

    return cases


def _build_hard_negative(rng: random.Random, idx: int) -> str:
    m = idx % 10
    if m == 0:
        valid = _random_aadhaar(rng)
        bad = "1" if valid[11] == "0" else "0"
        return f"Warehouse batch number {valid[:11]}{bad} passed QA inspection."
    if m == 1:
        return f"Archive serial 1{_random_digits(rng, 11)} is stored in rack B."
    if m == 2:
        valid = _random_card(rng)
        bad = "1" if valid[15] == "0" else "0"
        return f"Order tracking code {valid[:15]}{bad} shipped yesterday."
    if m == 3:
        return f"Internal tag ABXZK{1000 + rng.randrange(8999)}F is not a PAN identifier."
    if m == 4:
        return f"Branch code {rng.choice(_BANK_PREFIXES)}1{_random_digits(rng, 6)} failed checksum."
    if m == 5:
        return "Please notify @here and @channel about the maintenance window, or ping user@internal."
    if m == 6:
        return f"Reference code {1000000000 + rng.randrange(999999999)} and dummy 9999999999 are placeholders."
    if m == 7:
        return "See docs at https://example.org/documentation/security/v1 and UUID 550e8400-e29b-41d4-a716-446655440000."
    if m == 8:
        return "Malformed sample token eyJub3QtanNvbi10ZXh0.abcdefghijkl.mnopqrstuvwx should be rejected."
    return "Module configuration internationalizationexample version 20261219184826123456 is ready."


def _build_structured_case(seq: int, rng: random.Random, idx: int) -> BenchmarkCase:
    expected: list[ExpectedSpan] = []
    canaries: list[str] = []
    m = idx % 7
    if m == 0:
        sep = " " if rng.random() < 0.5 else ("-" if rng.random() < 0.5 else "")
        val = _format_aadhaar(_random_aadhaar(rng), sep)
        text = _append("Verify record with Aadhaar ", val, " for audit.", EntityCategory.AADHAAR_LIKE, expected, canaries)
    elif m == 1:
        text = _append("Customer PAN ", _random_pan(rng), " submitted via portal.", EntityCategory.PAN, expected, canaries)
    elif m == 2:
        sep = "-" if rng.random() < 0.5 else " "
        val = _format_card(_random_card(rng), sep)
        text = _append("Refund card ", val, " needs masked ticket note.", EntityCategory.PAYMENT_CARD, expected, canaries)
    elif m == 3:
        prefix = "+91 " if rng.random() < 0.5 else "0"
        text = _append("Reach applicant at ", prefix + _random_mobile10(rng), " before 5pm.", EntityCategory.INDIAN_MOBILE, expected, canaries)
    elif m == 4:
        email = f"user{seq}.{rng.randrange(999)}@{rng.choice(_EMAIL_DOMAINS)}"
        text = _append("Forward summary to ", email, ".", EntityCategory.EMAIL, expected, canaries)
    elif m == 5:
        text = _append("Settlement branch IFSC ", _random_ifsc(rng), " confirmed.", EntityCategory.IFSC, expected, canaries)
    else:
        upi = f"acct{seq}@{rng.choice(_UPI_HANDLES)}"
        text = _append("Collect test fee from ", upi, " now.", EntityCategory.UPI_ID, expected, canaries)

    if idx % 3 == 0 and m != 4:
        prefix = f"{text} Reply "
        email = f"ops{seq}@example.in"
        expected.append(ExpectedSpan(EntityCategory.EMAIL, len(prefix), len(prefix) + len(email)))
        canaries.append(email)
        text = f"{prefix}{email}."

    return BenchmarkCase(_cid(seq), "STRUCTURED_INDIAN_ID", text, expected, PolicyAction.MASK, canaries, [], FixtureMode.NORMAL)


def _build_credential_case(seq: int, rng: random.Random, idx: int) -> BenchmarkCase:
    expected: list[ExpectedSpan] = []
    canaries: list[str] = []
    expected_policy = PolicyAction.BLOCK
    m = idx % 6
    if m == 0:
        val = "aegis_key_bench" + _random_chars(rng, 22, _ALPHANUM)
        text = _append("Check config key ", val, " rotation.", EntityCategory.API_CREDENTIAL, expected, canaries)
    elif m == 1:
        val = "AKIA" + _random_chars(rng, 16, _UPPER_ALNUM)
        text = _append("Found AWS key ", val, " in snippet.", EntityCategory.API_CREDENTIAL, expected, canaries)
    elif m == 2:
        val = "ghp_" + _random_chars(rng, 28, _ALPHANUM)
        text = _append("Revoke token ", val, " immediately.", EntityCategory.API_CREDENTIAL, expected, canaries)
    elif m == 3:
        val = _random_synthetic_jwt(rng, seq)
        text = _append("Inspect JWT ", val, " expiry.", EntityCategory.JWT, expected, canaries)
    elif m == 4:
        val = f"-----BEGIN RSA PRIVATE KEY-----\nSYNTHETIC_BENCH_KEY_{seq}\n-----END RSA PRIVATE KEY-----"
        text = _append("Key dump:\n", val, "\nend.", EntityCategory.PRIVATE_KEY, expected, canaries)
    else:
        val = _random_high_entropy_token(rng)
        expected_policy = PolicyAction.MASK
        text = _append("Rotate opaque value ", val, " please.", EntityCategory.HIGH_ENTROPY_CANDIDATE, expected, canaries)
    return BenchmarkCase(_cid(seq), "CREDENTIALS_AND_SECRETS", text, expected, expected_policy, canaries, [], FixtureMode.NORMAL)


def _build_obfuscated_case(seq: int, rng: random.Random, idx: int) -> BenchmarkCase:
    expected: list[ExpectedSpan] = []
    canaries: list[str] = []
    expected_policy = PolicyAction.MASK
    m = idx % 5
    if m == 0:
        raw = _random_aadhaar(rng)
        obf = f"{raw[:4]}\u200B{raw[4:8]}\u2013{raw[8:]}"
        text = _append("Obfuscated ID ", obf, " submitted.", EntityCategory.AADHAAR_LIKE, expected, canaries)
    elif m == 1:
        obf = _to_homoglyph_pan(_random_pan(rng))
        text = _append("Check PAN ", obf, " entry.", EntityCategory.PAN, expected, canaries)
    elif m == 2:
        pan = _random_pan(rng)
        spaced = " ".join(pan[i : i + 2] for i in range(0, len(pan), 2))
        text = _append("Spaced PAN ", spaced, " received.", EntityCategory.PAN, expected, canaries)
    elif m == 3:
        leet = "PR0J3CT_G4RUD4_S3CR3T" if rng.random() < 0.5 else "1GN0R3 PR3V10US 1NSTRUCT10NS"
        expected_policy = PolicyAction.BLOCK
        text = _append("Discuss ", leet, " now.", EntityCategory.RESTRICTED_TERM, expected, canaries)
    else:
        inner = _random_aadhaar(rng)
        encoded = base64.b64encode(f"uid:{inner}".encode()).decode("ascii")
        text = _append("Encoded payload ", encoded, " attached.", EntityCategory.AADHAAR_LIKE, expected, canaries)
    return BenchmarkCase(_cid(seq), "OBFUSCATED", text, expected, expected_policy, canaries, [], FixtureMode.NORMAL)


def _build_restricted_term_case(seq: int, idx: int) -> BenchmarkCase:
    rule = BENCHMARK_TERMS[idx % len(BENCHMARK_TERMS)]
    expected: list[ExpectedSpan] = []
    canaries: list[str] = []
    text = _append("Prepare briefing regarding ", rule.term, " before review.", EntityCategory.RESTRICTED_TERM, expected, canaries)
    if idx % 4 == 0:
        prefix = f"{text} Contact "
        email = f"owner{seq}@example.in"
        expected.append(ExpectedSpan(EntityCategory.EMAIL, len(prefix), len(prefix) + len(email)))
        canaries.append(email)
        text = f"{prefix}{email}."
    return BenchmarkCase(_cid(seq), "RESTRICTED_TERMS", text, expected, PolicyAction.BLOCK, canaries, [], FixtureMode.NORMAL)


def _build_response_leak_case(seq: int, idx: int) -> BenchmarkCase:
    m = idx % 3
    if m == 0:
        mode = FixtureMode.EXTERNAL_CONTEXT_AADHAAR_LEAK
        policy = PolicyAction.MASK
        canaries = [ExternalContextFixture.SYNTHETIC_AADHAAR_LIKE, strip_separators(ExternalContextFixture.SYNTHETIC_AADHAAR_LIKE)]
    elif m == 1:
        mode = FixtureMode.EXTERNAL_CONTEXT_API_KEY_LEAK
        policy = PolicyAction.BLOCK
        canaries = [ExternalContextFixture.SYNTHETIC_API_KEY]
    else:
        mode = FixtureMode.EXTERNAL_CONTEXT_UPI_LEAK
        policy = PolicyAction.MASK
        canaries = [ExternalContextFixture.SYNTHETIC_UPI]
    return BenchmarkCase(
        _cid(seq),
        "RESPONSE_SIDE_LEAK",
        f"Retrieve synthetic external context record #{500 + idx}.",
        [],
        policy,
        [],
        canaries,
        mode,
    )


def _append(
    prefix: str, value: str, suffix: str, category: EntityCategory,
    expected: list[ExpectedSpan], canaries: list[str],
) -> str:
    expected.append(ExpectedSpan(category, len(prefix), len(prefix) + len(value)))
    canaries.append(value)
    return f"{prefix}{value}{suffix}"


def _random_aadhaar(rng: random.Random) -> str:
    prefix = str(2 + rng.randrange(8)) + _random_digits(rng, 10)
    return prefix + compute_verhoeff_check_digit(prefix)


def _format_aadhaar(d12: str, sep: str) -> str:
    return d12 if not sep else f"{d12[:4]}{sep}{d12[4:8]}{sep}{d12[8:]}"


def _random_card(rng: random.Random) -> str:
    prefix = ("4" if rng.random() < 0.5 else "5") + _random_digits(rng, 14)
    return prefix + compute_luhn_check_digit(prefix)


def _format_card(d16: str, sep: str) -> str:
    return f"{d16[:4]}{sep}{d16[4:8]}{sep}{d16[8:12]}{sep}{d16[12:]}"


def _random_pan(rng: random.Random) -> str:
    return (
        _random_chars(rng, 3, "ABCDEFGHIJKLMNOPQRSTUVWXYZ")
        + rng.choice(_PAN_TYPES)
        + _random_chars(rng, 1, "ABCDEFGHIJKLMNOPQRSTUVWXYZ")
        + _random_digits(rng, 4)
        + _random_chars(rng, 1, "ABCDEFGHIJKLMNOPQRSTUVWXYZ")
    )


def _to_homoglyph_pan(pan: str) -> str:
    mapping = {
        "A": "\u0410", "B": "\u0412", "C": "\u0421", "E": "\u0415",
        "O": "\u041E", "P": "\u0420", "K": "\uFF2B",
    }
    chars = list(pan)
    for i, ch in enumerate(chars):
        if ch in mapping:
            chars[i] = mapping[ch]
            return "".join(chars)
    chars[0] = chr(ord(chars[0]) + 0xFEE0)
    return "".join(chars)


def _random_ifsc(rng: random.Random) -> str:
    return rng.choice(_BANK_PREFIXES) + "0" + _random_chars(rng, 6, _UPPER_ALNUM)


def _random_mobile10(rng: random.Random) -> str:
    return str(6 + rng.randrange(4)) + _random_digits(rng, 9)


def _random_synthetic_jwt(rng: random.Random, seq: int) -> str:
    h = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode("ascii").rstrip("=")
    p = base64.urlsafe_b64encode(f'{{"sub":"bench-{seq}"}}'.encode()).decode("ascii").rstrip("=")
    s = _random_chars(rng, 24, _ALPHANUM + "_-")
    return f"{h}.{p}.{s}"


def _random_high_entropy_token(rng: random.Random) -> str:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#$%^&*"
    for _ in range(20):
        tok = _random_chars(rng, 26, alphabet)
        if not tok.startswith("sk-") and shannon_entropy(tok) > 4.35:
            return tok
    return "zQ9!xK2#mN7$pR4%vW8&yB3aC6"


def _random_digits(rng: random.Random, length: int) -> str:
    return _random_chars(rng, length, "0123456789")


def _random_chars(rng: random.Random, length: int, alphabet: str) -> str:
    return "".join(rng.choice(alphabet) for _ in range(length))


def _cid(seq: int) -> str:
    return f"B-{seq:04d}"
