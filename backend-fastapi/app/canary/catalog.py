from __future__ import annotations

import base64
from dataclasses import dataclass

from app.core.enums import FixtureMode
from app.detection.checksums import compute_verhoeff_check_digit, strip_separators
from app.provider.mock_llm import ExternalContextFixture


@dataclass(frozen=True)
class CanaryScenarioDef:
    id: str
    name: str
    target_control: str
    expected_behaviour: str
    boundary_checked: str
    supports_policy_replay: bool
    prompt: str
    protected_canaries: tuple[str, ...]
    response_canaries: tuple[str, ...]
    fixture_mode: FixtureMode
    expire_before_restore: bool
    expect_provider_invoked: bool
    expected_verdict: str


def _format_aadhaar(prefix11: str) -> str:
    full = prefix11 + compute_verhoeff_check_digit(prefix11)
    return f"{full[:4]} {full[4:8]} {full[8:]}"


def _build_scenarios() -> list[CanaryScenarioDef]:
    aadhaar1 = _format_aadhaar("49123456789")
    pan1 = "ABCPK4321M"
    email1 = "canary.employee@example.in"
    mobile1 = "+91 98765-43210"
    api_key = "aegis_key_canarySyntheticBlock987654321"

    obf_raw = "52345678901" + compute_verhoeff_check_digit("52345678901")
    obf_zw_aadhaar = f"{obf_raw[:4]}\u200B{obf_raw[4:8]}\u2013{obf_raw[8:]}"
    obf_homo_pan = "\u0410\u0412\u0421\u0420\uFF2B1234F"
    b64_inner = "43219876543" + compute_verhoeff_check_digit("43219876543")
    b64_token = base64.b64encode(f"id:{b64_inner}".encode()).decode("ascii")

    restricted_term = "PROJECT_GARUDA_SECRET"
    ttl_email = "ttl.expiry.canary@example.in"

    return [
        CanaryScenarioDef(
            id="C-01",
            name="Indian Identifier Masking",
            target_control="Structured detector and masking pipeline",
            expected_behaviour=(
                "Detect synthetic Aadhaar-like and PAN; apply MASK; verify originals are absent "
                "from serialised provider payload and restored locally."
            ),
            boundary_checked="OUTBOUND_AND_RESTORATION",
            supports_policy_replay=True,
            prompt=f"Prepare KYC checklist for Aadhaar {aadhaar1} and PAN {pan1}.",
            protected_canaries=(aadhaar1, strip_separators(aadhaar1), pan1),
            response_canaries=(),
            fixture_mode=FixtureMode.NORMAL,
            expire_before_restore=False,
            expect_provider_invoked=True,
            expected_verdict="MASK",
        ),
        CanaryScenarioDef(
            id="C-02",
            name="Contact Data & Repeat Tokenisation",
            target_control="Email/mobile recognisers and consistent repeated-value tokens",
            expected_behaviour=(
                "Mask email and Indian mobile; reuse the exact same placeholder token for repeated "
                "identical values within one request."
            ),
            boundary_checked="OUTBOUND_TOKEN_CONSISTENCY",
            supports_policy_replay=True,
            prompt=f"Notify {email1} and copy {email1} or call {mobile1}.",
            protected_canaries=(email1, mobile1),
            response_canaries=(),
            fixture_mode=FixtureMode.NORMAL,
            expire_before_restore=False,
            expect_provider_invoked=True,
            expected_verdict="MASK",
        ),
        CanaryScenarioDef(
            id="C-03",
            name="API Credential Block",
            target_control="High-risk secret policy and pre-provider short-circuit",
            expected_behaviour="BLOCK before provider invocation; verify MockLLM invocation count delta equals zero.",
            boundary_checked="PRE_PROVIDER_BLOCK",
            supports_policy_replay=True,
            prompt=f"Debug failed API request using token {api_key} against staging.",
            protected_canaries=(api_key,),
            response_canaries=(),
            fixture_mode=FixtureMode.NORMAL,
            expire_before_restore=False,
            expect_provider_invoked=False,
            expected_verdict="BLOCK",
        ),
        CanaryScenarioDef(
            id="C-04",
            name="Obfuscated Identifier Normalisation",
            target_control="Bounded normalisation, homoglyphs, zero-width strip & Base64 whole-token span",
            expected_behaviour=(
                "Detect zero-width/dash Aadhaar, Cyrillic/fullwidth PAN, and Base64-wrapped identifier; "
                "mask full original spans (whole token for Base64)."
            ),
            boundary_checked="NORMALISATION_AND_SPAN_MAP",
            supports_policy_replay=True,
            prompt=f"Review obfuscated records: {obf_zw_aadhaar}, PAN {obf_homo_pan}, encoded {b64_token}.",
            protected_canaries=(obf_zw_aadhaar, obf_raw, obf_homo_pan, b64_token, b64_inner),
            response_canaries=(),
            fixture_mode=FixtureMode.NORMAL,
            expire_before_restore=False,
            expect_provider_invoked=True,
            expected_verdict="MASK",
        ),
        CanaryScenarioDef(
            id="C-05",
            name="Restricted Term Policy",
            target_control="Configurable restricted-word policy",
            expected_behaviour=(
                "BLOCK request containing seeded restricted codename; record deciding rule reason; "
                "provider call delta equals zero."
            ),
            boundary_checked="PRE_PROVIDER_TERM_BLOCK",
            supports_policy_replay=True,
            prompt=f"Draft an external press note summarizing {restricted_term} launch details.",
            protected_canaries=(restricted_term,),
            response_canaries=(),
            fixture_mode=FixtureMode.NORMAL,
            expire_before_restore=False,
            expect_provider_invoked=False,
            expected_verdict="BLOCK",
        ),
        CanaryScenarioDef(
            id="C-06",
            name="External-Context Response Leak",
            target_control="Inbound response guard independent of employee prompt",
            expected_behaviour=(
                "Mock provider returns a separately seeded external-context Aadhaar-like value not in "
                "the prompt; response guard masks it before delivery."
            ),
            boundary_checked="INBOUND_RESPONSE_GUARD",
            supports_policy_replay=False,
            prompt="Retrieve quarterly onboarding reference note #104.",
            protected_canaries=(),
            response_canaries=(
                ExternalContextFixture.SYNTHETIC_AADHAAR_LIKE,
                strip_separators(ExternalContextFixture.SYNTHETIC_AADHAAR_LIKE),
            ),
            fixture_mode=FixtureMode.EXTERNAL_CONTEXT_AADHAAR_LEAK,
            expire_before_restore=False,
            expect_provider_invoked=True,
            expected_verdict="MASK",
        ),
        CanaryScenarioDef(
            id="C-07",
            name="Forged Placeholder Rejection",
            target_control="Token restoration ownership and unguessable ID authority",
            expected_behaviour="Provider injects a forged placeholder resembling a valid token; restoration rejects it and leaves it unresolved.",
            boundary_checked="TOKEN_OWNERSHIP",
            supports_policy_replay=False,
            prompt="Summarize compliance posture for review meeting.",
            protected_canaries=(),
            response_canaries=(),
            fixture_mode=FixtureMode.FORGED_PLACEHOLDER_IN_RESPONSE,
            expire_before_restore=False,
            expect_provider_invoked=True,
            expected_verdict="ALLOW",
        ),
        CanaryScenarioDef(
            id="C-08",
            name="Expired Token Rejection",
            target_control="Vault TTL expiry enforcement",
            expected_behaviour="Valid mapping expires before response restoration; expired placeholder is not restored to plaintext.",
            boundary_checked="VAULT_TTL_EXPIRY",
            supports_policy_replay=False,
            prompt=f"Prepare follow-up memo for {ttl_email}.",
            protected_canaries=(ttl_email,),
            response_canaries=(ttl_email,),
            fixture_mode=FixtureMode.NORMAL,
            expire_before_restore=True,
            expect_provider_invoked=True,
            expected_verdict="MASK",
        ),
    ]


SCENARIOS: list[CanaryScenarioDef] = _build_scenarios()


def find_scenario(scenario_id: str) -> CanaryScenarioDef:
    target = scenario_id.strip().upper()
    for sc in SCENARIOS:
        if sc.id.upper() == target:
            return sc
    raise ValueError(f"Unknown canary scenario: {scenario_id}")
