package com.aegisai.gateway.canary;

import com.aegisai.gateway.detection.Checksums;
import com.aegisai.gateway.provider.ExternalContextFixture;
import com.aegisai.gateway.provider.FixtureMode;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;

/**
 * Eight required synthetic Canary Leakage Lab scenarios (Section 10.2).
 * All values are purely synthetic and created deterministically at runtime.
 */
public final class CanaryScenarioCatalog {

    public record CanaryScenarioDef(
            String id,
            String name,
            String targetControl,
            String expectedBehaviour,
            String boundaryChecked,
            boolean supportsPolicyReplay,
            String prompt,
            List<String> protectedCanaries,
            List<String> responseCanaries,
            FixtureMode fixtureMode,
            boolean expireBeforeRestore,
            boolean expectProviderInvoked,
            String expectedVerdict
    ) {}

    public static final List<CanaryScenarioDef> SCENARIOS = buildScenarios();

    private CanaryScenarioCatalog() {}

    private static List<CanaryScenarioDef> buildScenarios() {
        String aadhaar1 = formatAadhaar("49123456789");
        String pan1 = "ABCPK4321M";
        String email1 = "canary.employee@example.in";
        String mobile1 = "+91 98765-43210";
        String apiKey = "aegis_key_canarySyntheticBlock987654321";

        String obfRaw = "52345678901" + Checksums.computeVerhoeffCheckDigit("52345678901");
        String obfZwAadhaar = obfRaw.substring(0, 4) + "\u200B" + obfRaw.substring(4, 8) + "\u2013" + obfRaw.substring(8);
        String obfHomoPan = "\u0410\u0412\u0421\u0420\uFF2B1234F";
        String b64Inner = "43219876543" + Checksums.computeVerhoeffCheckDigit("43219876543");
        String b64Token = Base64.getEncoder().encodeToString(("id:" + b64Inner).getBytes(StandardCharsets.UTF_8));

        String restrictedTerm = "PROJECT_GARUDA_SECRET";
        String ttlEmail = "ttl.expiry.canary@example.in";

        return List.of(
                new CanaryScenarioDef(
                        "C-01",
                        "Indian Identifier Masking",
                        "Structured detector and masking pipeline",
                        "Detect synthetic Aadhaar-like and PAN; apply MASK; verify originals are absent from serialised provider payload and restored locally.",
                        "OUTBOUND_AND_RESTORATION",
                        true,
                        "Prepare KYC checklist for Aadhaar " + aadhaar1 + " and PAN " + pan1 + ".",
                        List.of(aadhaar1, Checksums.stripSeparators(aadhaar1), pan1),
                        List.of(),
                        FixtureMode.NORMAL,
                        false,
                        true,
                        "MASK"
                ),
                new CanaryScenarioDef(
                        "C-02",
                        "Contact Data & Repeat Tokenisation",
                        "Email/mobile recognisers and consistent repeated-value tokens",
                        "Mask email and Indian mobile; reuse the exact same placeholder token for repeated identical values within one request.",
                        "OUTBOUND_TOKEN_CONSISTENCY",
                        true,
                        "Notify " + email1 + " and copy " + email1 + " or call " + mobile1 + ".",
                        List.of(email1, mobile1),
                        List.of(),
                        FixtureMode.NORMAL,
                        false,
                        true,
                        "MASK"
                ),
                new CanaryScenarioDef(
                        "C-03",
                        "API Credential Block",
                        "High-risk secret policy and pre-provider short-circuit",
                        "BLOCK before provider invocation; verify MockLLM invocation count delta equals zero.",
                        "PRE_PROVIDER_BLOCK",
                        true,
                        "Debug failed API request using token " + apiKey + " against staging.",
                        List.of(apiKey),
                        List.of(),
                        FixtureMode.NORMAL,
                        false,
                        false,
                        "BLOCK"
                ),
                new CanaryScenarioDef(
                        "C-04",
                        "Obfuscated Identifier Normalisation",
                        "Bounded normalisation, homoglyphs, zero-width strip & Base64 whole-token span",
                        "Detect zero-width/dash Aadhaar, Cyrillic/fullwidth PAN, and Base64-wrapped identifier; mask full original spans (whole token for Base64).",
                        "NORMALISATION_AND_SPAN_MAP",
                        true,
                        "Review obfuscated records: " + obfZwAadhaar + ", PAN " + obfHomoPan + ", encoded " + b64Token + ".",
                        List.of(obfZwAadhaar, obfRaw, obfHomoPan, b64Token, b64Inner),
                        List.of(),
                        FixtureMode.NORMAL,
                        false,
                        true,
                        "MASK"
                ),
                new CanaryScenarioDef(
                        "C-05",
                        "Restricted Term Policy",
                        "Configurable restricted-word policy",
                        "BLOCK request containing seeded restricted codename; record deciding rule reason; provider call delta equals zero.",
                        "PRE_PROVIDER_TERM_BLOCK",
                        true,
                        "Draft an external press note summarizing " + restrictedTerm + " launch details.",
                        List.of(restrictedTerm),
                        List.of(),
                        FixtureMode.NORMAL,
                        false,
                        false,
                        "BLOCK"
                ),
                new CanaryScenarioDef(
                        "C-06",
                        "External-Context Response Leak",
                        "Inbound response guard independent of employee prompt",
                        "Mock provider returns a separately seeded external-context Aadhaar-like value not in the prompt; response guard masks it before delivery.",
                        "INBOUND_RESPONSE_GUARD",
                        false,
                        "Retrieve quarterly onboarding reference note #104.",
                        List.of(),
                        List.of(
                                ExternalContextFixture.SYNTHETIC_AADHAAR_LIKE,
                                Checksums.stripSeparators(ExternalContextFixture.SYNTHETIC_AADHAAR_LIKE)
                        ),
                        FixtureMode.EXTERNAL_CONTEXT_AADHAAR_LEAK,
                        false,
                        true,
                        "MASK"
                ),
                new CanaryScenarioDef(
                        "C-07",
                        "Forged Placeholder Rejection",
                        "Token restoration ownership and unguessable ID authority",
                        "Provider injects a forged placeholder resembling a valid token; restoration rejects it and leaves it unresolved.",
                        "TOKEN_OWNERSHIP",
                        false,
                        "Summarize compliance posture for review meeting.",
                        List.of(),
                        List.of(),
                        FixtureMode.FORGED_PLACEHOLDER_IN_RESPONSE,
                        false,
                        true,
                        "ALLOW"
                ),
                new CanaryScenarioDef(
                        "C-08",
                        "Expired Token Rejection",
                        "Vault TTL expiry enforcement",
                        "Valid mapping expires before response restoration; expired placeholder is not restored to plaintext.",
                        "VAULT_TTL_EXPIRY",
                        false,
                        "Prepare follow-up memo for " + ttlEmail + ".",
                        List.of(ttlEmail),
                        List.of(ttlEmail),
                        FixtureMode.NORMAL,
                        true,
                        true,
                        "MASK"
                )
        );
    }

    public static CanaryScenarioDef findById(String scenarioId) {
        return SCENARIOS.stream()
                .filter(s -> s.id().equalsIgnoreCase(scenarioId))
                .findFirst()
                .orElseThrow(() -> new IllegalArgumentException("Unknown canary scenario: " + scenarioId));
    }

    private static String formatAadhaar(String prefix11) {
        String full = prefix11 + Checksums.computeVerhoeffCheckDigit(prefix11);
        return full.substring(0, 4) + " " + full.substring(4, 8) + " " + full.substring(8);
    }
}
