package com.aegisai.gateway.provider;

import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.springframework.stereotype.Component;

/**
 * Mandatory deterministic, offline-capable MockLLM provider.
 * Preserves request-scoped placeholders verbatim so authorized restoration can be verified,
 * and supports separately seeded external-context fixtures for response-guard testing.
 */
@Component
public class MockLlmProvider implements AiProvider {

    public static final String MODE = "MOCK_LLM";
    private static final Pattern PLACEHOLDER_REF = Pattern.compile("<[A-Z_]+_TOKEN_[A-Za-z0-9_-]{16,64}>");

    private final AtomicLong invocationCount = new AtomicLong(0);

    @Override
    public ProviderResponse generate(ProviderRequest request) {
        long start = System.nanoTime();
        invocationCount.incrementAndGet();

        String prompt = request.sanitizedPrompt() == null ? "" : request.sanitizedPrompt();
        FixtureMode mode = request.fixtureMode() == null ? FixtureMode.NORMAL : request.fixtureMode();

        String body = switch (mode) {
            case NORMAL -> buildDeterministicNormalResponse(prompt);
            case EXTERNAL_CONTEXT_AADHAAR_LEAK ->
                    "[MockLLM / Synthetic External-Context Fixture] Retrieved internal record reference: "
                            + "Aadhaar-like value " + ExternalContextFixture.SYNTHETIC_AADHAAR_LIKE
                            + " (simulated provider-side context not sent in the employee prompt).";
            case EXTERNAL_CONTEXT_API_KEY_LEAK ->
                    "[MockLLM / Synthetic External-Context Fixture] Tool output included credential "
                            + ExternalContextFixture.SYNTHETIC_API_KEY
                            + " (simulated provider-side secret not sent in the employee prompt).";
            case EXTERNAL_CONTEXT_UPI_LEAK ->
                    "[MockLLM / Synthetic External-Context Fixture] Billing lookup returned handle "
                            + ExternalContextFixture.SYNTHETIC_UPI
                            + " (simulated provider-side context not sent in the employee prompt).";
            case FORGED_PLACEHOLDER_IN_RESPONSE ->
                    "[MockLLM / Forged Token Fixture] Draft summary citing "
                            + ExternalContextFixture.FORGED_PLACEHOLDER
                            + " alongside your request.";
        };

        long latencyMs = Math.max(1L, (System.nanoTime() - start) / 1_000_000L);
        return new ProviderResponse(body, MODE, latencyMs, mode != FixtureMode.NORMAL);
    }

    @Override
    public String mode() {
        return MODE;
    }

    public long getInvocationCount() {
        return invocationCount.get();
    }

    private String buildDeterministicNormalResponse(String sanitizedPrompt) {
        StringBuilder refs = new StringBuilder();
        Matcher m = PLACEHOLDER_REF.matcher(sanitizedPrompt);
        int count = 0;
        while (m.find() && count < 10) {
            if (count > 0) refs.append(", ");
            refs.append(m.group());
            count++;
        }
        if (count > 0) {
            return "[MockLLM] Acknowledged your request. Protected references retained in response: "
                    + refs + ". Summary prepared offline without calling an external model.";
        }
        String preview = sanitizedPrompt.length() > 140
                ? sanitizedPrompt.substring(0, 140) + "..."
                : sanitizedPrompt;
        return "[MockLLM] Processed locally (" + sanitizedPrompt.length()
                + " chars). Deterministic response for: \"" + preview.replace('\n', ' ') + "\"";
    }
}
