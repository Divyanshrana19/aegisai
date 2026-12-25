package com.aegisai.gateway.provider;

public record ProviderRequest(
        String requestId,
        String sanitizedPrompt,
        FixtureMode fixtureMode
) {
    @Override
    public String toString() {
        return "ProviderRequest[requestId=" + requestId + ", promptLen="
                + (sanitizedPrompt == null ? 0 : sanitizedPrompt.length())
                + ", fixtureMode=" + fixtureMode + "]";
    }
}
