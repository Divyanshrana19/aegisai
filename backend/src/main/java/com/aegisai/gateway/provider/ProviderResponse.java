package com.aegisai.gateway.provider;

public record ProviderResponse(
        String content,
        String providerMode,
        long providerLatencyMs,
        boolean externalFixtureUsed
) {
    @Override
    public String toString() {
        return "ProviderResponse[mode=" + providerMode
                + ", len=" + (content == null ? 0 : content.length())
                + ", externalFixtureUsed=" + externalFixtureUsed + "]";
    }
}
