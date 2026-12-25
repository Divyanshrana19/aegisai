package com.aegisai.gateway.provider;

public interface AiProvider {
    ProviderResponse generate(ProviderRequest request);
    String mode();
}
