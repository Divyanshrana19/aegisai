from __future__ import annotations

from app.provider.base import AiProvider, ProviderError, ProviderErrorCode


class ProviderRegistry:
    """Explicit configuration-driven provider registry with zero silent fallback."""

    def __init__(
        self,
        providers: dict[str, AiProvider],
        *,
        default_provider: str = "MOCK_LLM",
        explicit_fallback: str | None = None,
    ) -> None:
        self._providers = {k.upper(): v for k, v in providers.items()}
        self.default_provider = default_provider.upper()
        self.explicit_fallback = explicit_fallback.upper().strip() if explicit_fallback else None
        if self.default_provider not in self._providers:
            raise ValueError(f"Default provider '{self.default_provider}' is not registered.")

    def get(self, name: str | None = None) -> AiProvider:
        target = (name or self.default_provider).upper().strip()
        provider = self._providers.get(target)
        if provider is None:
            raise ProviderError(
                ProviderErrorCode.BAD_REQUEST,
                f"Requested provider '{target}' is not supported.",
                target,
            )
        if not provider.is_configured():
            raise ProviderError(
                ProviderErrorCode.PROVIDER_DISABLED,
                f"Provider '{target}' is disabled or missing credentials.",
                target,
            )
        return provider

    def get_explicit_fallback(self, failed_provider: str) -> AiProvider | None:
        """Returns a fallback ONLY when explicitly configured in settings (never implicit)."""
        if not self.explicit_fallback:
            return None
        if self.explicit_fallback == failed_provider.upper():
            return None
        cand = self._providers.get(self.explicit_fallback)
        if cand is None or not cand.is_configured():
            return None
        return cand

    def status_summary(self) -> list[dict[str, object]]:
        return [
            {
                "id": name,
                "configured": p.is_configured(),
                "isMock": p.is_mock,
                "defaultModel": p.default_model,
                "invocationCount": p.invocation_count,
                "isDefault": name == self.default_provider,
            }
            for name, p in sorted(self._providers.items())
        ]
