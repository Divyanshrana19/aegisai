# AI Providers

AegisAI uses an explicit, configuration-driven provider abstraction (`app/provider/base.py`, `app/provider/registry.py`) supporting:

1. **`MOCK_LLM`** *(default, offline, deterministic)* — `app/provider/mock_llm.py`. Always labeled `isMock=true` / `MOCK` in UI, logs, and API responses. Supports simulated timeouts, outages, rate limits, external-context leak fixtures, forged placeholders, and tool-call fixtures without network access or cost.
2. **`GEMINI`** *(real Google Gemini REST adapter)* — `app/provider/gemini.py`. Calls `/v1beta/models/{model}:generateContent` with `x-goog-api-key` header (never in URL), `systemInstruction`, multi-turn `contents`, `generationConfig`, structured JSON mode, `functionDeclarations`/`functionCall` parsing, safety-block handling, token usage extraction, and strict timeouts. Enable via `AEGIS_GEMINI_ENABLED=true` and `AEGIS_GEMINI_API_KEY`.
3. **`OPENAI`** *(real OpenAI Chat Completions REST adapter)* — `app/provider/openai_adapter.py`. Calls `/v1/chat/completions` with `Authorization: Bearer` header, `system`/`user`/`assistant` messages, `tools`/`tool_calls` parsing, `response_format`, token usage extraction, `401`/`429`/`5xx`/timeout normalization, and strict timeouts. Enable via `AEGIS_OPENAI_ENABLED=true` and `AEGIS_OPENAI_API_KEY`.

## Fallback Policy
**Zero silent fallback.** If the selected provider fails, times out, or lacks credentials, the gateway records a normalized `ProviderError` (`PROVIDER_ERROR`), purges request-scoped vault tokens, and returns `ERROR` without sending data to another provider. `AEGIS_FALLBACK_PROVIDER` is empty by default and never triggers implicitly.

## Status
- Contract tests (using `httpx.MockTransport`): **Implemented & passed** (zero paid calls in CI).
- Live Gemini / OpenAI API calls: **Requires external API credentials & owner approval** (not executed in automated tests).
