# Security Architecture & Threat Model

## Status Key
- **Implemented & tested:** Verified in automated `pytest`/unit/contract/security tests.
- **Requires external config/infra:** Production HTTPS TLS termination, external secret manager, Redis for multi-instance rate limiting.

## Controls
- **Authentication & Sessions:** Argon2id (`pwdlib[argon2]`, `19 MiB`, `t=2`, `p=1`). Opaque CSPRNG tokens stored **SHA-256 hashed** in `sessions`; login rotates prior session; idle (`30m`) + absolute (`8h`) timeouts; server-side revocation on logout; `HttpOnly`, `SameSite=Lax`, conditional `Secure`.
- **CSRF & CORS:** Synchronizer token (`XSRF-TOKEN` cookie / `X-XSRF-TOKEN` header verified via `hmac.compare_digest`, bound to DB session hash after login). Production forbids wildcard `*` and HTTP origins.
- **RBAC:** Server-side `require_admin` dependency on `/api/admin/*`; owner/visibility checks on `/api/rag/*` documents.
- **Strict Production Startup (`Settings.validate_startup()`):** Refuses startup in `production` if `debug=True`, `cookie_secure=False`, `rate_limit_enabled=False`, default/weak DB password, SQLite URL, missing/ephemeral/identical AES-GCM & HMAC keys, wildcard/HTTP CORS, or live provider enabled without API key.
- **Cryptography:** `cryptography` `AESGCM` (256-bit key, unique 96-bit `os.urandom(12)` nonce, AAD `request_id|user_id|token_id`, collision retry guard, 5-min TTL, in-memory only). Separate 256-bit HMAC key for audit digests.
- **Shared Outbound Sanitization Boundary (`app/security/outbound.py`):** Main AI prompts, RAG document chunks, RAG search queries (`/api/rag/search` and `/api/chat` with `useRag=true`), and governed tool arguments/outputs all flow through `OutboundSanitizer` (`detect -> policy -> redact/tokenize -> EgressGuard`) before any external invocation.
- **Fail-Closed Outbound / Fail-Safe Inbound:** Policy load, detection, egress, or provider failures never bypass controls or silently fall back to another AI provider. `BLOCK` enforces **0 invocations** across both `ProviderRegistry` and `EmbeddingProvider`.
- **RAG & Prompt Injection:** File extension + magic-byte (`%PDF-`) + size (`2 MB`) + page (`50`) + char (`100k`) bounds. Pre-embedding privacy scan quarantines `BLOCK` chunks and masks `MASK` chunks (and titles) before embedding; queries are sanitized and egress-checked before embedding (metadata-only audit logged on `/api/rag/search`). Retrieved chunks carry injection-marker flags and `<untrusted_retrieved_context>` tags, and are re-scanned by `EgressGuard`.
- **Governed Tools:** Explicit allowlist (`gateway_policy_summary`, `rag_metadata_lookup`) with Pydantic `extra="forbid"` schemas, recursive JSON output inspection (`BLOCK` withheld, `MASK` recursively redacted including nested fields & dict keys and re-verified by `EgressGuard`, inspection/serialization errors fail closed), bounded tool-call loop (`max_tool_rounds=2`), and zero shell/eval/dynamic SQL execution.
- **ReDoS Guard (`app/detection/contextual.py`):** Admin `custom_patterns` pass a recursive-descent star-height-1, non-overlapping-alternation grammar validator (rejects nested quantifiers, `(a|aa)+$`, backreferences, lookarounds, inline flags, repeat `> 64`, length `> 160`) **and** execute through the `regex` C engine with a hard `50 ms` per-operation timeout (`CustomPatternTimeoutError` fails closed), `16,000`-char input cap, and `50`-match cap.
- **Audit & Logs:** Single-line JSON logs with correlation `X-Request-ID`; metadata-only DB audit; redacted `repr`/`str`; formula-safe CSV exports (`=`, `+`, `-`, `@`, `\t`, `\r` neutralized).
- **Dependency Scanning:** `pip-audit` (Python) and `npm audit --omit=dev` (frontend) wired in CI.

See [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) for residual risks.
