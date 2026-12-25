# 05 — Security, Cryptography, Guards & Audit Hygiene

## In-Memory Token Vault (`TokenVault`)

- **Cipher**: `AES/GCM/NoPadding` with a **256-bit key** and **128-bit authentication tag**.
- **Nonce**: Fresh **96-bit (12-byte)** `SecureRandom` nonce per encryption call (never reused).
- **AAD Binding**: UTF-8 bytes of `requestId + "|" + userId + "|" + tokenId` passed to `cipher.updateAAD(...)`. Ciphertext copied to a different request, user, or token ID fails `AEADBadTagException`.
- **Key source**: `AEGIS_VAULT_KEY_B64` (validated exact 32 bytes) or ephemeral 256-bit CSPRNG key generated at startup. Never hardcoded or committed.
- **Placeholders**: `<CATEGORY_TOKEN_randomId>` where `randomId` holds **128 bits** of CSPRNG entropy (URL-safe Base64, unpadded). Readable ordinals (`EMAIL_1`, `AADHAAR_LIKE_1`) are UI metadata only and carry zero restoration authority.
- **Consistency**: Identical repeated values within the same request reuse the same token placeholder (`category + "|" + originalValue` cache scoped to one request).
- **Lifecycle**: Strictly in memory (`ConcurrentHashMap`), default TTL **300 seconds (5 minutes)**, cleaned up lazily on access and explicitly via `purgeRequest(requestId)` on egress failure or expiry simulation. Restarting the backend clears outstanding mappings.

> **Security qualification**: AES-GCM prevents undetected tampering of stored vault entries and binds ownership via AAD. It does **not** make Protectial zero-knowledge, and does **not** protect against host OS, JVM process, or memory compromise.

## Two-Sided Boundary Guards

### Outbound `EgressGuard`
- Serialises `{ "requestId": ..., "prompt": ... }` via Jackson and inspects the **exact serialised JSON string**.
- Checks for every known protected original (masked/blocked in the current request), including separator-stripped compact matching for structured IDs (>=10 chars).
- Exempts **only** server-issued placeholders belonging to the current request before running the residual `DetectionEngine` + `PolicyEngine` scan (preventing our own 128-bit random placeholders from self-triggering `HIGH_ENTROPY_CANDIDATE`, while still catching forged high-entropy values typed into prompts!).
- Under `ALLOW` policy replay, intentionally permitted exposure is labelled `POLICY_PERMITTED_ALLOW`, never reported as successful masking.

### Inbound `ResponseGuard`
- Enforces `maxResponseChars = 16,000`.
- Runs `DetectionEngine` + `PolicyEngine` **strictly before** calling `TokenVault.restore(...)`.
- Skips `HIGH_ENTROPY_CANDIDATE` only when wholly enclosed inside `<[A-Z_]+_TOKEN_...>` syntax so unknown/forged tokens reach `TokenVault` and are explicitly rejected as unresolved placeholders rather than silently redacted.
- Any `BLOCK` finding in the response blocks delivery with **zero** tokens restored.
- Any `MASK` finding in the response replaces the span with a non-restorable `[REDACTED_<CATEGORY>]` marker.
- Only valid, unexpired, current-request, current-user, matching-category, GCM-authentic placeholders are restored.
- Any runtime exception fails safely without returning the uninspected provider output.

## Authentication, Sessions, CSRF & RBAC

- Passwords stored as **BCrypt (cost 10)** salted hashes (`$2a$10$`). No plaintext passwords persisted.
- Session cookie `PROTECTIAL_SESSION`: host-only, `HttpOnly`, `SameSite=Lax`, `Path=/`, `Secure` via `AEGIS_COOKIE_SECURE`.
- Session fixation mitigated via `request.changeSessionId()` on login; max 3 concurrent sessions.
- Cookie CSRF (`CookieCsrfTokenRepository.withHttpOnlyFalse()` + `CsrfTokenRequestAttributeHandler`): `GET /api/auth/csrf` returns header name (`X-XSRF-TOKEN`) and token; enforced on all state-changing routes including `/api/auth/login` and `/api/auth/logout`.
- Security headers: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`.
- Backend RBAC verified both in `SecurityConfig` and `@PreAuthorize("hasRole('SECURITY_ADMIN')")`. `EMPLOYEE` receives HTTP `403` on all `/api/admin/**` routes.

## Metadata-Only Audit & Keyed HMAC Digest

- `audit_events`, `canary_runs`, and `benchmark_runs` **never** store raw prompts, original PII, secrets, decrypted token mappings, or full responses.
- Optional prompt correlation uses **HMAC-SHA-256** (`AuditHmacService`) with a **separate** 256-bit key (`AEGIS_AUDIT_HMAC_KEY_B64` or independent ephemeral startup key), distinct from the AES-GCM vault key.
- CSV exports (`/api/admin/audit/export`, `/api/admin/benchmark/export`) use `AuditService.csvCell(...)` to quote RFC-4180 cells and prefix leading `=`, `+`, `-`, `@` with `'` against spreadsheet formula injection.
- `Detection.toString()`, `PolicyDecision.toString()`, `RestoreResult.toString()`, `NormalizedText.toString()`, `ProviderRequest.toString()`, and `EgressCheckResult.toString()` intentionally omit sensitive values.

## Threat Model Summary

- **Addressed in v1.1**: accidental structured PII leakage, common credential leakage, bounded obfuscation evasion, surviving-original egress defects, provider-side response leaks (simulated), placeholder forgery/replay/expiry, sensitive audit/log writes, and horizontal/vertical admin privilege escalation.
- **Not fully addressed**: unsupported entity types (arbitrary names/addresses), novel prompt injections/jailbreaks, employees bypassing the workspace to external AI apps, host/JVM/DB admin compromise, malicious external providers, real RAG/tool/training-data leaks, and multimodal/document-borne attacks.
