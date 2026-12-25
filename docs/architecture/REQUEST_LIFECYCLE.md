# Request Lifecycle

## Outbound Request Sequence
1. `security_and_size_middleware` rejects oversized bodies (`413`) and attaches security headers (`nosniff`, `DENY`, `no-referrer`, `no-store`, `COOP`, `Permissions-Policy`).
2. Cookie-authenticated endpoints validate the opaque session token hash in `sessions` (checking revocation, idle timeout, and absolute expiry) and session-bound `X-XSRF-TOKEN` via `hmac.compare_digest`.
3. `POST /api/chat` enforces per-user rate limiting and Pydantic `ChatRequest` bounds (`1..8000` chars).
4. `GatewayOrchestrator` assigns `req-<uuid>` and computes HMAC-SHA-256 digest of the prompt using the **separate** audit key.
5. Loads current `PolicyRule` + `RestrictedTerm` snapshot from DB (**fails closed** on error).
6. Runs `TextNormalizer` (zero-width stripping, homoglyphs, Unicode space/dash collapse, secondary leetspeak view, non-recursive 4 KB Base64 extraction).
7. Runs all 12 deterministic detectors and maps matches strictly back to original zero-based, end-exclusive spans (whole Base64 token for decoded findings).
8. `PolicyEngine` clusters overlapping intervals (`BLOCK > MASK > ALLOW`), keeps adjacent spans separate, prefers higher specificity labels, and applies `forced_override_action` strictly during isolated policy replay.
9. If `BLOCK`, terminates immediately (**0 provider invocations**), persists metadata-only audit event, and returns safe summary.
10. For `MASK`, stores plaintext in ephemeral in-memory AES-256-GCM `TokenVault` (`os.urandom(12)` nonce, AAD `request_id|user_id|token_id`, 5-min TTL), reusing placeholders for repeated identical values within the same request.
11. Replaces spans in reverse offset order and serializes the exact JSON payload `{"requestId":...,"prompt":...}`.
12. `EgressGuard` scans exact serialized JSON for known protected originals (direct and separator-stripped) and residual `MASK`/`BLOCK` entities (exempting **only** current-request issued placeholders). Halts and purges vault entries on any failure.
13. Invokes `MockLlmProvider` (offline, deterministic, increments invocation counter).

## Inbound Response Sequence
1. `ResponseGuard` bounds response length (`max_response_chars`).
2. Scans raw provider response **strictly before** restoration (exempting `HIGH_ENTROPY_CANDIDATE` only inside typed placeholder syntax so forged placeholders proceed to vault ownership checks).
3. `BLOCK` findings withhold the entire response safely; `MASK` findings are replaced with non-restorable `[REDACTED_<CATEGORY>]` markers.
4. Remaining `<CATEGORY_TOKEN_...>` placeholders are passed to `TokenVault.restore(placeholder, request_id, user_id)`. Only matching, unexpired, GCM-authenticated entries restore; unknown, forged, expired, tampered, cross-request, and cross-user placeholders remain unresolved.
5. Persists metadata-only `audit_events` row and returns `GatewayResultDto` including `privacyReceipt`.
6. Any unexpected exception fails safely without returning uninspected provider output.
