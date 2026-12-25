# Security Model — AegisAI / Protectial

## 1. Assets Protected
- Synthetic/structured Indian identifiers (`AADHAAR_LIKE`, `PAN`, `IFSC`, `UPI_ID`, `INDIAN_MOBILE`), `PAYMENT_CARD`, `EMAIL`, `API_CREDENTIAL`, `JWT`, `PRIVATE_KEY`, `HIGH_ENTROPY_CANDIDATE`, and admin `RESTRICTED_TERM` values.
- User credentials (Argon2id hashes only), opaque session tokens & CSRF secrets (SHA-256 hashed in DB), AES-256-GCM vault key, and separate HMAC-SHA-256 audit key.

## 2. Trust Boundaries
1. **Browser → FastAPI (`localhost:5173` Vite proxy → `:8000`):** Untrusted input; cookie-authenticated state changes require `X-XSRF-TOKEN` + active DB session + server-side RBAC.
2. **FastAPI → Database (`PostgreSQL` target / isolated SQLite offline):** Metadata-only persistence; `TokenVault` never crosses this boundary.
3. **Gateway → AI Provider (`MockLLM`):** Untrusted external boundary; outbound payload verified by `EgressGuard`, inbound output scanned by `ResponseGuard` **before** restoration.

## 3. Controls Implemented
- **Password hashing:** Argon2id (`pwdlib[argon2]`, `19 MiB`, `t=2`, `p=1`, random salt). No hardcoded universal passwords; explicit `python -m app.auth.bootstrap` CLI.
- **Sessions & CSRF:** CSPRNG opaque session token (`HttpOnly`, `SameSite=Lax`, `Path=/`, `Secure` flag for HTTPS); SHA-256 hash stored in `sessions`; rotation on login (fixation protection); 30-min idle + 8-hr absolute expiry; logout revocation; session-bound CSRF verified with `hmac.compare_digest`.
- **RBAC:** Server-side `require_admin` dependency (`403` for `EMPLOYEE` on all `/api/admin/*`).
- **Hardening:** `413` body-size limit, security headers (`nosniff`, `DENY`, `no-referrer`, `no-store`, `COOP`, `Permissions-Policy`, optional HSTS), narrow CORS, `limits`-backed rate limiting (`429`), central exception handler hiding stack traces & rejected values, parameterised SQLAlchemy queries.
- **Cryptography:** `cryptography` `AESGCM` (AES-256-GCM, 256-bit key, unique 96-bit `os.urandom(12)` nonce, AAD `request_id|user_id|token_id`, 5-min TTL, expiry cleanup). Separate 256-bit key required for `AuditHmacService`; startup fails if both configured keys are identical.
- **Failure posture:** Fail-closed on outbound pipeline errors (policy load, detection, egress verification); fail-safe on response inspection errors (withholds output).
- **Logging & exports:** Redacted `repr`/`str` on `Detection` and `RestoreResult`; no prompt text or PII in logs/audit/CSV; formula-injection neutralization (`'`, quotes) on CSV cells.

## 4. Residual Risks & Exclusions
- **Not zero-knowledge:** Gateway process memory transiently holds plaintext prompts, keys, and decrypted values during request handling.
- **Not a certified DLP/CASB or universal AI firewall.** See [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md).
