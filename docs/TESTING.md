# Testing Strategy

## Suites & Commands
- **Backend lint / types / audit (`backend-fastapi/`):**
  - `python -m ruff check app tests`
  - `python -m mypy app`
  - `python -m pip_audit`
- **Backend tests (`pytest`):**
  - `test_auth_and_rbac.py` — health, distinct keys, Argon2id, hashed DB sessions, rotation, expiry, CSRF, RBAC, rate limit, `413`, live policy/term CRUD (18 rules).
  - `test_detection_and_policy.py` — all 18 `EntityCategory` recognizers, hard negatives, zero-width/homoglyph/leetspeak, Base64 whole-token span rule, overlaps, adjacent spans, forced override.
  - `test_vault_and_gateway.py` — AES-256-GCM round-trip, nonces, AAD binding, tamper, expiry, `MASK`, zero-call `BLOCK`, egress defect halt, response guard, fail-closed, audit/CSV hygiene.
  - `test_providers_and_tools.py` — Gemini & OpenAI REST contract tests (`httpx.MockTransport`), error normalization, zero silent fallback, registry-wide zero calls on `BLOCK`, governed tools allowlist, simulated timeout/tool calls.
  - `test_rag_and_security.py` — TXT/MD/PDF ingestion, privacy-sanitized embeddings, all-`BLOCK` rejection, magic-byte/extension rejection, owner/admin visibility, injection flags, production config rejection, ReDoS guard, thread concurrency, held-out `detection_eval_dataset.json` Precision/Recall, `/api/admin/metrics` RBAC.
  - `test_security_regressions.py` — RAG query embedding bypass regressions (direct `/api/rag/search` & `/api/chat` with `useRag=true`), external embedding contract/error tests, provider-mismatch filtering, governed tool recursive `MASK`/`BLOCK`/key/serialization regressions, 15 adversarial ReDoS pattern rejections, `CustomPatternTimeoutError` fail-closed test, bounded tool-call cycles on Gemini & OpenAI (`max_tool_rounds=2`), and full-path benchmark `p99`/`BLOCK` call-delta proof.
  - `test_canary_and_benchmark.py` — `C-01`–`C-08`, redacted `ALLOW` replay, deterministic 1,000-case full-path benchmark & CSV export.
- **Held-out Detection Eval:** `tests/fixtures/detection_eval_dataset.json` (60 synthetic positive, negative, near-match, multi-entity, obfuscation, and contextual cases).
- **PostgreSQL CI & Migration Roundtrip:** GitHub Actions `postgres-integration` service installs locked `requirements-lock.txt`, runs `alembic upgrade head -> downgrade base -> upgrade head`, seeds policies, and verifies auth + RAG cascade persistence against disposable PostgreSQL 15 Alpine.
- **Frontend (`frontend/`):** `npm run typecheck`, `npm test` (Vitest + RTL; `e2e/` explicitly excluded), `npm run build`, `npm audit --omit=dev --audit-level=high`.
- **Browser E2E (Playwright):** `npm run test:e2e` (`frontend/e2e/aegisai.spec.ts`) fails clearly if `E2E_ADMIN_PASSWORD` is unset (no silent skip). Covers readiness, login/toggle/invalid login, Overview, Workspace `MOCK` mask/block (`0` calls), RAG ingest/redacted search/blocked query/delete, Canary `8/8` + `C-01` unsafe-allow warning, Audit accessible expand/full ID/zero plaintext, Policy 18 rules + custom regex ReDoS rejection, responsive viewports (`1440x900`, `1280x800`, `1024x768`, `390x844`), sign-out, and post-logout `401`. CI runs a dedicated `playwright-e2e` job with a masked random password.
