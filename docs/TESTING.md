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
  - `test_canary_and_benchmark.py` — `C-01`–`C-08`, redacted `ALLOW` replay, deterministic 1,000-case benchmark & CSV export.
- **PostgreSQL CI & Migration Roundtrip:** GitHub Actions `postgres-integration` service runs `alembic upgrade head -> downgrade base -> upgrade head` + seeds + query checks against disposable PostgreSQL 15 Alpine.
- **Frontend (`frontend/`):** `npm run typecheck`, `npm test` (Vitest + RTL), `npm run build`, `npm audit --omit=dev --audit-level=high`.
- **Browser E2E (Playwright):** `frontend/e2e/aegisai.spec.ts` covers login, invalid login, canary `8/8`, workspace `MOCK` mask/block, RAG ingest/delete, audit metadata, policy count, and sign out. Set `E2E_ADMIN_PASSWORD` when running against a live stack (no hardcoded credentials).
