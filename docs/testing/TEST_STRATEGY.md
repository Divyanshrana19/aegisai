# Test Strategy

## Layers & Commands
1. **Backend unit & API integration (`pytest`):** Runs from `backend-fastapi/.venv` against an isolated temp SQLite database migrated via Alembic `upgrade head`.
   - `tests/test_auth_and_rbac.py`: health probes (no secret leakage), distinct-key startup check, Argon2id auth, hashed DB sessions, fixation rotation, session expiry, CSRF enforcement, RBAC `401`/`403`, rate limit `429`, oversized body `413`, policy/term CRUD affecting live gateway.
   - `tests/test_detection_and_policy.py`: Verhoeff, Luhn, entropy, all 12 detectors, hard negatives, zero-width/homoglyph/leetspeak, whole-token Base64 span rule, sentence-ending email, redacted `repr`/`str`, overlap precedence, adjacent spans, `forced_override_action`.
   - `tests/test_vault_and_gateway.py`: AES-256-GCM round-trip, nonce uniqueness, AAD cross-request/cross-user rejection, ciphertext tamper, TTL expiry/cleanup, `MASK`, zero-call `BLOCK`, injected-defect `EgressGuard` halt, external-context `ResponseGuard`, fail-closed error, metadata-only audit & formula-safe CSV.
   - `tests/test_canary_and_benchmark.py`: all 8 canary scenarios (`C-01`–`C-08`), isolated `ALLOW`/`MASK`/`BLOCK` replay (with redacted `ALLOW` preview), deterministic 1,000-case dataset counts, 4-config evaluation, safe CSV export.
2. **Backend static analysis (`ruff` & `mypy`):**
   - `python -m ruff check app tests`
   - `python -m mypy app`
3. **Frontend component tests (`vitest` + React Testing Library):**
   - `frontend/src/tests/app.test.tsx`: Login Argon2id/error state, Workspace `MASK` receipt, Overview empty state, Canary Lab fail diagnostics, Policy Manager save persistence.
4. **Frontend typecheck & production build:**
   - `npm run typecheck`
   - `npm run build`
5. **Live UI check:** Real FastAPI (`:8000`) + Vite dev proxy (`:5173`) exercised end-to-end with provisioned local test accounts (`employee`, `secadmin`).

## Non-Negotiable Test Rules
- Synthetic test data only (zero real Aadhaar, PAN, cards, or secrets).
- Never claim SQLite tests prove PostgreSQL runtime parity.
- Record actual exit codes and counts only; zero skipped/fabricated assertions.
