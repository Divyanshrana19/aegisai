# Initial Repository Audit — AegisAI FastAPI Migration

**Audit date:** 2026-12-25  
**Repository root (confirmed):** `C:\Users\divya\.gemini\antigravity\scratch\aegisai`  
**Remote origin:** `https://github.com/Divyanshrana19/aegisai.git`  
**Authoritative specification:** `AEGISAI — CONSOLIDATED PROJECT DESIGN AND IMPLEMENTATION REPORT` (Version 1.1, 10 December 2026)  
**Phase:** Phase 0 — Read-only inspection and migration planning (no existing source files modified or deleted)

---

## 1. Host Environment & Git State Observed

| Item | Observed state | Notes |
|---|---|---|
| Branch (`.git/HEAD`) | `main` | Branch `feature/aegisai-fastapi-migration` has **not** been created yet because `git` is unavailable on `PATH`. |
| HEAD commit (`.git/logs/HEAD`) | `cc02194e07806e83343d505a4d1be54f46d09302` (`Initial commit`) | Only 1 commit logged locally. |
| `git` binary | Not found on `PATH` and not at `C:\Program Files\Git\cmd\git.exe` | **Blocker for Git branch/status/diff operations** until user confirms Git path or installs Git. |
| Python | **Python 3.14.6** (`-V:3.14[-64] *`) | Available outside sandbox via WindowsApp alias; requires **Pydantic v2 only** (`pydantic.v1` is unsupported on 3.14). |
| Node.js | **v22.24.0** (portable at `C:\Users\divya\tools\node`) | Maintenance LTS until 2027-04-30; not on system `PATH`. |
| Java / Maven | Portable `jdk-21` and `maven` at `C:\Users\divya\tools\` (per `scripts/env.ps1`) | Powers the existing Spring Boot backend. |
| Docker Desktop | Not started during this audit | Per host-safety policy, Docker Desktop will not be started automatically without explicit approval. |
| `.env` file | Absent (`False`) | Only `.env.example` exists; no secrets read or printed. |

---

## 2. Current Architecture & Runtime Components

The repository currently hosts a working **Java 21 / Spring Boot 3.2.4** modular-monolith backend, a **React 18 / TypeScript / Vite 5** frontend, a **PostgreSQL 15 Alpine** Docker Compose definition, and a comprehensive Markdown documentation folder (`documentation/`):

1. **Legacy Backend (`backend/`)**: 60 main Java files across 13 packages + 7 test classes (`36/36` tests verified passing on 2026-12-19 prior to this migration audit), Flyway `V1`/`V2` migrations, in-memory `MockLlmProvider`, in-memory AES-256-GCM `TokenVault`, and Maven Surefire capped at `-Xmx384m -XX:+UseSerialGC`.
2. **Frontend (`frontend/`)**: React 18.3.1, TypeScript 5.6.3, Vite 5.4.11, Tailwind CSS 3.4.15, Recharts 2.13.3, Lucide React 0.460.0. Proxies `/api/*` same-origin to `http://localhost:8080`. Builds cleanly (`dist/` exists). No Vitest/RTL or Playwright test suites exist yet.
3. **Database (`docker-compose.yml`)**: Single `postgres:15-alpine` container (`mem_limit: 256m`, `restart: "no"`, named volume `aegisai_pgdata`).
4. **Documentation (`documentation/`)**: 11 Markdown files (`00_INDEX.md`–`10_DEMO_AND_VIVA_GUIDE.md`), `README.md`, and `IMPLEMENTATION_LOG.md`.
5. **Stray nested directory (`aegisai/`)**: Contains a nested `.git/`, `.gitattributes`, and MIT `LICENSE` file (likely from cloning inside the workspace). Requires owner review before removal or relocation.

---

## 3. Existing Technologies & Manifest Versions

| Layer | File | Current version |
|---|---|---|
| Backend runtime | `backend/pom.xml` | Java 21, Spring Boot 3.2.4, Flyway 9.22.3, PostgreSQL JDBC, Spring Security 6.2.3 |
| Database | `docker-compose.yml` | `postgres:15-alpine` (supported until late 2027) |
| Frontend runtime | `frontend/package.json` | React `^18.3.1`, React DOM `^18.3.1`, Recharts `^2.13.3`, Lucide `^0.460.0` |
| Frontend tooling | `frontend/package.json` | Vite `^5.4.11`, TypeScript `^5.6.3`, Tailwind CSS `^3.4.15`, PostCSS `^8.4.49`, Autoprefixer `^10.4.20` |
| Frontend lockfile | `frontend/package-lock.json` | Present (104 KB) |
| Frontend tests | — | **Missing** (no Vitest, React Testing Library, or Playwright) |
| CI workflows | `.github/workflows/` | **Missing** |

---

## 4. What Works, What Is Incomplete, and What Is a Placeholder

### Working & Verified (Java/Spring baseline, 2026-12-19)
- Local authentication, BCrypt(10) hashing, session fixation rotation, `CookieCsrfTokenRepository` (`XSRF-TOKEN` / `X-XSRF-TOKEN`), and backend RBAC (`EMPLOYEE` vs `SECURITY_ADMIN`).
- Bounded normalisation (`homoglyphs`, zero-width stripping, Unicode spaces/dashes, secondary leetspeak view for restricted terms, non-recursive 4 KB Base64 whole-token span rule).
- All 12 deterministic detectors with Verhoeff D5, Luhn, and Shannon entropy (`len >= 20`, `H > 4.2`).
- Deterministic overlap resolution (`BLOCK > MASK > ALLOW`, adjacent spans separate, forced replay override).
- In-memory AES-256-GCM `TokenVault` (unique 96-bit nonce, AAD `requestId|userId|tokenId`, 128-bit CSPRNG IDs, 5-min TTL).
- `EgressGuard` exact serialized JSON verification (exempts only current-request issued placeholders).
- `ResponseGuard` scan-before-restore with non-restorable `[REDACTED_<CATEGORY>]` markers and fail-safe error handling.
- Deterministic `MockLlmProvider` + `ExternalContextFixture`.
- All 8 Canary Lab scenarios (`C-01`–`C-08`) + isolated `ALLOW`/`MASK`/`BLOCK` policy replay.
- Fixed-seed 1,000-case benchmark (`seed=20261210`, `v1.1-synthetic-1000`) + metadata-only CSV exports.
- All 5 UI screens + split login screen wired to live `/api/*` endpoints with zero hardcoded KPIs.

### Incomplete / Gaps vs Master Prompt
- **Backend stack**: Active backend is Java/Spring Boot, **not** Python/FastAPI + Pydantic v2 + SQLAlchemy 2.x + Alembic.
- **Database sessions**: Current backend uses Servlet in-memory HTTP sessions instead of a PostgreSQL `sessions` table storing hashed opaque tokens.
- **Password hashing**: Currently BCrypt(10); target prefers **Argon2id** per OWASP Password Storage Cheat Sheet.
- **Rate limiting**: No request rate limiting implemented (e.g., on login and `/api/chat`).
- **Bootstrap provisioning**: Currently seeds demo accounts automatically on startup with hardcoded default passwords in `application.yml`. Must move to an explicit CLI/bootstrap procedure with no universal default password.
- **Health endpoints**: Currently `GET /api/health`; master prompt specifies `GET /health/live` and `GET /health/ready` (plus keeping `/api/health` if helpful for proxy compatibility).
- **Frontend tests**: Zero Vitest + React Testing Library unit/component tests and zero Playwright E2E tests.
- **CI/CD**: No `.github/workflows/` pipeline exists.
- **Docker**: Only PostgreSQL exists in `docker-compose.yml`; no backend container definition (optional after local stability).
- **Docs layout**: Current docs live in `documentation/` rather than the required `docs/{engineering,architecture,security,testing,demo}/` tree.
- **Canary replay redaction**: `ALLOW` replay currently returns raw synthetic prompt preview; master prompt Section 15.2 asks to display suitably redacted provider-bound payloads (or explicitly scoped synthetic canary preview).
- **OpenAPI / API response schema alignment**: FastAPI migration should align cleanly with Section 17 (`status`, `response`, `detections`, `privacyReceipt`) while keeping frontend contracts cohesive (avoiding unnecessary breaking mismatches).

### Placeholders / Mock Boundaries (Intentional per spec)
- `MockLlmProvider` and `ExternalContextFixture` are intentionally deterministic offline fixtures, not real LLMs or RAG.

---

## 5. Existing Defects, Security Concerns & Hygiene Risks

| Severity | Finding | Location | Remediation in Migration |
|---|---|---|---|
| **High** | **`.gitignore` missing Node/Java/secret patterns**: file is currently a Python template lacking `node_modules/`, `dist/`, `.env.local`, `*.key`, `*.pem`, `backend/target/`, `*.jar`, `.idea/`, `.vscode/`. | `.gitignore` | Restore comprehensive Python + Node + Java + secrets ignore rules in Phase 1 (after approval) before any `git add`. |
| **High** | **Hardcoded default demo passwords** in YAML and docs (`Employee@Aegis2026!`, `Admin@Aegis2026!`). | `backend/src/main/resources/application.yml`, `README.md`, `documentation/` | Replace with explicit local bootstrap CLI command (`python -m app.auth.bootstrap`) reading from prompted input or non-committed env var; no universal default password. |
| **Medium** | **Missing rate limiting** on `/api/auth/login` and `/api/chat`. | Auth / Workspace | Add `slowapi` (or in-memory sliding-window limiter with strict bounds) on FastAPI login, chat, canary, and benchmark endpoints. |
| **Medium** | **In-memory sessions** lost on restart and not auditable/revocable across processes. | Spring `HttpSession` | Add PostgreSQL `sessions` table storing SHA-256 hash of opaque CSPRNG session token, idle/absolute expiry, and user FK. |
| **Medium** | **Branding mismatch**: UI, `package.json`, health service, cookie (`PROTECTIAL_SESSION`), gateway prefixes, and `documentation/` say **Protectial**, while the master prompt and GitHub repo specify **AegisAI**. | `frontend/`, `backend/`, `documentation/` | Confirm with owner whether to restore **AegisAI** branding or keep **Protectial**. |
| **Medium** | **Nested duplicate Git repo** at `aegisai/` (contains `.git/`, `.gitattributes`, `LICENSE`). | `aegisai/` | Confirm with owner whether to lift `LICENSE` to root and remove the accidental nested `aegisai/` clone. |
| **Low** | **Built/installed artifacts on disk**: `frontend/node_modules/`, `frontend/dist/`, `frontend/tsconfig.tsbuildinfo`, `backend/target/`. | `frontend/`, `backend/` | Never commit; protect via `.gitignore`. |
| **Low** | **Recharts v2 deprecation warning** (`recharts@2.15.4` maintenance notice vs v3) and `react@18.3.1` vs `react@19.3`. | `frontend/package.json` | Keep React 18 / Vite 5 / Tailwind 3 / Recharts 2 stable during backend migration; evaluate upgrades separately only if needed. |
| **Low** | **`/api/chat` returns `serializedOutboundPayload` and `sanitizedPrompt` verbatim** (safe when `MASK`, but must ensure `BLOCK` returns no raw payload and `ALLOW` replay clearly labels/redacts as appropriate). | `GatewayOrchestrator` | Enforce strict Pydantic response schema preventing raw protected values from leaking in detection metadata or error payloads. |

---

## 6. Database & API Inventory (Current Spring Boot Baseline)

### Database Tables (`V1__init_schema.sql`, `V2__seed_policies_and_terms.sql`)
- `users` (`id`, `username`, `display_name`, `password_hash`, `role`, `enabled`, `created_at`)
- `policy_rules` (`id`, `category`, `action`, `priority`, `enabled`, `description`, `updated_at`) — 12 seeded rows
- `restricted_terms` (`id`, `term`, `match_mode`, `action`, `enabled`, `description`, `created_at`, `updated_at`) — 5 seeded rows
- `audit_events` (`id`, `request_id`, `user_id`, `username`, `user_role`, `created_at`, `provider_mode`, `provider_invoked`, `detection_categories_json`, `detection_count`, `policy_decisions_json`, `final_verdict`, `egress_status`, `response_status`, `response_leaks_caught`, `tokenised_count`, `restored_count`, `latency_ms`, `prompt_hmac_digest`, `error_code`)
- `canary_runs` (`id`, `run_group_id`, `scenario_id`, `scenario_name`, `configuration_json`, `status`, `passed`, `outbound_leaks`, `response_leaks`, `provider_invoked`, `metric_summary_json`, `started_at`, `duration_ms`)
- `benchmark_runs` (`id`, `seed`, `dataset_version`, `engine_configuration`, `total_cases`, `metric_summary_json`, `case_results_json`, `created_at`)
- **New table required in FastAPI migration:** `sessions` (SHA-256 token hash, `user_id` FK, `csrf_token_hash` or session-bound CSRF token, `created_at`, `last_seen_at`, `expires_at`, `revoked_at`).

### Existing REST Endpoints
- Public: `GET /api/health`, `GET /api/auth/csrf`, `POST /api/auth/login`
- Authenticated: `GET /api/auth/me`, `POST /api/auth/logout`
- Workspace (`EMPLOYEE` | `SECURITY_ADMIN`): `POST /api/chat`, `GET /api/overview/summary`
- Admin (`SECURITY_ADMIN`):
  - `GET/POST /api/admin/policies`, `PUT /api/admin/policies/{id}`
  - `GET/POST /api/admin/restricted-terms`, `PUT/DELETE /api/admin/restricted-terms/{id}`
  - `GET /api/admin/audit`, `GET /api/admin/audit/{id}`, `GET /api/admin/audit/export`
  - `GET /api/admin/canary/scenarios`, `POST /api/admin/canary/run`, `POST /api/admin/canary/replay`, `GET /api/admin/canary/history`
  - `POST /api/admin/benchmark/run`, `GET /api/admin/benchmark/results`, `GET /api/admin/benchmark/export`
- **To add in FastAPI:** `GET /health/live`, `GET /health/ready` (plus keeping `/api/health` compatible if desired).

---

## 7. Frontend Screens & Working Interactions

| Screen | Component | Interactions verified in current baseline |
|---|---|---|
| Login | `frontend/src/pages/LoginPage.tsx` | CSRF bootstrap, username/password sign-in, safe error display |
| 1. Security Overview | `frontend/src/pages/OverviewPage.tsx` | Refresh, 4 KPI cards, category chart, recent 10 activity list, admin 1,000-case benchmark run/chart/table/CSV export |
| 2. Employee AI Workspace | `frontend/src/pages/WorkspacePage.tsx` | Sample prompt selectors, 8,000-char prompt form, privacy receipt bar, sanitised payload + serialised JSON preview, inspected response, HMAC digest, decision table |
| 3. Canary Leakage Lab | `frontend/src/pages/CanaryLabPage.tsx` | Run single / Run all 8 scenarios (`C-01`–`C-08`), 6-stage boundary inspector, restoration events, metadata failure diagnostics, isolated `ALLOW`/`MASK`/`BLOCK` policy replay |
| 4. Audit Explorer | `frontend/src/pages/AuditExplorerPage.tsx` | Search, verdict filter, formula-safe CSV export, expandable JSON decision metadata drawer |
| 5. Policy Manager | `frontend/src/pages/PolicyManagerPage.tsx` | Inline category action/priority/enabled/description edits, restricted-term add/toggle/action/delete CRUD |

---

## 8. Feature-Preservation Matrix

| Feature | Current Java implementation | Target Python/FastAPI migration | Frontend impact |
|---|---|---|---|
| Auth, sessions, CSRF, RBAC | Spring Security + BCrypt + `HttpSession` | FastAPI deps + Argon2id (`pwdlib[argon2]`) + DB `sessions` + cookie CSRF + `slowapi` rate limit | Keep `client.ts` relative `/api` + `X-XSRF-TOKEN` flow; add bootstrap note on login screen |
| Normalisation + Base64 whole-token rule | `TextNormalizer.java` | `app/normalization/` (identical bounded maps, exact original offsets, 12-char min / 4 KB cap, non-recursive) | None |
| 12 detectors + Verhoeff/Luhn/entropy | `Checksums.java`, `PatternDetectors.java`, `DetectionEngine.java` | `app/detection/` (exact algorithmic port, redacted `__repr__`/`__str__`) | None |
| Overlap resolution & policy engine | `PolicyEngine.java`, `PolicyService.java` | `app/policy/` (`BLOCK > MASK > ALLOW`, adjacent separate, `forced_override_action`) | None |
| AES-256-GCM `TokenVault` | `TokenVault.java` | `app/tokenization/vault.py` using `cryptography.hazmat.primitives.ciphers.aead.AESGCM` | None |
| `EgressGuard` & `ResponseGuard` | `EgressGuard.java`, `ResponseGuard.java` | `app/security/` (exact JSON serialization check, current-request placeholder exemption, scan-before-restore) | None |
| `MockLlmProvider` & `ExternalContextFixture` | `MockLlmProvider.java`, `ExternalContextFixture.java` | `app/provider/` (deterministic offline interface + invocation counter) | None |
| Canary Lab (`C-01`–`C-08`) + Replay | `CanaryService.java`, `CanaryScenarioCatalog.java` | `app/canary/` (real orchestrator execution, computed pass/fail, metadata-only DB writes) | Keep UI; ensure replay payloads are labelled/redacted cleanly |
| 1,000-case benchmark & CSV export | `SyntheticBenchmarkGenerator.java`, `BenchmarkService.java` | `app/benchmark/` (fixed seed, 4 configs, sequential warmup + timed passes, formula-safe CSV) | Keep Overview benchmark panel |
| Metadata-only audit + HMAC-SHA-256 | `AuditService.java`, `AuditHmacService.java` | `app/audit/` (separate HMAC key, empty-string safe search, formula-safe CSV) | None |
| PostgreSQL schema + migrations | Flyway `V1` / `V2` | SQLAlchemy 2.x + **Alembic** migrations (new `sessions` table + parity constraints) | None |
| Admin CRUD | `AdminPolicyController`, `AdminAuditController` | `app/admin/` + `app/api/` routers | None |
| Health probes | `HealthController` (`/api/health`) | `/health/live`, `/health/ready` (plus `/api/health` alias if approved) | Vite proxy updated if needed |

---

## 9. Migration Risks & Mitigations

1. **Co-existing Java and Python backends**: Do **not** delete `backend/` Java source before FastAPI achieves parity and owner approves archival/removal. Recommended approach: build FastAPI inside `backend-fastapi/` (or move Java to `legacy/spring-backend/` **only after** owner approves), then promote FastAPI to `backend/` upon parity sign-off.
2. **Missing `git` binary**: Cannot run `git status`, `git checkout -b feature/aegisai-fastapi-migration`, or commit increments until Git is available/located.
3. **Python 3.14 wheel availability**: Verify wheel availability for `argon2-cffi`, `cryptography`, `psycopg[binary]`, and `pydantic-core` on Windows x64 Python 3.14 before pinning exact patch versions in `pyproject.toml`. (If any wheel fails to install without a C compiler, fall back to a clean pinned Python 3.13/3.12 option with owner approval.)
4. **PostgreSQL runtime dependency**: Docker Desktop is stopped; unit tests and API tests should support isolated test PostgreSQL when running (and/or isolated SQLite only for pure unit checks—never claiming SQLite proves PostgreSQL Alembic parity!).
5. **Regex/offset subtle differences between Java and Python**: Java `Pattern` vs Python `re` differ on Unicode categories, `\s`, and multiline flags. Port every boundary and offset unit test 1:1 (including zero-width chars, Cyrillic/fullwidth homoglyphs, sentence-ending periods, adjacent spans, and Base64 whole-token mapping).
6. **Hardcoded `bcrypt` hashes in existing DB volume**: Switching password hashing to Argon2id means existing seeded rows in `aegisai_pgdata` must be left untouched until owner approves bootstrap/re-seed or separate dev DB.

---

## 10. Ordered Migration Plan (Phases 1–7)

- **Gate before Phase 1 (owner decisions needed):** Confirm (a) Git availability/branch setup, (b) directory strategy for legacy Java vs new FastAPI (`backend-fastapi/` vs moving Java), (c) branding (**AegisAI** vs **Protectial**), (d) approval to create project-local `.venv` and install PyPI dependencies, and (e) whether/when to start Docker Desktop for PostgreSQL migration testing (or use an existing local Postgres instance).
- **Phase 1 — FastAPI Foundation & Database**: `.gitignore` hygiene fix, `pyproject.toml` + `.venv`, FastAPI lifecycle, Pydantic Settings, safe structured logging, SQLAlchemy 2.x + Alembic (`V1` schema + `sessions` table), safe bootstrap CLI, Argon2id auth + DB sessions + CSRF + RBAC + rate limiting, `/health/live` & `/health/ready`, pytest auth/RBAC/migration tests.
- **Phase 2 — Detection, Normalisation & Policy**: `app/normalization/`, `app/detection/` (all 12 detectors, Verhoeff/Luhn/entropy), `app/policy/`, admin policy & restricted-term CRUD, full pytest parity suite.
- **Phase 3 — TokenVault, Guards & Gateway**: `app/tokenization/` (AES-256-GCM), `app/provider/` (`MockLLM` + `ExternalContextFixture`), `app/security/` (`EgressGuard` + `ResponseGuard`), `app/audit/` (metadata-only + separate HMAC key + formula-safe CSV), `app/gateway/` 15-step orchestrator, full pytest security-boundary tests.
- **Phase 4 — Canary Leakage Lab**: `C-01`–`C-08`, external-context fixture verification, isolated `ALLOW`/`MASK`/`BLOCK` policy replay, metadata-only `canary_runs` persistence, pytest parity tests.
- **Phase 5 — React Frontend Alignment & Tests**: Point Vite proxy to FastAPI port (`8000`), verify all 5 screens + login end to end against FastAPI, fix any API contract deltas, add Vitest + React Testing Library tests, run `typecheck`, `test`, and `build`.
- **Phase 6 — 1,000-Case Benchmark & Hardening**: Port `SyntheticBenchmarkGenerator` + sequential 4-config evaluator, verify reproducible metrics & safe CSV export, run Playwright E2E suite, complete security/log/storage audit, update `docs/security/SECURITY_MODEL.md` & `KNOWN_LIMITATIONS.md`.
- **Phase 7 — Release Readiness**: Optional Docker support, `.github/workflows/ci.yml`, clean local startup verification, finalize full `docs/` tree and `README.md`, confirm legacy backend archive/removal decision with owner.
