# AegisAI Implementation Log

Tracking changes, verification commands, test totals, failures, and exit-gate status across the six phases in Section 17 and Appendix C of the specification baseline (`v1.1`).

## Environment & Prerequisites
- Target directory: `C:\Users\divya\.gemini\antigravity\scratch\aegisai`
- Portable toolchain: `C:\Users\divya\tools` (`jdk-21`, `maven`, `node`) via `scripts/env.ps1`
- Database: Single PostgreSQL 15 Alpine container (`docker-compose.yml`)


## Phase 1 — Foundations (PASS)
- **Changed/added files**:
  - `backend/src/main/java/com/aegisai/gateway/auth/SecurityConfig.java` (security headers `nosniff`, `DENY`, `no-referrer`; static asset paths permitted; deny-all fallback)
  - `backend/src/main/java/com/aegisai/gateway/auth/AuthController.java` (`ResponseCookie` logout clearing with `HttpOnly`, `SameSite=Lax`, `Path=/`, conditional `Secure`)
  - `backend/src/main/java/com/aegisai/gateway/admin/AdminPolicyController.java` (`GET/POST/PUT /api/admin/policies`, `GET/POST/PUT/DELETE /api/admin/restricted-terms`)
  - `backend/src/test/java/com/aegisai/gateway/auth/AuthAndRbacTest.java` (6 MockMvc tests verifying public endpoints, CSRF cookie/header flow, 401/403 enforcement, BCrypt login, no password exposure, admin RBAC)
- **Verification**:
  - `mvn -o -B test`: `Tests run: 6, Failures: 0, Errors: 0, Skipped: 0` (BUILD SUCCESS)
  - Empty PostgreSQL 15 Alpine DB (`30.09MiB / 256MiB`): Flyway `V1 init schema` + `V2 seed policies and terms` succeeded (7 tables), Hibernate `ddl-auto: validate` passed, live HTTP login/CSRF/RBAC verified (`employee` → `403`, `secadmin` → `200`, 12 policy rules, 5 restricted terms, `$2a$10$` BCrypt hashes).
- **Note**: Fixed test issue where Spring Security's `.with(csrf())` mutated the shared `CsrfFilter.tokenRepository` across test methods; tests now exercise the real `CookieCsrfTokenRepository` (`XSRF-TOKEN` / `X-XSRF-TOKEN`).
- **Exit gate**: PASS

## Phase 2 — Detection, Normalisation, and Policy (PASS)
- **Added files**:
  - `normalization/NormalizationConfig.java`, `NormalizedText.java`, `TextNormalizer.java` (bounded homoglyphs, zero-width stripping, Unicode spaces/dashes, secondary leetspeak view, non-recursive 4 KB capped Base64 whole-token mapping)
  - `detection/Checksums.java` (Verhoeff D5 & Luhn checksums + Shannon entropy), `DetectionConfig.java`, `Detection.java` (redacted `toString()`), `DetectionResult.java`, `RestrictedTermRule.java`, `PatternDetectors.java` (all 12 detector categories), `DetectionEngine.java`
  - `policy/PolicyRuleSnapshot.java`, `PolicyDecision.java`, `PolicyEvaluationResult.java`, `PolicyEngine.java` (deterministic overlap resolution, `BLOCK > MASK > ALLOW`, adjacent spans separate, forced replay override), `PolicyService.java`
  - Tests: `detection/ChecksumsAndDetectorsTest.java`, `detection/NormalizationAndPolicyTest.java`
- **Bug caught & fixed**: `PolicyEngine.evaluateSingle` previously checked `Detection.termActionOverride()` even when `PolicyRuleSnapshot.withForcedAction(...)` was set; added explicit `forcedOverrideAction` so isolated policy replay overrides `RESTRICTED_TERM` rules cleanly.
- **Verification**:
  - `mvn -o -B test`: `Tests run: 20, Failures: 0, Errors: 0, Skipped: 0` (BUILD SUCCESS)
- **Exit gate**: PASS

## Phase 3 — Privacy and Gateway (PASS)
- **Added files**:
  - `tokenization/TokenVault.java` (AES-256-GCM, unique 96-bit nonce, AAD bound to `requestId|userId|tokenId`, 128-bit CSPRNG opaque token IDs, TTL expiry/cleanup, in-memory only)
  - `provider/AiProvider.java`, `FixtureMode.java`, `ProviderRequest.java`, `ProviderResponse.java`, `ExternalContextFixture.java`, `MockLlmProvider.java`
  - `security/EgressGuard.java` (checks exact final serialised JSON payload + residual entities while exempting only server-issued placeholders for the current request)
  - `security/ResponseGuard.java` (scans provider output strictly before restoration; leaves unknown/forged/expired placeholders unresolved; fails safely on error)
  - `audit/AuditEventEntity.java`, `AuditEventRepository.java`, `AuditHmacService.java` (independent key), `AuditService.java` (metadata-only + formula-safe CSV)
  - `workspace/GatewayOrchestrator.java`, `WorkspaceController.java` (`POST /api/chat`, `GET /api/overview/summary`), `admin/AdminAuditController.java` (`GET /api/admin/audit`, `/{id}`, `/export`)
  - Tests: `tokenization/TokenVaultTest.java`, `workspace/GatewayPipelineTest.java`
- **Bug caught & fixed**: `HIGH_ENTROPY_CANDIDATE` self-triggered on our own 128-bit random `<CATEGORY_TOKEN_...>` placeholders during residual egress/response scanning. Fixed cleanly by stripping only server-issued placeholders for the current request inside `EgressGuard` and ignoring `HIGH_ENTROPY_CANDIDATE` strictly inside placeholder syntax inside `ResponseGuard` (so forged placeholders stay unresolved rather than getting redacted).
- **Verification**:
  - `mvn -o -B test`: `Tests run: 31, Failures: 0, Errors: 0, Skipped: 0` (BUILD SUCCESS)
- **Exit gate**: PASS

## Phase 4 — Canary Leakage Lab (PASS)
- **Added files**:
  - `canary/CanaryRunEntity.java`, `CanaryRunRepository.java`
  - `canary/CanaryScenarioCatalog.java` (C-01 through C-08 synthetic scenarios)
  - `canary/CanaryService.java` (executes real `GatewayOrchestrator` pipeline, computes pass/fail, stores metadata-only `canary_runs`, isolated MockLLM-only `ALLOW`/`MASK`/`BLOCK` policy replay)
  - `canary/CanaryController.java` (`GET /api/admin/canary/scenarios`, `POST /api/admin/canary/run`, `POST /api/admin/canary/replay`, `GET /api/admin/canary/history`)
  - Test: `canary/CanaryLabTest.java`
- **Bug caught & fixed**: `EMAIL_PATTERN` negative lookahead `(?![A-Za-z0-9.-])` failed when an email ended immediately before a sentence-ending period (e.g. `ttl.expiry.canary@example.in.` in C-08). Fixed lookahead to `(?![A-Za-z0-9]|[.-][A-Za-z0-9])` and added a regression test in `ChecksumsAndDetectorsTest`.
- **Verification**:
  - `mvn -o -B test`: `Tests run: 34, Failures: 0, Errors: 0, Skipped: 0` (BUILD SUCCESS)
- **Exit gate**: PASS

## Phase 5 — Five-Screen React Frontend (PASS)
- **Added files** (`frontend/`):
  - `package.json`, `vite.config.ts` (same-origin `/api` proxy → `http://localhost:8080`), `tsconfig.json`, `tailwind.config.js`, `postcss.config.js`, `index.html`, `public/favicon.svg`, `src/index.css`
  - `src/api/types.ts`, `src/api/client.ts` (relative `/api` paths, Cookie CSRF bootstrap + header attachment, retry-once on 403)
  - `src/components/StatusBadge.tsx`, `src/pages/LoginPage.tsx`, `src/pages/OverviewPage.tsx`, `src/pages/WorkspacePage.tsx`, `src/pages/CanaryLabPage.tsx`, `src/pages/AuditExplorerPage.tsx`, `src/pages/PolicyManagerPage.tsx`, `src/App.tsx`, `src/main.tsx`
- **Verification**:
  - `npm.cmd run typecheck`: PASS (0 errors)
  - `npm.cmd run build`: PASS (`dist/index.html` 0.55 kB, `dist/assets/index-Bk9il66Z.css` 20.50 kB, `dist/assets/index-BeCSjyky.js` 602.39 kB; 2179 modules)
- **Note**: Fixed unkeyed fragment in `AuditExplorerPage.tsx` (`<Fragment key={ev.id}>`) to prevent React console warnings.
- **Exit gate**: PASS

## Phase 6 — Evaluation, Rebrand to Protectial, UI Polish & Documentation (PASS)
- **Added/updated**:
  - `benchmark/` (`BenchmarkRunEntity`, `BenchmarkRunRepository`, `SyntheticBenchmarkGenerator`, `BenchmarkService`, `BenchmarkController`, `BenchmarkTest`)
  - Rebranded user-facing UI, favicon/logo (`ProtectialLogo.tsx` chamfered shield crest + geometric `PT` monogram), `application.yml` (`protectial-gateway`, `PROTECTIAL_SESSION`), gateway/response guard messages, CSV export filenames, and `pom.xml` name to **Protectial**.
  - Refined all five screens and login screen onto a restrained graphite dark neutral ramp (`#0f0f10` / `#141415` / `#19191b` / `#232325`), three text roles, single steel cobalt accent (`#5b93e6`), 4px spacing grid, sentence-case typography with `tabular-nums`, nested radii, dot-and-label status badges, asymmetric Overview layout, and restrained transitions.
  - Fixed PostgreSQL/Hibernate 6 `lower(bytea)` null-parameter bug in `AuditEventRepository.search` and `AuditService.search`.
  - Fixed Verhoeff sample Aadhaar check digit in `WorkspacePage.tsx` (`4912 3456 7893`).
  - Added full end-to-end recursive documentation under `documentation/` (`00_INDEX.md` through `10_DEMO_AND_VIVA_GUIDE.md`), updated `README.md`, and removed duplicate `docs/` folder.
- **Measured 1,000-case benchmark (seed `20261210`)**:
  - `NAIVE_REGEX_BASELINE`: P=0.8822, R=0.7395, F1=0.8046, CleanFP=0.3500 (70/200), OutLeak=0.3876 (181/467), BlkZero=275/305
  - `FULL_AEGISAI_ENGINE`: P=0.9988, R=0.9988, F1=0.9988, CleanFP=0.0000 (0/200), PolAcc=1.0000, OutLeak=0.0000 (0/467), BlkZero=305/305, RespInt=1.0000 (134/134)
  - `ABLATION_NORMALIZATION_OFF`: P=0.9983, R=0.7358, F1=0.8472, CleanFP=0.0000 (0/200), OutLeak=0.3919 (183/467)
  - `ABLATION_VALIDATION_OFF`: P=0.9138, R=0.9815, F1=0.9464, CleanFP=0.3000 (60/200), OutLeak=0.0000 (0/467)
