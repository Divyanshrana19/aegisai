# 03 — Backend Package & Class Reference

Root package: `backend/src/main/java/com/aegisai/gateway/` (60 Java source files across 13 cohesive packages + entry point `AegisAiApplication.java`).

## `common`
- `EntityCategory` — Enum of 12 supported categories: `AADHAAR_LIKE`, `PAN`, `PAYMENT_CARD`, `INDIAN_MOBILE`, `EMAIL`, `IFSC`, `UPI_ID`, `API_CREDENTIAL`, `JWT`, `PRIVATE_KEY`, `HIGH_ENTROPY_CANDIDATE`, `RESTRICTED_TERM`.
- `PolicyAction` — Enum `ALLOW(0)`, `MASK(1)`, `BLOCK(2)` with `higherSeverity(a, b)`.
- `HealthController` — `GET /api/health` returning `status: "UP"`, `service: "protectial-gateway"`, and UTC timestamp.
- `GlobalExceptionHandler` — `@RestControllerAdvice` translating validation, bad-request, status, auth, access-denied, and unexpected errors into `SafeErrorResponse` without logging or returning raw prompts, bodies, or stack traces.

## `auth`
- `Role` — Enum `EMPLOYEE`, `SECURITY_ADMIN`.
- `UserEntity` / `UserRepository` — JPA mapping for `users` (`password_hash`, `role`, `enabled`, `created_at`).
- `AegisUserDetails` / `AegisUserDetailsService` — Spring Security `UserDetails` carrying `userId`, `displayName`, and `ROLE_<role>` authority.
- `DemoUserInitializer` — `ApplicationRunner` seeding `employee` and `secadmin` with BCrypt(10) hashes only if missing and `aegis.auth.seed-demo-users=true`.
- `SecurityConfig` — Configures BCrypt(10), `HttpSessionSecurityContextRepository`, `IF_REQUIRED` sessions (`maximumSessions=3`), `CookieCsrfTokenRepository` + `CsrfTokenRequestAttributeHandler`, JSON 401/403 handlers, security headers (`nosniff`, `DENY`, `no-referrer`), and route authorization rules (public `/api/health`, `/api/auth/csrf`, `/api/auth/login`, static assets; `/api/admin/**` → `SECURITY_ADMIN`; `/api/chat`, `/api/workspace/**`, `/api/overview/**` → `EMPLOYEE` or `SECURITY_ADMIN`; `.anyRequest().denyAll()`).
- `AuthController` — `GET /api/auth/csrf`, `POST /api/auth/login` (session fixation rotation via `changeSessionId()`), `GET /api/auth/me` (never returns password hash), `POST /api/auth/logout` (invalidates session and clears `PROTECTIAL_SESSION` via `ResponseCookie`).

## `normalization`
- `NormalizationConfig` — Flags and caps (`base64MinChars=12`, `base64MaxDecodedBytes=4096`) with `full()` and `disabled()` factories.
- `NormalizedText` — Holds original text, `primaryView`, `leetspeakView`, `base64Candidates`, and `MappedView` offset lookup helpers (`toOriginalStart`, `toOriginalEnd`, `evidenceBetween`). Redacts decoded text from `toString()`.
- `TextNormalizer` — Applies bounded Cyrillic/Greek/fullwidth homoglyph folding, zero-width stripping, Unicode dash/space normalisation, secondary leetspeak mapping, and non-recursive UTF-8-validated Base64 extraction.

## `detection`
- `Checksums` — Verhoeff D5 validator & check-digit generator, Luhn validator & check-digit generator, Shannon entropy calculator, separator stripper.
- `DetectionConfig` — Toggles `enableNormalization`, `enableValidation`, `enableEntropy`, `entropyMinLength=20`, `entropyMinBits=4.2`, `enableRestrictedTerms`. Factories: `fullEngine()`, `naiveRegexBaseline()`, `ablationNormalizationOff()`, `ablationValidationOff()`.
- `Detection` — Immutable finding anchored to `[startOffset, endOffset)` in original text; `toString()` omits `matchedText`.
- `DetectionResult` — List of deduplicated detections, `detectorLatencyNanos`, `base64CandidatesInspected`.
- `RestrictedTermRule` — In-memory representation of enabled DB restricted-term rows.
- `PatternDetectors` — Precompiled regexes and validators for all 12 detector categories including boundary guards against slicing cards/invoices and sentence-ending period handling.
- `DetectionEngine` — Runs primary view, leetspeak view (restricted terms only), and non-recursive Base64 decoded inner views (whole-token span rule), deduplicates exact matches, and records detector-only latency.

## `policy`
- `PolicyRuleEntity` / `PolicyRuleRepository` — JPA mapping for `policy_rules`.
- `RestrictedTermEntity` / `RestrictedTermRepository` — JPA mapping for `restricted_terms`.
- `TermMatchMode` — Enum `EXACT`, `PHRASE`, `KEYWORD`.
- `PolicyRuleSnapshot` — Immutable point-in-time snapshot of category rules + restricted terms, plus `withForcedAction(action)` setting `forcedOverrideAction` for isolated policy replay.
- `PolicyDecision` / `PolicyEvaluationResult` — Resolved non-overlapping cluster decisions with full contributing `EvidenceItem` list.
- `PolicyEngine` — Deterministic overlap clusterer (`BLOCK > MASK > ALLOW`, adjacent spans separate, specificity tie-breaking, disabled rules resolved as `ALLOW` with `RULE_DISABLED_*`).
- `PolicyService` — Loads live snapshot from PostgreSQL; propagates repository errors so gateway fails closed.

## `tokenization`
- `TokenVault` — Thread-safe (`ConcurrentHashMap`) ephemeral AES-256-GCM vault: unique 96-bit CSPRNG nonce per encryption, AAD `requestId|userId|tokenId`, 128-bit CSPRNG base64url token IDs, injectable `Clock` for deterministic TTL tests, `store`, `restore`, `getRequestOriginalsForEgressVerification`, `purgeRequest`, `cleanupExpired`, and package-private test tamper helpers.

## `provider`
- `AiProvider` — Provider abstraction (`generate(ProviderRequest)`, `mode()`).
- `FixtureMode` — `NORMAL`, `EXTERNAL_CONTEXT_AADHAAR_LEAK`, `EXTERNAL_CONTEXT_API_KEY_LEAK`, `EXTERNAL_CONTEXT_UPI_LEAK`, `FORGED_PLACEHOLDER_IN_RESPONSE`.
- `ProviderRequest` / `ProviderResponse` — Redacted `toString()` records.
- `ExternalContextFixture` — Separately seeded synthetic sensitive constants simulating provider-side KB/tool leaks.
- `MockLlmProvider` — Mandatory deterministic offline provider with `AtomicLong invocationCount` counter.

## `security`
- `EgressGuard` — Verifies exact Jackson-serialised outbound JSON payload for surviving protected originals (exact and separator-stripped) and residual `MASK`/`BLOCK` detections after exempting **only** server-issued placeholders for the current request.
- `ResponseGuard` — Enforces `maxResponseChars`, runs detection + policy strictly before restoration (exempting `HIGH_ENTROPY_CANDIDATE` only inside placeholder syntax so forged tokens proceed to ownership rejection), applies non-restorable `[REDACTED_<CATEGORY>]` markers, restores valid tokens only, leaves invalid tokens unresolved, and fails safely on any runtime exception.

## `audit`
- `AuditEventEntity` / `AuditEventRepository` — Metadata-only JPA mapping for `audit_events`. Search query uses empty-string sentinels (`:verdict = ''`, `:search = ''`) to avoid PostgreSQL/Hibernate 6 `lower(bytea)` null-parameter inference errors.
- `AuditHmacService` — Keyed HMAC-SHA-256 digest service with a key kept strictly separate from the AES-GCM vault key.
- `AuditService` — Metadata-only writer, filtered search, and RFC-4180 formula-safe CSV exporter (`csvCell` neutralises leading `=`, `+`, `-`, `@`).

## `workspace`
- `GatewayOrchestrator` — Coordinates the full 15-step pipeline, repeated-value token reuse within a request, reverse-offset span replacement, separate detector/gateway/E2E timings, fail-closed error handling, and internal test options (`injectSanitizationDefectForTest`, `simulateExpiredTokenBeforeRestoreForTest`).
- `WorkspaceController` — `POST /api/chat` and `GET /api/overview/summary` (live DB KPIs, median/P95 latency, category counts, active vault entries, recent 10 metadata rows).

## `canary`
- `CanaryRunEntity` / `CanaryRunRepository` — Metadata-only persistence for `canary_runs`.
- `CanaryScenarioCatalog` — Definitions for scenarios `C-01` through `C-08`.
- `CanaryService` — Executes single or all 8 scenarios through `GatewayOrchestrator`, verifies assertions dynamically (anti-fabrication rule), persists metadata only, and executes isolated `ALLOW`/`MASK`/`BLOCK` policy replay via MockLLM only.
- `CanaryController` — `GET /api/admin/canary/scenarios`, `POST /api/admin/canary/run`, `POST /api/admin/canary/replay`, `GET /api/admin/canary/history`.

## `benchmark`
- `BenchmarkRunEntity` / `BenchmarkRunRepository` — Persistence for `benchmark_runs`.
- `SyntheticBenchmarkGenerator` — Deterministic `Random(seed)` 1,000-case generator (`v1.1-synthetic-1000`).
- `BenchmarkService` — Sequential JVM-warmed evaluator across the 4 configurations with exact span matching, clean-set FP rate, policy accuracy, outbound leak rate, block zero-call count, response interception rate, and latency percentiles; metadata-only CSV export.
- `BenchmarkController` — `POST /api/admin/benchmark/run`, `GET /api/admin/benchmark/results`, `GET /api/admin/benchmark/export`.

## `admin`
- `AdminPolicyController` — `GET/POST/PUT /api/admin/policies` and `GET/POST/PUT/DELETE /api/admin/restricted-terms`.
- `AdminAuditController` — `GET /api/admin/audit`, `GET /api/admin/audit/{id}`, `GET /api/admin/audit/export`.
