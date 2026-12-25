# 01 — System Overview & Requirements Traceability

## Purpose

**Protectial** is a local-first, single-organisation AI privacy gateway built for controlled internal workspaces. Employees submit prompts through the Protectial web portal; the Spring Boot backend inspects outbound content for supported Indian-context identifiers, contact details, common secrets, and configured restricted terms, applies `ALLOW` / `MASK` / `BLOCK` policies, protects masked spans with short-lived request-scoped **AES-256-GCM** placeholders, verifies the exact final serialised provider-bound payload, invokes a deterministic offline `MockLlmProvider`, and inspects the provider response before restoring valid current-request tokens.

## Brand Identity

- **Product name**: Protectial
- **Emblem**: Architectural chamfered shield crest enclosing a geometric interlocking **`PT`** monogram with a single cobalt keyline notch (`#5b93e6`) rendered flat on the graphite neutral ramp (`#141415` / `#19191b` / `#ededed`).
- **Note on internal identifiers**: User-facing branding, UI copy, HTTP health service name (`protectial-gateway`), session cookie name (`PROTECTIAL_SESSION`), gateway status messages, CSV export filenames, and documentation all use **Protectial**. Internal Java packages (`com.aegisai.gateway`) and local PostgreSQL container/schema identifiers (`aegisai`) are intentionally retained to preserve Flyway migration compatibility and verified builds.

## Intended Users

| Role | Responsibilities |
|---|---|
| `EMPLOYEE` | Sign in to the internal workspace, view Overview summary, submit prompts, inspect masking/blocking receipts and restored responses. |
| `SECURITY_ADMIN` | All employee capabilities plus Canary Leakage Lab execution, isolated policy replay, metadata-only Audit Explorer & CSV export, Policy Manager & restricted-term CRUD, and 1,000-case benchmark execution & export. |

## Explicit Scope Boundaries

### In Scope (v1.1)
- Local session authentication (BCrypt) and backend-enforced RBAC (`EMPLOYEE`, `SECURITY_ADMIN`).
- Deterministic Java detection across 12 categories: Aadhaar-like (Verhoeff), PAN, Payment Card (Luhn), Indian Mobile, Email, IFSC, UPI ID, API Credentials, JWT, Private Keys, High-Entropy Candidates, and Restricted Terms.
- Bounded normalisation (Cyrillic/Greek/fullwidth homoglyphs, zero-width stripping, Unicode spaces/dashes, secondary leetspeak view for restricted terms, non-recursive 4 KB capped Base64 decoding with whole-token span mapping).
- Configurable `ALLOW` / `MASK` / `BLOCK` policies with `BLOCK > MASK > ALLOW` overlap precedence.
- Ephemeral in-memory AES-256-GCM `TokenVault` with unique 96-bit nonces, AAD binding (`requestId|userId|tokenId`), and 5-minute TTL.
- Outbound `EgressGuard`, inbound `ResponseGuard`, deterministic `MockLlmProvider` with external-context fixture.
- Canary Leakage Lab (C-01..C-08) and isolated `ALLOW` / `MASK` / `BLOCK` policy replay.
- Metadata-only PostgreSQL audit logging, independent-key HMAC-SHA-256 digests, formula-safe CSV exports, and 1,000-case deterministic synthetic benchmark.
- Five dark enterprise React screens (Overview, AI workspace, Canary lab, Audit explorer, Policy manager) plus Login.

### Explicitly Out of Scope
- Free-text `PERSON` detection, arbitrary personal names, street addresses, or broad NER/local language models.
- Universal prompt-injection or jailbreak prevention.
- Interception of independent AI applications (ChatGPT, Gemini, desktop/mobile apps).
- Real RAG connectors, external enterprise tools, or live cloud database services.
- Commercial multi-tenant SaaS, billing, Kubernetes, Redis, Kafka, Elasticsearch, Python sidecars, or OS/browser agents.
- Zero-knowledge guarantees, formal compliance certification, or claims of 100% protection.

## Requirements Traceability Matrix

### Functional Requirements (`FR-01` – `FR-16`)

| ID | Requirement | Implementation | Verification |
|---|---|---|---|
| FR-01 | Authentication (BCrypt, sign in/out) | `AuthController`, `SecurityConfig`, `DemoUserInitializer` | `AuthAndRbacTest` + live HTTP E2E |
| FR-02 | Server-side RBAC | `SecurityConfig` matchers + `@PreAuthorize("hasRole('SECURITY_ADMIN')")` | `AuthAndRbacTest` + live 403 probe |
| FR-03 | Structured detection with evidence | `DetectionEngine`, `PatternDetectors`, `TextNormalizer` | `ChecksumsAndDetectorsTest`, `NormalizationAndPolicyTest` |
| FR-04 | Explainable `ALLOW`/`MASK`/`BLOCK` decisions | `PolicyEngine`, `PolicyDecision`, `PolicyRuleSnapshot` | `NormalizationAndPolicyTest` |
| FR-05 | Request masking with placeholders | `GatewayOrchestrator`, `TokenVault` | `GatewayPipelineTest` + C-01/C-02/C-04 |
| FR-06 | Pre-provider short-circuit on `BLOCK` | `GatewayOrchestrator` step 6 | `GatewayPipelineTest` + C-03/C-05 |
| FR-07 | Final serialised egress verification | `EgressGuard` | `GatewayPipelineTest` (injected defect) |
| FR-08 | Deterministic `MockLlmProvider` + fixtures | `MockLlmProvider`, `ExternalContextFixture` | `GatewayPipelineTest`, `CanaryLabTest` |
| FR-09 | Response inspection before restoration | `ResponseGuard` | `GatewayPipelineTest` + C-06 |
| FR-10 | Strict request/user/TTL token restoration | `TokenVault` | `TokenVaultTest` + C-07/C-08 |
| FR-11 | Canary scenario execution | `CanaryService`, `CanaryScenarioCatalog`, `CanaryController` | `CanaryLabTest` + live E2E (8/8 PASS) |
| FR-12 | Isolated `ALLOW`/`MASK`/`BLOCK` policy replay | `CanaryService.replayScenario`, `withForcedAction` | `CanaryLabTest` + live E2E |
| FR-13 | Metadata-only audit persistence | `AuditService`, `AuditEventEntity`, `AuditHmacService` | `GatewayPipelineTest` + live SQL leak scan |
| FR-14 | Fixed-seed 1,000-case synthetic benchmark | `SyntheticBenchmarkGenerator`, `BenchmarkService`, `BenchmarkController` | `BenchmarkTest` + live persistence |
| FR-15 | Admin policy & restricted-term CRUD | `AdminPolicyController`, `PolicyService` | `AuthAndRbacTest` + live CRUD test |
| FR-16 | Metadata-only CSV exports | `AdminAuditController`, `BenchmarkController`, `AuditService.csvCell` | `GatewayPipelineTest`, `BenchmarkTest`, live E2E |

### Non-Functional Requirements (`NFR-01` – `NFR-10`)

- **NFR-01 Local-first / NFR-02 Zero mandatory paid services**: 100% offline-capable via local PostgreSQL 15 container + `MockLlmProvider`.
- **NFR-03 Resource restraint**: bounded JVM (`-Xmx384m -XX:+UseSerialGC`), Tomcat max 20 threads, Hikari max 5 connections, 8 KB prompt / 16 KB response caps, 256 MB Postgres container cap, sequential benchmark execution.
- **NFR-04 Security**: HttpOnly/SameSite=Lax session cookies, cookie-backed CSRF (never disabled), narrow same-origin Vite proxy, security headers (`nosniff`, `DENY`, `no-referrer`), redacted `toString()`, safe error envelopes.
- **NFR-05 Reliability**: Flyway `validate-on-migrate`, Hibernate `ddl-auto: validate`, deterministic mock provider, fail-closed outbound & fail-safe inbound handling.
- **NFR-06–NFR-10**: Layered modular packages, zero dead buttons/screens, zero hardcoded operational KPIs, measured median/P95 latency, fixed-seed reproducibility, and explicit documented limitations.
