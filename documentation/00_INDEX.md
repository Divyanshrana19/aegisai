# Protectial Documentation Index

Complete end-to-end engineering, security, evaluation, and operations documentation for **Protectial — Indian-Context AI Privacy Gateway with Canary Leakage Verification** (`v1.1`).

## Reading Paths

- **New engineer / reviewer**: start at [`01_SYSTEM_OVERVIEW.md`](01_SYSTEM_OVERVIEW.md) → [`02_ARCHITECTURE.md`](02_ARCHITECTURE.md) → [`03_BACKEND_REFERENCE.md`](03_BACKEND_REFERENCE.md) → [`07_FRONTEND_REFERENCE.md`](07_FRONTEND_REFERENCE.md).
- **Security auditor / examiner**: focus on [`04_DETECTION_NORMALIZATION_POLICY.md`](04_DETECTION_NORMALIZATION_POLICY.md) → [`05_SECURITY_CRYPTO_AND_AUDIT.md`](05_SECURITY_CRYPTO_AND_AUDIT.md) → [`08_CANARY_LAB_AND_BENCHMARK.md`](08_CANARY_LAB_AND_BENCHMARK.md).
- **Operator / live demonstrator**: read [`09_TESTING_OPERATIONS_AND_RUNBOOK.md`](09_TESTING_OPERATIONS_AND_RUNBOOK.md) → [`10_DEMO_AND_VIVA_GUIDE.md`](10_DEMO_AND_VIVA_GUIDE.md).

## Document Catalogue

| File | Scope |
|---|---|
| [`00_INDEX.md`](00_INDEX.md) | Master index, reading paths, and recursive repository map |
| [`01_SYSTEM_OVERVIEW.md`](01_SYSTEM_OVERVIEW.md) | Purpose, brand identity, scope boundaries, FR-01..FR-16 and NFR-01..NFR-10 traceability |
| [`02_ARCHITECTURE.md`](02_ARCHITECTURE.md) | Modular monolith design, runtime topology, Mermaid diagrams, 15-step request lifecycle, failure semantics |
| [`03_BACKEND_REFERENCE.md`](03_BACKEND_REFERENCE.md) | Exhaustive package-by-package and class-by-class backend reference (all 13 packages, 60 Java files) |
| [`04_DETECTION_NORMALIZATION_POLICY.md`](04_DETECTION_NORMALIZATION_POLICY.md) | Normalisation maps, Base64 whole-token span rule, 12 detectors, Verhoeff/Luhn/entropy, policy precedence |
| [`05_SECURITY_CRYPTO_AND_AUDIT.md`](05_SECURITY_CRYPTO_AND_AUDIT.md) | AES-256-GCM vault, egress/response guards, session auth & CSRF, RBAC, HMAC-SHA-256 audit, threat model |
| [`06_DATA_MODEL_AND_API.md`](06_DATA_MODEL_AND_API.md) | PostgreSQL 15 ER diagram, Flyway migrations V1/V2, complete REST API contract and error schema |
| [`07_FRONTEND_REFERENCE.md`](07_FRONTEND_REFERENCE.md) | Component hierarchy, design tokens, corporate PT emblem, API client, CSRF handling, all five screens |
| [`08_CANARY_LAB_AND_BENCHMARK.md`](08_CANARY_LAB_AND_BENCHMARK.md) | Scenarios C-01..C-08, policy replay, 1,000-case benchmark design, exact measured results and caveats |
| [`09_TESTING_OPERATIONS_AND_RUNBOOK.md`](09_TESTING_OPERATIONS_AND_RUNBOOK.md) | Test inventory, clean local startup, bounded-RAM runtime config, env vars, shutdown, troubleshooting |
| [`10_DEMO_AND_VIVA_GUIDE.md`](10_DEMO_AND_VIVA_GUIDE.md) | 9-step offline demonstration script, viva Q&A, offline fallback protocol, v1 acceptance checklist |

## Recursive Repository Map

```text
aegisai/                                 (project root folder; product name: Protectial)
├── .env.example                         Local environment configuration template (no real secrets)
├── .gitignore                           Excludes .env, keys, target/, node_modules/, dist/, logs
├── docker-compose.yml                   Single PostgreSQL 15 Alpine container (mem_limit: 256m, restart: "no")
├── README.md                            Quick-start guide and overview
├── IMPLEMENTATION_LOG.md                Sequential phase-by-phase build & verification record
├── scripts/
│   └── env.ps1                          Session-only portable JDK 21 / Maven / Node PATH activation
├── documentation/                       This complete end-to-end documentation suite (00..10)
├── backend/
│   ├── pom.xml                          Spring Boot 3.2.4, Java 21, Flyway, PostgreSQL, Security, Surefire RAM cap
│   └── src/
│       ├── main/
│       │   ├── resources/
│       │   │   ├── application.yml      Bounded Tomcat/Hikari, cookies, limits, defaults
│       │   │   └── db/migration/
│       │   │       ├── V1__init_schema.sql
│       │   │       └── V2__seed_policies_and_terms.sql
│       │   └── java/com/aegisai/gateway/
│       │       ├── AegisAiApplication.java
│       │       ├── admin/               AdminPolicyController, AdminAuditController
│       │       ├── audit/               AuditEventEntity, AuditEventRepository, AuditHmacService, AuditService
│       │       ├── auth/                AegisUserDetails, AegisUserDetailsService, AuthController, DemoUserInitializer, Role, SecurityConfig, UserEntity, UserRepository
│       │       ├── benchmark/           BenchmarkController, BenchmarkRunEntity, BenchmarkRunRepository, BenchmarkService, SyntheticBenchmarkGenerator
│       │       ├── canary/              CanaryController, CanaryRunEntity, CanaryRunRepository, CanaryScenarioCatalog, CanaryService
│       │       ├── common/              EntityCategory, GlobalExceptionHandler, HealthController, PolicyAction
│       │       ├── detection/           Checksums, Detection, DetectionConfig, DetectionEngine, DetectionResult, PatternDetectors, RestrictedTermRule
│       │       ├── normalization/       NormalizationConfig, NormalizedText, TextNormalizer
│       │       ├── policy/              PolicyDecision, PolicyEngine, PolicyEvaluationResult, PolicyRuleEntity, PolicyRuleRepository, PolicyRuleSnapshot, PolicyService, RestrictedTermEntity, RestrictedTermRepository, TermMatchMode
│       │       ├── provider/            AiProvider, ExternalContextFixture, FixtureMode, MockLlmProvider, ProviderRequest, ProviderResponse
│       │       ├── security/            EgressGuard, ResponseGuard
│       │       ├── tokenization/        TokenVault
│       │       └── workspace/           GatewayOrchestrator, WorkspaceController
│       └── test/java/com/aegisai/gateway/
│           ├── auth/AuthAndRbacTest.java
│           ├── benchmark/BenchmarkTest.java
│           ├── canary/CanaryLabTest.java
│           ├── detection/ChecksumsAndDetectorsTest.java
│           ├── detection/NormalizationAndPolicyTest.java
│           ├── tokenization/TokenVaultTest.java
│           └── workspace/GatewayPipelineTest.java
└── frontend/
    ├── index.html                       App entry HTML, Inter + JetBrains Mono, Protectial title
    ├── package.json                     protectial-frontend (React 18, Vite 5, Tailwind 3, Recharts 2, Lucide)
    ├── postcss.config.js
    ├── tailwind.config.js               Graphite neutral ramp, 3 text roles, single cobalt accent
    ├── tsconfig.json                    Strict TypeScript config
    ├── vite.config.ts                   Same-origin /api proxy -> http://localhost:8080
    ├── public/
    │   └── favicon.svg                  Protectial PT corporate emblem favicon
    └── src/
        ├── main.tsx                     React root bootstrap
        ├── index.css                    Design tokens, hairline surfaces, button/field/tag utilities, focus rings
        ├── App.tsx                      Auth gate, 248px sidebar shell, role-restricted navigation
        ├── api/
        │   ├── types.ts                 Full TypeScript API contract interfaces
        │   └── client.ts                Same-origin fetch wrapper with Cookie CSRF bootstrap & retry-once on 403
        ├── components/
        │   ├── ProtectialLogo.tsx       Architectural chamfered shield crest + geometric PT monogram
        │   └── StatusBadge.tsx          Semantic dot-and-label status indicator
        └── pages/
            ├── LoginPage.tsx            Split graphite corporate sign-in screen
            ├── OverviewPage.tsx         KPIs, category bar chart, activity feed, benchmark comparison
            ├── WorkspacePage.tsx        Prompt input, outbound JSON verification, response & decision table
            ├── CanaryLabPage.tsx        Scenarios C-01..C-08, 6-stage inspector, isolated ALLOW/MASK/BLOCK replay
            ├── AuditExplorerPage.tsx    Search/filter metadata table, expandable detail view, CSV export
            └── PolicyManagerPage.tsx    Entity-category policy editor and restricted term CRUD
```
