# 09 — Testing, Operations Runbook & Known Limitations

## Automated Verification Summary

- **Backend (`mvn -o -B test`, `-Xmx384m -XX:+UseSerialGC`)**: **36/36 PASS, 0 failures, 0 errors, 0 skipped**
  - `AuthAndRbacTest` (6): public CSRF/health, real `CookieCsrfTokenRepository` login/logout, 401/403 enforcement, BCrypt verification, zero password exposure, admin RBAC.
  - `ChecksumsAndDetectorsTest` (10): Verhoeff D5 single-digit & transposition mutations, Luhn, all 12 categories, card/Aadhaar boundary separation, sentence-ending email period fix, redacted `toString()`.
  - `NormalizationAndPolicyTest` (5): zero-width, homoglyphs, Unicode dashes, non-recursive Base64 whole-token span rule, overlap precedence (`BLOCK > MASK > ALLOW`), adjacent spans separate, forced replay override.
  - `TokenVaultTest` (4): unique 96-bit nonces, AAD binding, GCM tamper failure, cross-request/cross-user/category/forged rejection, TTL expiry & cleanup.
  - `GatewayPipelineTest` (7): clean allow, repeated-value token reuse & restore, zero-call block, injected sanitisation defect halted by `EgressGuard`, external-context response leaks, forged/expired token rejection, fail-closed policy error.
  - `CanaryLabTest` (2): C-01..C-08 through real pipeline + metadata-only persistence; isolated `ALLOW`/`MASK`/`BLOCK` policy replay.
  - `BenchmarkTest` (2): deterministic reproducibility, 4-config 1,000-case evaluation, formula-safe metadata-only CSV export.
- **Frontend (`npm.cmd run typecheck && npm.cmd run build`)**: 0 TypeScript errors, clean Vite production bundle (`dist/`).
- **Live PostgreSQL 15 + Vite Proxy Verification**: Flyway `V1`/`V2` migration from an empty DB (`30.09 MiB / 256 MiB` container RAM), Hibernate `ddl-auto: validate`, live login/CSRF/RBAC, `ALLOW`/`MASK`/`BLOCK` chat requests, 8/8 Canary runs persisted, Policy Replay, 1,000-case Benchmark persisted (`benchmark_runs` = 4 rows), restricted-term CRUD immediate enforcement, `/api/admin/audit` + `/export` + `/benchmark/export`, and SQL/CSV/log secret-leak scans (**0 hits**).

## Local Resource-Safe Runbook

### Prerequisites
- Portable tools (no global PATH/registry edits required): `C:\Users\divya\tools\{jdk-21,maven,node}`
- Docker Desktop (for `postgres:15-alpine`, capped at `256 MB` RAM)

### Environment Variables (`.env.example`)

| Variable | Default | Purpose |
|---|---|---|
| `AEGIS_DB_HOST` / `AEGIS_DB_PORT` | `localhost` / `5432` | PostgreSQL connection |
| `AEGIS_DB_NAME` / `AEGIS_DB_USER` / `AEGIS_DB_PASSWORD` | `aegisai` / `aegisai` / `aegisai_local_dev` | Local DB credentials |
| `AEGIS_SERVER_PORT` | `8080` | Backend HTTP port |
| `AEGIS_COOKIE_SECURE` | `false` | Set `true` behind HTTPS |
| `AEGIS_VAULT_KEY_B64` | *(empty → ephemeral CSPRNG)* | Optional Base64 256-bit AES-GCM key |
| `AEGIS_AUDIT_HMAC_KEY_B64` | *(empty → ephemeral CSPRNG)* | Optional Base64 256-bit HMAC-SHA-256 key (keep separate from vault key) |
| `AEGIS_SEED_DEMO_USERS` | `true` | Toggle startup BCrypt demo user seeding |
| `AEGIS_DEMO_EMPLOYEE_PASSWORD` | `Employee@Aegis2026!` | Local `employee` demo password |
| `AEGIS_DEMO_ADMIN_PASSWORD` | `Admin@Aegis2026!` | Local `secadmin` demo password |

### Clean Startup
```powershell
# 1. Start PostgreSQL (single container, 256 MB cap)
docker compose -f docker-compose.yml up -d

# 2. Build & start Spring Boot backend (bounded JVM heap)
$env:JAVA_HOME = 'C:\Users\divya\tools\jdk-21'
$env:MAVEN_OPTS = '-Xmx384m -XX:+UseSerialGC'
C:\Users\divya\tools\maven\bin\mvn.cmd -o -B -f backend\pom.xml -DskipTests package
C:\Users\divya\tools\jdk-21\bin\java.exe -Xmx384m -XX:+UseSerialGC -jar backend\target\aegisai-gateway-1.0.0-SNAPSHOT.jar

# 3. Start Vite frontend (port 5173, proxies /api -> :8080)
Set-Location frontend
$env:PATH = 'C:\Users\divya\tools\node;' + $env:PATH
C:\Users\divya\tools\node\npm.cmd run dev
```

### Clean Shutdown (reclaim RAM)
Stop the frontend & backend terminals with `Ctrl+C`, run `docker compose -f docker-compose.yml down`, and quit Docker Desktop if finished to release WSL2 memory.

### Troubleshooting
- **HTTP 403 on state-changing API calls**: always access via `http://localhost:5173/api/...` (never `http://localhost:8080` directly from browser code); confirm `XSRF-TOKEN` cookie and `X-XSRF-TOKEN` header match. Never disable CSRF.
- **PowerShell script execution disabled**: call `npm.cmd` and `mvn.cmd` directly instead of `.ps1` wrappers.
- **PostgreSQL `lower(bytea)` errors**: resolved in `AuditEventRepository.search` using empty-string sentinels (`''`) instead of `null`.

## Known Limitations Summary

1. No arbitrary free-text `PERSON`/NER detection (deliberately omitted to keep runtime small and claims honest).
2. Not zero-knowledge; plaintext briefly exists in JVM memory during inspection/tokenisation.
3. Enforces Protectial workspace traffic only — not independent external AI apps.
4. Verhoeff/Luhn/IFSC/UPI checks validate format/checksum/allowlist only, not live registry issuance.
5. Bounded normalisation only; no recursive Base64, cipher breaking, semantic paraphrase, or multimodal inspection.
6. Keyword-based restricted terms are not universal prompt-injection defence.
7. Entropy heuristic is not proof of a secret.
8. External-context leak simulation (`C-06` and 100 benchmark cases) uses a mock fixture, not real RAG.
9. Single-organisation scope; in-memory vault resets on backend restart.
10. Benchmark metrics cover the fixed synthetic dataset only, not real enterprise traffic.
