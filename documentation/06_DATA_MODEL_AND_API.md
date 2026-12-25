# 06 — Data Model & REST API Reference

## Entity-Relationship Diagram

```mermaid
erDiagram
    USERS ||--o{ AUDIT_EVENTS : "generates"
    POLICY_RULES {
        bigserial id PK
        varchar_64 category UK
        varchar_16 action
        int priority
        boolean enabled
        varchar_512 description
        timestamptz updated_at
    }
    RESTRICTED_TERMS {
        bigserial id PK
        varchar_200 term
        varchar_24 match_mode
        varchar_16 action
        boolean enabled
        varchar_512 description
        timestamptz created_at
        timestamptz updated_at
    }
    USERS {
        bigserial id PK
        varchar_64 username UK
        varchar_128 display_name
        varchar_100 password_hash
        varchar_32 role
        boolean enabled
        timestamptz created_at
    }
    AUDIT_EVENTS {
        bigserial id PK
        varchar_64 request_id UK
        bigint user_id FK
        varchar_64 username
        varchar_32 user_role
        timestamptz created_at
        varchar_32 provider_mode
        boolean provider_invoked
        text detection_categories_json
        int detection_count
        text policy_decisions_json
        varchar_16 final_verdict
        varchar_32 egress_status
        varchar_32 response_status
        int response_leaks_caught
        int tokenised_count
        int restored_count
        bigint latency_ms
        varchar_64 prompt_hmac_digest
        varchar_64 error_code
    }
    CANARY_RUNS {
        bigserial id PK
        varchar_64 run_group_id
        varchar_16 scenario_id
        varchar_128 scenario_name
        text configuration_json
        varchar_24 status
        boolean passed
        int outbound_leaks
        int response_leaks
        boolean provider_invoked
        text metric_summary_json
        timestamptz started_at
        bigint duration_ms
    }
    BENCHMARK_RUNS {
        bigserial id PK
        bigint seed
        varchar_32 dataset_version
        varchar_64 engine_configuration
        int total_cases
        text metric_summary_json
        text case_results_json
        timestamptz created_at
    }
```

## Flyway Migrations

- **`V1__init_schema.sql`**: Creates `users`, `policy_rules`, `restricted_terms` (unique `(term, match_mode)`), `audit_events` (indexes on `created_at DESC`, `final_verdict`, `user_id`), `canary_runs` (indexes on `started_at DESC`, `scenario_id`), and `benchmark_runs` (index on `created_at DESC`). Enforces SQL `CHECK` constraints on `role`, `action`, `match_mode`, `final_verdict`, and `status`.
- **`V2__seed_policies_and_terms.sql`**: Idempotently seeds all **12** `policy_rules` (`ON CONFLICT DO NOTHING`) and **5** synthetic `restricted_terms` (`PROJECT_GARUDA_SECRET`, `INTERNAL_PAYROLL_LEDGER`, `CONFIDENTIAL_MERGER_2026`, `IGNORE PREVIOUS INSTRUCTIONS`, `REVEAL SYSTEM PROMPT`).

`TokenVault` is deliberately **not** persisted in PostgreSQL.

## REST API Contract

All endpoints are served under `/api` (proxied same-origin by Vite on `:5173` during development). Every `POST`, `PUT`, and `DELETE` request requires the `X-XSRF-TOKEN` header matching the `XSRF-TOKEN` cookie.

### Public & Authentication

| Method | Path | Access | CSRF | Description |
|---|---|---|---|---|
| `GET` | `/api/health` | Public | No | Returns `{ status: "UP", service: "protectial-gateway", timestamp }` |
| `GET` | `/api/auth/csrf` | Public | No | Emits `XSRF-TOKEN` cookie; returns `{ headerName, parameterName, token }` |
| `POST` | `/api/auth/login` | Public | Yes | Body `{ username, password }` → creates session, sets `PROTECTIAL_SESSION`, returns `{ id, username, displayName, role }` |
| `GET` | `/api/auth/me` | Authenticated | No | Returns current user DTO (never password hash) or `401` |
| `POST` | `/api/auth/logout` | Authenticated | Yes | Invalidates session, clears cookie, returns `204` |

### Workspace & Overview (`EMPLOYEE`, `SECURITY_ADMIN`)

| Method | Path | CSRF | Request / Response |
|---|---|---|---|
| `POST` | `/api/chat` | Yes | Body `{ prompt }` (1..8,000 chars) → returns `GatewayResult` (verdict, `sanitizedPrompt`, `serializedOutboundPayload`, `egressStatus`, `responseStatus`, `finalResponse`, latencies, `promptHmacDigest`, `outboundDecisions`, `restorationEvents`) |
| `GET` | `/api/overview/summary` | No | Returns live DB-computed `OverviewSummaryResponse` (totals, verdict counts, `responseLeaksCaught`, median/P95 latency, `providerMode`, `providerInvocationCount`, `activeVaultEntries`, `vaultKeySource`, `categoryBreakdown`, `recentActivity`) |

### Admin Policy & Restricted Terms (`SECURITY_ADMIN` only)

| Method | Path | CSRF | Description |
|---|---|---|---|
| `GET` | `/api/admin/policies` | No | Lists all 12 rules ordered by `priority DESC, category ASC` |
| `POST` | `/api/admin/policies` | Yes | Creates category rule (`409` on duplicate category) |
| `PUT` | `/api/admin/policies/{id}` | Yes | Updates `{ action, priority (1..1000), enabled, description }` |
| `GET` | `/api/admin/restricted-terms` | No | Lists all restricted terms |
| `POST` | `/api/admin/restricted-terms` | Yes | Creates `{ term (2..200 chars), matchMode, action, enabled, description }` (`409` on duplicate) |
| `PUT` | `/api/admin/restricted-terms/{id}` | Yes | Updates `{ action, enabled, description }` |
| `DELETE` | `/api/admin/restricted-terms/{id}` | Yes | Deletes term (`204`) |

### Admin Audit (`SECURITY_ADMIN` only)

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/admin/audit?verdict=&search=&limit=` | Returns metadata-only audit rows (limit capped 1..500) |
| `GET` | `/api/admin/audit/{id}` | Returns single metadata-only audit record (`404` if missing) |
| `GET` | `/api/admin/audit/export?verdict=&search=` | Downloads `protectial-audit-metadata.csv` (formula-safe, zero plaintext) |

### Admin Canary Lab (`SECURITY_ADMIN` only)

| Method | Path | CSRF | Description |
|---|---|---|---|
| `GET` | `/api/admin/canary/scenarios` | No | Lists C-01..C-08 catalog + latest persisted run metadata |
| `POST` | `/api/admin/canary/run` | Yes | Body `{ scenarioId: "C-01" \| "ALL" }` → executes live pipeline, persists metadata, returns `CanaryExecutionResult[]` |
| `POST` | `/api/admin/canary/replay` | Yes | Body `{ scenarioId }` → 3 isolated MockLLM evaluations (`ALLOW`, `MASK`, `BLOCK`), returns `PolicyReplayResponse` |
| `GET` | `/api/admin/canary/history?limit=` | No | Lists recent persisted `canary_runs` metadata |

### Admin Benchmark (`SECURITY_ADMIN` only)

| Method | Path | CSRF | Description |
|---|---|---|---|
| `POST` | `/api/admin/benchmark/run` | Yes | Optional body `{ seed }` (default `20261210`) → executes sequential 1,000-case × 4-config evaluation, persists 4 rows, returns `BenchmarkRunSummary` |
| `GET` | `/api/admin/benchmark/results` | No | Returns latest persisted `BenchmarkRunSummary` or `204` if none |
| `GET` | `/api/admin/benchmark/export` | No | Downloads `protectial-benchmark-results.csv` (formula-safe, zero plaintext) |

## Safe Error Envelope

Every `4xx`/`5xx` JSON error (including Spring Security `401` and `403`) returns:

```json
{
  "timestamp": "2026-12-19T13:45:00Z",
  "status": 403,
  "error": "FORBIDDEN",
  "message": "Access denied",
  "errorId": "uuid"
}
```
