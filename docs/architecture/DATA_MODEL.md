# Data Model

All schema changes are managed exclusively by Alembic (`backend-fastapi/alembic/versions/0001_initial_schema.py`). Primary keys use `BigInteger` (`BIGSERIAL` on PostgreSQL) with SQLite `Integer` variant for portable offline unit testing.

## Tables

| Table | Purpose | Key Constraints & Indexes |
|---|---|---|
| `users` | Local accounts (`EMPLOYEE`, `SECURITY_ADMIN`) | `username` UNIQUE; `password_hash` (Argon2id); `CHECK role IN ('EMPLOYEE','SECURITY_ADMIN')`; `created_at`, `updated_at` |
| `sessions` | Server-side opaque session records | `token_hash` UNIQUE (SHA-256); `csrf_token_hash` (SHA-256); `user_id` FK (`ON DELETE CASCADE`); `expires_at`, `last_seen_at`, `revoked_at`; indexes on `user_id`, `expires_at` |
| `policy_rules` | 12 configurable entity-category rules | `category` UNIQUE; `CHECK action IN ('ALLOW','MASK','BLOCK')`; `priority`, `enabled`, `description`, `updated_at` |
| `restricted_terms` | Admin exact/phrase/keyword rules | `UNIQUE (term, match_mode)`; `CHECK match_mode`, `CHECK action`; `created_at`, `updated_at` |
| `audit_events` | Strictly metadata-only gateway logs | `request_id` UNIQUE; `user_id` FK; `CHECK final_verdict IN ('ALLOW','MASK','BLOCK','ERROR')`; category counts JSON, decision metadata JSON, `prompt_hmac_digest`, `latency_ms`; indexes on `created_at`, `verdict`, `user_id` |
| `canary_runs` | Computed Canary Lab executions | `CHECK status IN ('PASS','FAIL','ERROR')`; `run_group_id`, `scenario_id`, `passed`, `outbound_leaks`, `response_leaks`, `provider_invoked`, JSON summaries; indexes on `started_at`, `scenario_id` |
| `benchmark_runs` | Fixed-seed 1,000-case evaluation runs | `seed`, `dataset_version`, `engine_configuration`, `total_cases`, `metric_summary_json`, `case_results_json`; index on `created_at` |

## Explicit Storage Prohibitions
The `TokenVault` is **never** persisted. No table stores raw prompts, original sensitive values, decrypted token mappings, full provider responses containing protected values, plaintext passwords, provider credentials, or raw canary plaintexts in audit rows.
