# Database Schema & Migrations

All schema changes are managed exclusively by Alembic (`backend-fastapi/alembic/versions/`).

## Revisions
1. `0001_initial_schema`: `users`, `sessions`, `policy_rules`, `restricted_terms`, `audit_events`, `canary_runs`, `benchmark_runs`.
2. `0002_rag_and_custom_patterns`: `custom_patterns`, `rag_documents`, `rag_chunks` (portable JSON embedding vector, cascade delete FK to `rag_documents`).

## Storage Prohibitions
- `TokenVault` is **never** persisted in the database.
- `audit_events` stores metadata + separate-key HMAC digest only (never raw prompts, PII, secrets, or decrypted mappings).
- `rag_chunks` stores **sanitized** text only (`BLOCK` chunks are quarantined before persistence/embedding).
- `sessions` stores SHA-256 hashes of opaque CSPRNG session & CSRF tokens only.

## Commands
```powershell
alembic upgrade head
alembic current
alembic downgrade -1   # test on disposable DB only
```
Scale-up note: the default `postgres:15-alpine` image does **not** ship `pgvector` (only `citext` and `pg_trgm`). Replacing `rag_chunks.embedding_json` with `pgvector` (`VECTOR(1536)`) requires switching to a `pgvector`-enabled PostgreSQL image when document volume exceeds single-node in-Python cosine scans.
