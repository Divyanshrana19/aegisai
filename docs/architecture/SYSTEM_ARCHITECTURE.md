# System Architecture

AegisAI / Protectial is a single-organisation, modular-monolith AI privacy gateway with:
1. **Frontend:** React 18.3 + TypeScript + Vite 5 + Tailwind CSS 3 (5 screens + split login) communicating strictly via relative `/api/*` paths through the Vite dev proxy (`http://localhost:8000`).
2. **Active Backend (`backend-fastapi/`):** Python 3.14.6 + FastAPI (`app/main.py`) with modular packages:
   - `app/core/`: typed Pydantic Settings, enums, safe logging, central exception handlers, Argon2id/CSPRNG/HMAC helpers, security headers.
   - `app/db/`: SQLAlchemy 2.x models, Alembic migrations (`0001_initial_schema.py`), non-credential policy/term seeds.
   - `app/auth/`: DB-backed opaque sessions, CSRF verification, RBAC dependencies, explicit `python -m app.auth.bootstrap` CLI.
   - `app/normalization/`: bounded Unicode homoglyph, zero-width stripping, spacing/dash collapse, secondary leetspeak view, non-recursive Base64 candidate extraction (12-char min, 4 KB max decoded).
   - `app/detection/`: 12 deterministic detectors (Verhoeff D5, Luhn, Shannon entropy heuristic, JWT header validation, PEM blocks, API credential patterns, restricted terms) with redacted `repr`/`str`.
   - `app/policy/`: `BLOCK > MASK > ALLOW` overlap resolution, adjacent-span separation, `forced_override_action` for isolated policy replay.
   - `app/tokenization/`: ephemeral in-memory AES-256-GCM `TokenVault` (`os.urandom(12)` nonce, AAD `request_id|user_id|token_id`, 5-min TTL).
   - `app/provider/`: deterministic offline `MockLlmProvider` (with invocation counter) + synthetic `ExternalContextFixture` (not real RAG).
   - `app/security/`: exact-JSON `EgressGuard` (exempting only current-request issued placeholders) and scan-before-restore `ResponseGuard`.
   - `app/audit/`: metadata-only PostgreSQL/SQLite persistence, separate-key HMAC-SHA-256 digest, formula-safe CSV export.
   - `app/gateway/`: 15-step fail-closed outbound / fail-safe inbound `GatewayOrchestrator`.
   - `app/canary/`: `C-01`–`C-08` catalog + live pipeline execution + isolated `ALLOW`/`MASK`/`BLOCK` replay.
   - `app/benchmark/`: fixed-seed 1,000-case synthetic dataset + sequential 4-configuration evaluator + CSV export.
   - `app/api/`: typed `CamelModel` FastAPI routers + health probes (`/health/live`, `/health/ready`, `/api/health`).
3. **Database:** PostgreSQL (`psycopg` v3, target via `docker-compose.yml` with 256 MB cap) and portable Alembic migrations (`users`, `sessions`, `policy_rules`, `restricted_terms`, `audit_events`, `canary_runs`, `benchmark_runs`). The `TokenVault` is **never** a database table.

```mermaid
flowchart LR
    UI["React 18 + Vite 5 UI (5 Screens)"] -->|"Same-origin /api + X-XSRF-TOKEN"| API["FastAPI Gateway (app/main.py)"]
    API --> AUTH["Argon2id + DB Sessions + RBAC + Rate Limit"]
    API --> ORCH["GatewayOrchestrator (15-step pipeline)"]
    ORCH --> NORM["TextNormalizer + Offset Map"]
    NORM --> DET["12 Deterministic Detectors"]
    DET --> POL["PolicyEngine (BLOCK > MASK > ALLOW)"]
    POL -->|"BLOCK (0 calls)"| AUD["Metadata-Only Audit + HMAC-SHA-256"]
    POL -->|"MASK"| VAULT["In-Memory AES-256-GCM TokenVault"]
    VAULT --> EG["EgressGuard (exact JSON check)"]
    EG --> MOCK["MockLLM + ExternalContextFixture"]
    MOCK --> RG["ResponseGuard (scan BEFORE restore)"]
    RG --> VAULT
    RG --> AUD
    API --> DB[("PostgreSQL / Alembic (No PII or Vault Data)")]
```

> **Legacy note:** Untouched legacy Java 21 / Spring Boot code remains in `backend/` strictly pending owner approval to archive or remove. It is **not** run or presented as an active backend.
