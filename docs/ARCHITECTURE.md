# System Architecture

AegisAI (UI brand: **Protectial**) is a single-tenant modular-monolith **Privacy and Governance Gateway for AI Applications**.

## Components
- **Frontend (`frontend/`):** React 18.3, TypeScript, Vite 5, Tailwind CSS 3, Recharts 2, Lucide icons. Six screens: **Overview**, **AI Workspace**, **Knowledge Base (RAG)**, **Canary Lab**, **Audit Explorer**, **Policy Manager** (plus split Login). Uses same-origin relative `/api/*` paths proxied via Vite (dev) or Nginx (Docker).
- **Backend (`backend-fastapi/`):** Sole active backend — Python 3.14, FastAPI, Pydantic v2, SQLAlchemy 2.x, Alembic, `psycopg` v3, `cryptography` (`AESGCM`), `pwdlib[argon2]`, `httpx`, `pypdf`.
  - `app/core/`: strict `local`/`test`/`production` settings validation, JSON structured logs with `X-Request-ID`, thread-safe in-process metrics collector, security headers, error sanitization, Argon2id/CSPRNG/HMAC helpers.
  - `app/auth/`: DB-backed hashed opaque sessions, login fixation rotation, idle/absolute timeouts, synchronizer CSRF, RBAC (`EMPLOYEE` vs `SECURITY_ADMIN`), explicit `app.auth.bootstrap` CLI.
  - `app/normalization/` + `app/detection/`: bounded homoglyph/zero-width/spacing/leetspeak/non-recursive 4 KB Base64 normalizer + modular structured recognizers (12 core) + 5 context-gated recognizers + ReDoS-guarded admin `custom_patterns`.
  - `app/policy/`: deterministic `BLOCK > MASK > ALLOW` overlap resolution, adjacent-span separation, DB-backed rules & restricted terms.
  - `app/tokenization/`: ephemeral in-memory AES-256-GCM `TokenVault` (`os.urandom(12)` nonce, AAD `request_id|user_id|token_id`, collision guard, 5-min TTL).
  - `app/provider/`: common `AiProvider` protocol + real **Gemini** (`generateContent` REST), real **OpenAI** (`chat/completions` REST), and deterministic offline **MockLLM** adapters behind `ProviderRegistry` (no silent fallback).
  - `app/rag/`: real `.txt`/`.md`/`.pdf` ingestion (`pypdf`, magic-byte & size/page bounds), chunking, pre-embedding policy sanitization (`BLOCK` chunks quarantined), portable JSON embeddings (`LOCAL_HASH`, `GEMINI`, `OPENAI`), cosine ranking, role-scoped visibility (`ORG`/`PRIVATE`/`ADMIN_ONLY`), `<untrusted_retrieved_context>` delimiting.
  - `app/tools/`: explicit allowlist `GovernedToolRegistry` (schema validation, sensitive argument/output scanning, role checks, zero shell/eval/dynamic SQL).
  - `app/gateway/`: 16-step fail-closed outbound / fail-safe inbound `GatewayOrchestrator` with per-stage timing telemetry.
  - `app/audit/`: metadata-only audit events, separate-key HMAC-SHA-256 digests, formula-safe CSV exports.
  - `app/canary/` & `app/benchmark/`: `C-01`–`C-08` live scenarios + isolated replay + 1,000-case synthetic ablation benchmark.
- **Database:** PostgreSQL 15 Alpine (`psycopg` v3) managed by Alembic (`0001_initial_schema`, `0002_rag_and_custom_patterns`).

```mermaid
flowchart LR
    UI["React 18 + Vite/Nginx UI"] -->|"/api + X-XSRF-TOKEN"| API["FastAPI Gateway (backend-fastapi)"]
    API --> AUTH["Argon2id + DB Sessions + RBAC + Rate Limit"]
    API --> RAG["Privacy-Aware RAG (TXT/MD/PDF + Policy Scan)"]
    API --> ORCH["16-Step GatewayOrchestrator"]
    ORCH --> DET["Normalization + Modular Detection (18 categories)"]
    DET --> POL["PolicyEngine (BLOCK > MASK > ALLOW)"]
    POL -->|"BLOCK (0 calls)"| AUD["Metadata-Only Audit + Metrics"]
    POL -->|"MASK"| VAULT["In-Memory AES-256-GCM TokenVault"]
    VAULT --> EG["EgressGuard (exact JSON + RAG context)"]
    EG --> REG["ProviderRegistry (No Silent Fallback)"]
    REG --> GEM["Gemini REST"]
    REG --> OAI["OpenAI REST"]
    REG --> MOCK["MockLLM (Offline)"]
    GEM & OAI & MOCK --> TOOLS["GovernedToolRegistry (Allowlist Only)"]
    TOOLS --> RG["ResponseGuard (Scan BEFORE Restore)"]
    RG --> VAULT
    RG --> AUD
    API --> PG[("PostgreSQL 15 + Alembic")]
```

## Single-Tenant Scope & Future Multi-Tenancy
Release `1.2.0` is **single-tenant** (`users` share one organisation policy catalog and `ORG`-scoped RAG documents). Future multi-tenancy would require `tenant_id` foreign keys across all tables, row-level scoping in queries, per-tenant AES-GCM/HMAC keys, and tenant-isolated rate-limit and audit partitions.
