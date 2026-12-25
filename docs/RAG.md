# Privacy-Aware RAG

Implemented under `backend-fastapi/app/rag/` and exposed via `/api/rag/*` and the **Knowledge base** UI screen.

## Ingestion Pipeline
1. Validate extension (`.txt`, `.md`, `.markdown`, `.pdf`), size (`<= 2 MB`), UTF-8 (no null bytes for text/MD), and PDF magic bytes (`%PDF-`) + page cap (`50`) + extracted char cap (`100,000`) via `pypdf>=7.2.0` (`CVE-2026-150312` patched).
2. Split into bounded overlapping character chunks (`800` chars, `120` overlap, max `200` chunks/doc) with provenance (`char_start`, `char_end`, `source_name`).
3. Flag instruction-like prompt-injection phrases (`injection_suspected`).
4. Run `DetectionEngine` + `PolicyEngine` on **every chunk before embedding**:
   - `BLOCK` chunks are quarantined (never embedded or persisted). If all chunks are blocked, ingestion returns `400`.
   - `MASK` chunks are replaced with `[REDACTED_<CATEGORY>]` markers prior to embedding.
5. Generate embeddings via `EmbeddingProvider`:
   - `LOCAL_HASH` *(default offline)* — deterministic 128-dim L2-normalized token-hash lexical vector.
   - `GEMINI` / `OPENAI` — real REST embedding adapters (require external API key).
6. Store sanitized chunks & JSON embedding vectors in `rag_documents` / `rag_chunks` (portable PostgreSQL & SQLite; `pgvector` recommended when scaling beyond single-node prototypes).

## Retrieval & Access Controls
- Filters by caller role and ownership (`ORG` visible to all org users; `PRIVATE` visible only to owner/admin; `ADMIN_ONLY` restricted to `SECURITY_ADMIN`).
- Wraps retrieved text in `<untrusted_retrieved_context ...>` delimiters with injection flags and passes combined outbound context back through `EgressGuard` before any provider call.
- Deleting a document cascades cleanly to all associated chunks.
