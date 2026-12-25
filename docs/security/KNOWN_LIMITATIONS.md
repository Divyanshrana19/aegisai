# Known Limitations & Honest Scope Boundaries

1. **Unsupported entities:** Does **not** perform free-text `PERSON`/name, street address, medical-note, or arbitrary semantic PII detection (no NER/LLM sidecars).
2. **Validation semantics:** Verhoeff (`AADHAAR_LIKE`) and Luhn (`PAYMENT_CARD`) check format/checksum only — they do not prove issuance, active status, or ownership. JWT shape checks do not verify cryptographic signatures. High entropy (`len >= 20`, `H > 4.2`) is a heuristic, not proof of a secret.
3. **False negatives & bypasses:** Unseen obfuscations, multi-layer encodings (Base64 is intentionally non-recursive and capped at 4 KB), paraphrased secrets, or novel credential prefixes can bypass deterministic rules.
4. **False positives:** Benign high-entropy strings or checksum-colliding synthetic IDs can trigger heuristics; admin policies allow tuning without disabling core controls.
5. **Egress guard boundary:** `EgressGuard` verifies known protected originals from the current request and supported detector patterns only — it cannot prove absence of arbitrary unknown sensitive text.
6. **Host compromise & memory exposure:** Because the gateway holds the AES-256-GCM key and transiently decrypts spans in process memory, host compromise or memory dumps expose active requests (the system is **not** zero-knowledge).
7. **MockLLM & external-context fixture:** Default provider is deterministic offline `MockLLM`. `ExternalContextFixture` simulates a response-side leak only and is **not** real RAG or enterprise connector integration.
8. **PostgreSQL live container verification:** Verified live on `2026-12-25` via Docker Compose (`postgres:15-alpine`, fresh volume `aegisai_aegisai_fastapi_pgdata`, Alembic `0001_initial_schema` under `PostgresqlImpl` transactional DDL). Legacy Java Flyway volume `aegisai_aegisai_pgdata` remains preserved untouched.
9. **Frontend dependency audit:** `npm install` reported 8 transitive vulnerabilities in the retained Vite 5 / Recharts 2 / jsdom tree; blind `npm audit fix --force` was intentionally avoided to preserve Vite 5 stability.
10. **Rate limiting store:** Per-process in-memory rate-limit counters fit single-worker local runs (`--workers 1`) without Redis; horizontal scaling would require a shared store.
11. **Playwright E2E:** Browser E2E test automation via Playwright (`@playwright/test`) is documented as optional post-acceptance; the live UI check in this migration was verified interactively via the built-in browser subagent against live FastAPI + Vite servers (see `IMPLEMENTATION_LOG.md`).
