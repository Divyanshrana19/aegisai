# Known Limitations & Honest Status

## Detection & Privacy Boundaries
- **Not zero-knowledge:** Gateway RAM transiently holds prompts, keys, and decrypted token values during request processing.
- **Not full ML NER:** `PERSON_NAME_CONTEXT`, `PHYSICAL_ADDRESS_CONTEXT`, `DATE_OF_BIRTH`, and `MEDICAL_PHI_CONTEXT` are conservative context-gated heuristics (`NOT` transformer/spaCy NER). Unlabeled free-text names, addresses, or paraphrased disclosures can evade them.
- **Checksum/heuristic limits:** Verhoeff and Luhn validate format/checksums only; JWT shape checks do not verify cryptographic signatures; entropy (`len >= 20`, `H > 4.2`) is heuristic.
- **Non-recursive Base64:** Decodes single layer up to `4 KB`; nested/multi-layer encodings are intentionally not recursively unpacked.
- **Prompt injection:** Instruction-like phrase flagging and `<untrusted_retrieved_context>` tags mitigate risk but are **not** universal prompt-injection defense.

## Architecture & Infrastructure Limits
- **Single-tenant release (`1.2.0`):** Shared organisation policy catalog and `ORG` RAG scope (no tenant isolation).
- **Single-instance rate limiting:** In-memory counters (`limits`/`slowapi`) fit `--workers 1`; multi-instance horizontal scaling requires Redis.
- **RAG embeddings & vector search:** Default `LOCAL_HASH` is a deterministic offline lexical vector (not semantic neural embeddings). Cosine ranking runs in Python over portable JSON columns (`pgvector` recommended at larger scale).
- **Governed tools:** Validate & execute 2 safe read-only built-in tools only (`gateway_policy_summary`, `rag_metadata_lookup`). Arbitrary shell, Python, SQL, or external tool execution is intentionally excluded.
- **Live external AI providers:** `GEMINI` and `OPENAI` REST adapters are implemented and contract-tested via `httpx.MockTransport`, but **live paid API calls require external credentials and were not executed here**.
- **Playwright E2E:** `@playwright/test` (`1.66.1`) and Chromium are configured with `npm run test:e2e` (`frontend/e2e/aegisai.spec.ts`, no silent skip). Headless Chromium runs against local Docker / disposable CI stacks; headed execution requires a desktop session.
- **Frontend dev-only npm advisories:** `npm audit --omit=dev` reports **`0` vulnerabilities**; `npm audit` reports `8` transitive dev-only advisories (`3 moderate, 2 high, 3 critical` inside Vite 5 / Vitest 2 / `tinypool` / `jsdom`) requiring breaking major upgrades (`vitest@5.1.2`, etc.), intentionally not forced via `npm audit fix --force`.
- **Vector retrieval (`pgvector`):** `postgres:15-alpine` lacks `pgvector`; cosine similarity executes in Python over `embedding_json` (compatible embedding provider & dimension enforced).
