# Configuration Reference

All settings use the `AEGIS_` environment prefix (template in root `.env.example`; never commit `.env`).

| Variable | Default | Production Requirement |
|---|---|---|
| `AEGIS_ENVIRONMENT` | `local` | `production` |
| `AEGIS_DEBUG` | `false` | Must be `false` |
| `AEGIS_DATABASE_URL` | `""` (built from `DB_*`) | Must start with `postgresql+psycopg://` |
| `AEGIS_DB_PASSWORD` | `""` | Strong non-default password |
| `AEGIS_VAULT_KEY_B64` | `""` (ephemeral in dev) | Mandatory base64 32-byte key (distinct from HMAC key) |
| `AEGIS_AUDIT_HMAC_KEY_B64` | `""` (ephemeral in dev) | Mandatory base64 32-byte key (distinct from vault key) |
| `AEGIS_VAULT_TTL_SECONDS` | `300` | `1..3600` |
| `AEGIS_COOKIE_SECURE` | `false` | Must be `true` (HTTPS required) |
| `AEGIS_ALLOWED_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173` | Explicit `https://` origins only (no `*`) |
| `AEGIS_RATE_LIMIT_ENABLED` | `true` | Must be `true` |
| `AEGIS_DEFAULT_PROVIDER` | `MOCK_LLM` | `MOCK_LLM`, `GEMINI`, or `OPENAI` |
| `AEGIS_FALLBACK_PROVIDER` | `""` (no silent fallback) | Optional explicit fallback only |
| `AEGIS_PROVIDER_TIMEOUT_SECONDS` | `30.0` | `1..120` |
| `AEGIS_GEMINI_ENABLED` / `API_KEY` / `MODEL` | `false` / `""` / `gemini-2.0-flash` | Key required if enabled |
| `AEGIS_OPENAI_ENABLED` / `API_KEY` / `MODEL` | `false` / `""` / `gpt-4o-mini` | Key required if enabled |
| `AEGIS_EMBEDDING_PROVIDER` | `LOCAL_HASH` | `LOCAL_HASH`, `GEMINI`, or `OPENAI` |
| `AEGIS_RAG_MAX_FILE_BYTES` | `2097152` (2 MB) | `<= 5 MB` |
| `AEGIS_RAG_MAX_PDF_PAGES` | `50` | `<= 200` |
| `AEGIS_RAG_CHUNK_SIZE` / `OVERLAP` | `800` / `120` | `overlap < size` |
