# AegisAI Implementation Log

The canonical implementation log is maintained at [`docs/IMPLEMENTATION_LOG.md`](docs/IMPLEMENTATION_LOG.md).

Summary: As of `2026-12-25` (`v1.2.0`), all legacy Java/Spring Boot code, documentation, and scripts have been removed. **FastAPI (`backend-fastapi/`)** is the sole active backend and **React/TypeScript (`frontend/`)** is the sole frontend, with Gemini/OpenAI/Mock providers, expanded modular detection (18 categories + ReDoS-guarded custom patterns), privacy-aware RAG (`.txt`/`.md`/`.pdf` via `pypdf 7.4.2`), governed allowlisted tools, strict production config validation, structured correlation logging, PostgreSQL 15 CI integration, `pip-audit` (`0` vulnerabilities), and `npm audit --omit=dev` (`0` vulnerabilities).
