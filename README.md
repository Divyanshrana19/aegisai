# AegisAI — Privacy and Governance Gateway for AI Applications

**AegisAI** (`v1.2.0`, UI brand: **Protectial**) is a single-tenant, modular-monolith privacy and policy enforcement layer between applications and AI providers.

- **Sole Active Backend:** `backend-fastapi/` — Python 3.14, FastAPI, Pydantic v2, SQLAlchemy 2.x, Alembic, PostgreSQL (`psycopg` v3), AES-256-GCM in-memory `TokenVault`, Argon2id DB-backed sessions, CSRF, RBAC, rate limiting, Gemini & OpenAI REST adapters + offline `MockLLM`, privacy-aware RAG (`.txt`/`.md`/`.pdf`), and governed tool-call validation.
- **Frontend:** `frontend/` — React 18, TypeScript, Vite 5, Tailwind CSS 3 (Overview, AI Workspace, Knowledge Base/RAG, Canary Lab, Audit Explorer, Policy Manager).

> **Honest Scope Notice:** Not zero-knowledge, not a certified DLP/CASB product, and context-gated detectors are not full ML NER. See [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md).

## Quick Start (Docker Compose)

```powershell
# Interactive persistent operator console (non-elevated)
.\start-aegisai.cmd

# Or directly
docker compose -f docker-compose.yml up -d --build
```

Open **http://localhost:5173** (API OpenAPI dev docs at **http://127.0.0.1:8000/docs**).

Provision local accounts via hidden Argon2id prompt (no hardcoded passwords):
```powershell
docker compose -f docker-compose.yml exec backend python -m app.auth.bootstrap --username secadmin --role SECURITY_ADMIN --display-name "Security Admin"
docker compose -f docker-compose.yml exec backend python -m app.auth.bootstrap --username employee --role EMPLOYEE --display-name "Workspace Employee"
```

## Canonical Documentation (`docs/`)
- [Architecture](docs/ARCHITECTURE.md) · [Security](docs/SECURITY.md) · [API](docs/API.md) · [Configuration](docs/CONFIGURATION.md)
- [Development](docs/DEVELOPMENT.md) · [Testing](docs/TESTING.md) · [Database](docs/DATABASE.md)
- [AI Providers](docs/AI_PROVIDERS.md) · [RAG](docs/RAG.md) · [Deployment](docs/DEPLOYMENT.md) · [Operations](docs/OPERATIONS.md)
- [Known Limitations](docs/KNOWN_LIMITATIONS.md) · [Implementation Log](docs/IMPLEMENTATION_LOG.md)

## Verified Quality Gates
```powershell
# Backend (backend-fastapi/.venv)
python -m ruff check app tests
python -m mypy app
python -m pytest -v
python -m pip_audit

# Frontend (frontend/)
npm run typecheck
npm test
npm run build
npm audit --omit=dev
```
