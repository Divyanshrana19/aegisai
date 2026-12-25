# AegisAI / Protectial — Indian-Context AI Privacy Gateway

**AegisAI** (UI brand: **Protectial**, `v1.1`) is a single-organisation, local-first application-layer AI privacy gateway built as a modular monolith with **Python 3.14 / FastAPI + Pydantic v2 + SQLAlchemy 2.x + Alembic**, **PostgreSQL (`psycopg` v3)**, **React 18 / TypeScript / Vite 5 / Tailwind CSS 3**, and a deterministic offline **MockLLM** provider.

> **Honest Scope Notice:** This prototype is **not** zero-knowledge, **not** a certified DLP/CASB product, and does **not** perform free-text `PERSON`/NER detection, real RAG, universal prompt-injection defence, or interception of independent AI apps. See [KNOWN_LIMITATIONS.md](docs/security/KNOWN_LIMITATIONS.md).

## Single Active Backend
- **Active backend:** `backend-fastapi/` (`app/main.py`, `pyproject.toml`)
- **Frontend:** `frontend/` (proxies `/api` and `/health` same-origin to `http://127.0.0.1:8000`)
- **Legacy backend:** Untouched Java 21 / Spring Boot code remains in `backend/` strictly pending owner approval to archive or remove; it is **not** run or presented as an active backend.

## Quick Start (Offline, Bounded RAM)

```powershell
# 1. Database (Option A: PostgreSQL via Docker Compose after approval)
docker compose -f docker-compose.yml up -d
#    OR Option B (offline SQLite fallback when Docker is stopped):
$env:AEGIS_DATABASE_URL = 'sqlite:///./local_dev.db'

# 2. Migrate schema & provision local accounts (Argon2id, no default passwords)
Set-Location backend-fastapi
.\.venv\Scripts\python.exe -m alembic upgrade head
.\.venv\Scripts\python.exe -m app.auth.bootstrap --username secadmin --role SECURITY_ADMIN --display-name "Security Admin"
.\.venv\Scripts\python.exe -m app.auth.bootstrap --username employee --role EMPLOYEE --display-name "Workspace Employee"

# 3. Start FastAPI backend (single worker)
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --workers 1

# 4. Start Vite frontend (new terminal; proxies /api -> :8000)
Set-Location frontend
$env:PATH = 'C:\Users\divya\tools\node;' + $env:PATH
C:\Users\divya\tools\node\npm.cmd run dev
```

Open **http://localhost:5173**.

## Verified Quality Gates

```powershell
# Backend (from backend-fastapi/)
.\.venv\Scripts\python.exe -m ruff check app tests
.\.venv\Scripts\python.exe -m mypy app
.\.venv\Scripts\python.exe -m pytest -v

# Frontend (from frontend/)
C:\Users\divya\tools\node\npm.cmd run typecheck
C:\Users\divya\tools\node\npm.cmd test
C:\Users\divya\tools\node\npm.cmd run build
```

## Documentation Suite
- Engineering: [Audit](docs/engineering/INITIAL_REPOSITORY_AUDIT.md) · [Tech Stack](docs/engineering/TECH_STACK_VERIFICATION.md) · [ADRs](docs/engineering/ARCHITECTURE_DECISIONS.md) · [Implementation Log](docs/engineering/IMPLEMENTATION_LOG.md)
- Architecture: [System](docs/architecture/SYSTEM_ARCHITECTURE.md) · [Lifecycle](docs/architecture/REQUEST_LIFECYCLE.md) · [Data Model](docs/architecture/DATA_MODEL.md) · [API Contract](docs/architecture/API_CONTRACT.md)
- Security: [Security Model](docs/security/SECURITY_MODEL.md) · [Known Limitations](docs/security/KNOWN_LIMITATIONS.md)
- Testing: [Strategy](docs/testing/TEST_STRATEGY.md) · [Canary Scenarios](docs/testing/CANARY_SCENARIOS.md) · [Benchmark](docs/testing/BENCHMARK_METHODOLOGY.md)
- Demo: [Demonstration Guide](docs/demo/DEMONSTRATION_GUIDE.md) · [Viva Reference](docs/demo/VIVA_REFERENCE.md)
