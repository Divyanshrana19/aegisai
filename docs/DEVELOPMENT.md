# Local Development Guide

## Prerequisites
- Python `3.12`–`3.14` (project-local `.venv` under `backend-fastapi/.venv`)
- Node.js `22` LTS
- Docker Desktop (for local PostgreSQL 15 Alpine or full Compose stack)

## Option 1: Docker Compose (Recommended)
Run `start-aegisai.cmd` (Windows non-elevated operator wrapper) or:
```powershell
docker compose -f docker-compose.yml up -d --build
```
Provision local accounts (Argon2id, no hardcoded passwords):
```powershell
docker compose -f docker-compose.yml exec backend python -m app.auth.bootstrap --username secadmin --role SECURITY_ADMIN --display-name "Security Admin"
docker compose -f docker-compose.yml exec backend python -m app.auth.bootstrap --username employee --role EMPLOYEE --display-name "Workspace Employee"
```

## Option 2: Direct Local Dev (Hot Reload)
```powershell
# Backend
Set-Location backend-fastapi
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
$env:AEGIS_DATABASE_URL = 'sqlite:///./local_dev.db'
.\.venv\Scripts\python.exe -m alembic upgrade head
.\.venv\Scripts\python.exe -m app.auth.bootstrap --username secadmin --role SECURITY_ADMIN --display-name "Security Admin"
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --workers 1

# Frontend (new terminal; proxies /api and /health -> :8000)
Set-Location frontend
npm ci
npm run dev
```
Open `http://localhost:5173`.
