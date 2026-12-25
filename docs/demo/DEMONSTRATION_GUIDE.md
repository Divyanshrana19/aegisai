# Demonstration Guide (Offline Local Runtime)

## Option A — PostgreSQL (Target Production-Like Mode, Requires Docker Approval)
1. Start PostgreSQL 15 Alpine: `docker compose -f docker-compose.yml up -d`
2. Configure `.env` in `backend-fastapi/` with `AEGIS_DATABASE_URL=postgresql+psycopg://aegisai:<password>@localhost:5432/aegisai` (never commit `.env`).
3. Run Alembic migrations:
   ```powershell
   Set-Location backend-fastapi
   .\.venv\Scripts\python.exe -m alembic upgrade head
   ```

## Option B — Offline SQLite Fallback (When Docker Desktop Is Stopped)
```powershell
Set-Location backend-fastapi
$env:AEGIS_DATABASE_URL = 'sqlite:///./local_dev.db'
.\.venv\Scripts\python.exe -m alembic upgrade head
```

## Provision Local Accounts (Argon2id, No Default Passwords)
```powershell
.\.venv\Scripts\python.exe -m app.auth.bootstrap --username secadmin --role SECURITY_ADMIN --display-name "Security Admin"
.\.venv\Scripts\python.exe -m app.auth.bootstrap --username employee --role EMPLOYEE --display-name "Workspace Employee"
```

## Start Backend & Frontend
```powershell
# Terminal 1 (FastAPI, port 8000, single worker for bounded laptop RAM)
Set-Location backend-fastapi
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --workers 1

# Terminal 2 (Vite dev server, port 5173; proxies /api and /health -> :8000)
Set-Location frontend
$env:PATH = 'C:\Users\divya\tools\node;' + $env:PATH
C:\Users\divya\tools\node\npm.cmd run dev
```

## Suggested Live Walkthrough (5–7 min)
1. Open `http://localhost:5173`, confirm Argon2id bootstrap note, sign in as `secadmin`.
2. **Canary Lab:** Click **Run all 8 scenarios** → inspect `C-01`–`C-08` 6-stage evidence (`8/8 PASS`). Click **Replay** on `C-01` → show `ALLOW` (policy-permitted exposure, redacted preview), `MASK`, and `BLOCK` (`+0` calls).
3. **AI Workspace:** Send the Indian IDs sample (`MASK`, exact JSON verified, restored response), then API Credential (`BLOCK`, `0 calls`).
4. **Audit Explorer:** Search/filter, open JSON decision metadata drawer, download formula-safe CSV (verify zero plaintext PII).
5. **Policy Manager:** Toggle/update a policy or add/remove a restricted term and confirm live workspace behavior updates immediately.
6. **Overview:** Refresh KPIs and click **Run benchmark** to reproduce the 1,000-case sequential ablation comparison and CSV export.
