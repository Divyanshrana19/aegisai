# Deployment Guide

AegisAI is **deployment-ready as a containerized single-tenant stack** via Docker Compose. No external cloud deployment has been executed in this workspace.

## Container Stack (`docker-compose.yml`)
- `aegisai_postgres` — `postgres:15-alpine`, loopback `127.0.0.1:5432`, persistent named volume `aegisai_fastapi_pgdata`, `256m` memory cap.
- `aegisai_backend` — `python:3.14-slim` non-root `appuser`, runs `alembic upgrade head` then `uvicorn --workers 1`, loopback `127.0.0.1:8000`, `384m` memory cap.
- `aegisai_frontend` — multi-stage `node:22-alpine` → `nginxinc/nginx-unprivileged:1.27-alpine`, proxies `/api/` and `/health/` same-origin to `backend:8000`, loopback `127.0.0.1:5173`, `128m` memory cap.

## Production Checklist
1. Terminate **TLS/HTTPS** at a reverse proxy (Caddy, Nginx, ALB, or Render/Cloudflare ingress).
2. Set `AEGIS_ENVIRONMENT=production`, `AEGIS_DEBUG=false`, `AEGIS_COOKIE_SECURE=true`, `AEGIS_RATE_LIMIT_ENABLED=true`.
3. Provide strong PostgreSQL credentials via `AEGIS_DATABASE_URL` (`postgresql+psycopg://...`).
4. Provide **two distinct** base64 32-byte keys (`AEGIS_VAULT_KEY_B64`, `AEGIS_AUDIT_HMAC_KEY_B64`).
5. Set explicit `https://` `AEGIS_ALLOWED_ORIGINS` (wildcards rejected at startup).
6. Run `alembic upgrade head` once before routing traffic; verify `/health/ready` returns `200`.
7. Provision admin accounts explicitly via `python -m app.auth.bootstrap` (never default passwords).
8. For multi-replica scaling, add a shared Redis rate-limit store and consider `pgvector` for RAG.

## Cloud Option Summary (Research Snapshot)
- **Local offline Docker:** zero-cost primary baseline.
- **Neon Free Postgres + Render Free Web Service + Vercel/CF Pages:** viable low-cost demo path (note Render idle spin-down, cross-origin cookie/CSRF config, and avoid Render Free Postgres which expires after 30 days).
