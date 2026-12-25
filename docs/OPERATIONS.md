# Operations Runbook

## Start & Stop (Safe — Preserves Volumes)
- Windows operator wrapper: run `start-aegisai.cmd` (standard non-elevated user).
- Start / rebuild: `docker compose -f docker-compose.yml up -d --build`
- Stop (preserves DB volume): `docker compose -f docker-compose.yml down` (**never** use `down -v`).

## Health & Observability
- Liveness: `GET /health/live`
- Readiness: `GET /health/ready` (verifies `SELECT 1` on PostgreSQL)
- Operational metrics *(admin)*: `GET /api/admin/metrics` (counters + stage latency percentiles + provider status)
- Logs: single-line JSON with `X-Request-ID` correlation IDs; raw prompts and secrets are never logged.

## Database Backup & Restore (PostgreSQL)
```powershell
# Backup (safe read-only dump)
docker compose -f docker-compose.yml exec -T postgres pg_dump -U aegisai aegisai_fastapi > backup.sql

# Restore into a NEW disposable database first to verify (never overwrite live data blindly)
docker compose -f docker-compose.yml exec -T postgres createdb -U aegisai aegisai_restore_test
Get-Content backup.sql | docker compose -f docker-compose.yml exec -T postgres psql -U aegisai aegisai_restore_test
```

## Key & Secret Rotation
- **`AEGIS_AUDIT_HMAC_KEY_B64`:** rotate independently; new digests use new key (old digests remain verifiable only with archived key).
- **`AEGIS_VAULT_KEY_B64`:** because `TokenVault` is ephemeral in-memory (`5m` TTL), rotating the vault key on restart invalidates only in-flight tokens from the previous process.
- **User passwords:** rotate anytime via option `[3]` in `start-aegisai.cmd` or `python -m app.auth.bootstrap`.

## Outage & Incident Handling
- **AI provider outage / `429` / timeout:** gateway returns `ERROR` (`PROVIDER_OUTAGE`/`RATE_LIMITED`/`TIMEOUT`) with zero silent fallback; check provider status/quotas.
- **PostgreSQL outage:** `/health/ready` returns `503`; gateway **fails closed** on outbound prompt processing (`FAIL_CLOSED_ERROR`).
- **Suspected leak:** inspect `GET /api/admin/audit` metadata + `promptHmacDigest`, revoke active user sessions in `sessions`, rotate API credentials/keys, and run Canary Lab `C-01`–`C-08`.
