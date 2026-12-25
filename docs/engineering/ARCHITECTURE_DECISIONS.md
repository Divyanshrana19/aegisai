# Architecture Decisions — AegisAI / Protectial FastAPI Migration

**Date:** 2026-12-25

## ADR-001: Modular Monolith in Python / FastAPI (No Microservices)
- **Decision:** Implement the active backend as a single FastAPI modular monolith under `backend-fastapi/` (`app/main.py` as the single principal entrypoint; `pyproject.toml` as the single principal manifest).
- **Rationale:** Matches Section 4 & 6 of the master prompt, avoids Redis/Kafka/Kubernetes/NLP sidecars, and stays safe for bounded laptop resources (`--workers 1`).
- **Legacy handling:** Legacy Java 21 / Spring Boot source in `backend/` is preserved untouched until parity review and explicit owner approval to archive or remove (per Sections 2.6 & 5.2).

## ADR-002: Python 3.14.6 + Pydantic v2 Only
- **Decision:** Use host-installed Python `3.14.6` with project-local `backend-fastapi/.venv`, `fastapi>=0.128.0`, and `pydantic>=2.10.0`.
- **Rationale:** `pydantic.v1` is unsupported on Python 3.14+. All prebuilt Windows x64 wheels installed cleanly with zero local C compilation.

## ADR-003: SQLAlchemy 2.x + Alembic + PostgreSQL (`psycopg` v3)
- **Decision:** Use `postgresql+psycopg://` as the primary database target and portable SQLAlchemy 2.x types (`BigInteger().with_variant(Integer(), "sqlite")`) so Alembic `upgrade head` runs cleanly against both PostgreSQL and isolated local SQLite databases during offline testing when Docker Desktop is stopped.
- **Qualification:** SQLite test execution does **not** prove PostgreSQL-specific runtime parity; live PostgreSQL Alembic verification remains explicitly tracked as pending Docker startup approval.

## ADR-004: Argon2id + DB-Backed Opaque Sessions + Synchronizer CSRF
- **Decision:** Replace legacy BCrypt + in-memory `HttpSession` with Argon2id (`pwdlib[argon2]`, `19 MiB`, `t=2`, `p=1`), a `sessions` table storing **SHA-256 hashes** of CSPRNG opaque session and CSRF tokens, login fixation rotation, idle (30 min) + absolute (8 hr) expiry, logout revocation, and `hmac.compare_digest` CSRF verification.
- **Bootstrap:** No universal default demo passwords in code; local provisioning uses explicit `python -m app.auth.bootstrap`.

## ADR-005: Separate 256-Bit Keys for TokenVault vs Audit HMAC
- **Decision:** `AEGIS_VAULT_KEY_B64` (AES-256-GCM) and `AEGIS_AUDIT_HMAC_KEY_B64` (HMAC-SHA-256) are loaded independently and validated at startup to be distinct when both are explicitly configured. Empty local values generate separate ephemeral startup CSPRNG keys.

## ADR-006: Retain React 18 / Vite 5 / Tailwind 3 / Recharts 2
- **Decision:** Keep the verified frontend stack intact rather than performing unrelated major upgrades; proxy `/api` and `/health` same-origin to FastAPI (`http://localhost:8000`); add Vite 5-compatible `vitest@^2.1.8` + React Testing Library.
- **Contract:** FastAPI Pydantic schemas use `alias_generator=to_camel` so existing frontend TypeScript contracts remain cohesive without churn.

## ADR-007: Branding Continuity
- **Decision:** Retain **Protectial** branding (`PT` emblem) in the UI per the prior explicit owner instruction (`2026-12-19`), while documenting `AegisAI` as the repository/specification product name (`aegisai-gateway` package, `AEGIS_*` env prefix).
