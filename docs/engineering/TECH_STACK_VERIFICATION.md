# Tech Stack & Deployment Verification Report

**Verification date:** 2026-12-25  
**Research method:** Live web verification against official vendor docs, PyPI, npm, OWASP, GitHub Actions, Neon, and Render sources.  
**Rule applied:** No secrets or source code were transmitted externally. No packages were installed during Phase 0.

---

## 1. Host Runtime Compatibility Check

- **Python detected on host:** `Python 3.14.6` (`-V:3.14[-64] *`) — in **bugfix** status until October 2030.
- **Node.js detected on host:** `v22.24.0` (portable at `C:\Users\divya\tools\node`) — **Maintenance LTS** until April 30, 2027.
- **Critical Python 3.14 compatibility finding:** Pydantic v1 (`pydantic.v1`) is **unsupported** on Python 3.14+. FastAPI dropped native Pydantic v1 support (`>=0.119` deprecated; `>=0.126`–`0.128` removed fallback). Therefore this migration must use **Pydantic v2 exclusively** and **FastAPI >= 0.128.0**.
- **Wheel note:** During Phase 1 `.venv` installation, verify prebuilt Windows x64 wheels exist for `argon2-cffi`, `cryptography`, `psycopg[binary]`, and `pydantic-core` on Python 3.14.6 before locking versions.

---

## 2. Backend Stack Verification (Python / FastAPI)

| Component | Package / Version observed | Release status | Compatibility & rationale | Official source |
|---|---|---|---|---|
| Language | **Python 3.14.6** (3.12–3.14 supported) | 3.14: Bugfix (EOL Oct 2030); 3.13: Security (EOL Oct 2029); 3.12: Security (EOL Oct 2028) | Already installed on host; requires Pydantic v2 only. | https://www.python.org/downloads/ |
| Web framework | **`fastapi` `0.168.3`** (latest stable observed) | Stable | Native Pydantic v2 (`>=2.7.0`), OpenAPI 3.1 generation, dependency injection for RBAC/CSRF. | https://fastapi.tiangolo.com/ |
| ASGI server | **`uvicorn` `0.58.0`** | Stable | Standard lightweight ASGI server for FastAPI; run with single worker locally (`--workers 1`) to bound RAM. | https://pypi.org/project/uvicorn/ |
| Validation schemas | **`pydantic` `2.14.4`** | Stable | Pydantic v2 required on Python 3.14; strict input/output schemas prevent mass assignment & data exposure. | https://docs.pydantic.dev/ |
| Settings | **`pydantic-settings` `2.16.4`** | Stable | Typed env config; **do not** use `NestedSecretsSettingsSource` with untrusted symlinks (see advisory `GHSA-4xgf-cpjx-pc3j` below). | https://docs.pydantic.dev/latest/concepts/pydantic_settings/ |
| ORM | **`sqlalchemy` `2.1.10`** (2.0.59 legacy branch) | Stable (2.1 active) | SQLAlchemy 2.1 changed default `postgresql://` driver from `psycopg2` to **`psycopg` (v3)**; always specify `postgresql+psycopg://` explicitly. | https://docs.sqlalchemy.org/ |
| Migrations | **`alembic` `1.20.1`** | Stable | Drops SQLAlchemy <2.0; full SQLAlchemy 2.x support and PostgreSQL constraint handling. | https://alembic.sqlalchemy.org/ |
| PostgreSQL driver | **`psycopg` `3.3.11`** (`psycopg[binary]` for local Windows) | Stable | Modern successor to `psycopg2`; server-side parameter binding by default (avoids legacy client-side escaping pitfalls). | https://pypi.org/project/psycopg/ |
| Database | **PostgreSQL 15–18** (current local compose: `15-alpine`) | 15 EOL late 2027; 16 (`16.16`, EOL Nov 2028); 17 (`17.12`, EOL Nov 2029); 18 (`18.7`, EOL Nov 2030); 19 newest | Existing `postgres:15-alpine` remains supported; `16-alpine` or `17-alpine` are also valid future upgrades (no forced pull/change in Phase 0). | https://www.postgresql.org/docs/current/ |
| Cryptography | **`cryptography` `51.0.1`** | Stable | Maintained PyCA library providing `AESGCM` (AES-256-GCM, 96-bit nonce via `os.urandom(12)`, AAD support). Supports Python 3.9+. | https://cryptography.io/ |
| Password hashing | **`pwdlib` `0.4.2`** + **`argon2-cffi` `25.1.0`** (`pwdlib[argon2]`) | Stable | Modern Argon2id helper aligning with OWASP minimum (`19 MiB` memory, `t=2`, `p=1`, unique CSPRNG salt). | https://pypi.org/project/pwdlib/ · https://cheatsheetseries.owasp.org/ |
| Rate limiting | **`slowapi` `0.1.10`** | Active (`0.1.10`, Jun 2026) | Wraps `limits`; suitable for lightweight per-IP/per-route limits on login, chat, canary, and benchmark endpoints. Single-process in-memory store avoids Redis. | https://pypi.org/project/slowapi/ |
| Form parser (if needed transitively) | **`python-multipart` `>=0.0.27`** | Security floor | Mitigates `CVE-2026-42561` (DoS), `CVE-2026-24486` (path traversal), `CVE-2026-53539`/`53540`. Add explicit constraint only if installed/needed. | https://pypi.org/project/python-multipart/ |
| Testing | **`pytest` `9.2.0`** + **`httpx` `0.29.0`** | Stable | FastAPI `TestClient` uses HTTPX under the hood (`httpx 0.29.0` requires Python `>=3.10`; avoid `1.0.0.dev6` prerelease). | https://docs.pytest.org/ · https://www.python-httpx.org/ |
| Lint / Format / Type | **`ruff` `0.17.8`**, **`mypy` `2.5.0`** | Stable | Optional dev-only tooling for CI quality gates and static typing. | https://pypi.org/project/ruff/ · https://pypi.org/project/mypy/ |

### Security Advisory Notes Recorded (2026-12-25)

1. **`python-multipart` advisories (`GHSA-pp6c-gr5w-3c5g` / `CVE-2026-42561`, `CVE-2026-24486`, `CVE-2026-53539`, `CVE-2026-53540`):** AegisAI accepts JSON payloads only (no multipart uploads). If `python-multipart` is pulled in at all, enforce `>=0.0.27` (or latest patched release) and keep body-size middleware strict.
2. **`pydantic-settings` (`GHSA-4xgf-cpjx-pc3j`):** Historical symlink-following local-file-read risk in `NestedSecretsSettingsSource`. Do not enable `secrets_dir` pointing to untrusted paths; use standard environment variables / `.env` and keep `pydantic-settings` patched.
3. **`fastapi-code-generator` (`CVE-2026-63469`, `CVE-2026-63471`):** Do **not** install or use `fastapi-code-generator` (not needed).
4. **`httpx` prerelease:** Avoid `1.0.0.dev6`; pin stable `0.29.x`.
5. **OWASP API Security Top 10 (2023 edition — remains active standard):** Prioritize API1 (BOLA/ownership), API2 (Broken Auth — Argon2id + opaque DB sessions), API3 (Property-level exposure — strict Pydantic schemas), API4 (Resource consumption — payload caps + rate limits + sequential benchmark), API5 (BFLA — server-side `SECURITY_ADMIN` guards), API8 (Misconfiguration — CSRF, headers, narrow CORS, no stack traces), API10 (Unsafe API consumption — independent `ResponseGuard`). Source: https://owasp.org/API-Security/
6. **OWASP Password Storage / Session / CSRF Cheat Sheets:** Argon2id (`>=19 MiB`, `t=2`, `p=1`), CSPRNG opaque session IDs (SHA-256 hashed in DB), session regeneration on login, idle + absolute timeouts, explicit logout revocation, `HttpOnly` + `SameSite=Lax` + `Secure` (HTTPS) cookies, Synchronizer Token or bound CSRF header validation. Source: https://cheatsheetseries.owasp.org/
7. **Session & CSRF design decision:** Do **not** add a third-party abandoned cookie-session package; implement explicit server-side sessions in PostgreSQL (`sessions` table storing `sha256(token)`) plus per-session CSPRNG CSRF tokens (`hmac.compare_digest`), keeping every line auditable and unit-tested.

---

## 3. Frontend Stack Verification (React / TypeScript)

| Tool | Current repo version | Latest observed stable (2026-12) | Decision | Official source |
|---|---|---|---|---|
| Node.js | `v22.24.0` (portable) | 22 LTS (EOL Apr 2027), 24 LTS (EOL Apr 2028), 26 Active LTS | **Retain `v22.24.0`** locally; compatible with Vite 5 and modern tooling (CI can use Node 22 or 24). | https://nodejs.org/en/about/previous-releases |
| React | `^18.3.1` | `19.3` (Sep 2026) | **Retain React 18.3.x** during backend migration to avoid unrelated churn (Rule 6: do not blindly upgrade all dependencies). | https://react.dev/ |
| TypeScript | `^5.6.3` | `7.1.2` | **Retain TypeScript 5.6.x** for stability with existing config and ecosystem plugins. | https://www.typescriptlang.org/docs/ |
| Vite | `^5.4.11` | `8.4.6` | **Retain Vite 5.4.x**; update `/api` proxy target from `:8080` to `:8000`. | https://vite.dev/ |
| Tailwind CSS | `^3.4.15` | `4.3.5` (`@tailwindcss/vite`) | **Retain Tailwind 3.4.x** so existing graphite design tokens and CSS stay intact. | https://tailwindcss.com/docs |
| Vitest + RTL | *(not installed)* | `vitest` `5.1.2` (requires Vite 6+/Node >=22.12), `@testing-library/react` `16.3.3` | **Important compatibility deviation:** Because the repo stays on **Vite 5.4**, install a **Vite 5-compatible Vitest line** (e.g., `vitest` 2.x/3.x, verified against peer deps during Phase 5) + `@testing-library/react` + `jsdom` + `@testing-library/jest-dom`. | https://vitest.dev/ · https://testing-library.com/docs/react-testing-library/intro/ |
| Playwright | *(not installed)* | `@playwright/test` `1.66.1` (Node 22/24/26) | Install as dev dependency in Phase 6 only after confirming disk headroom before Chromium download. | https://playwright.dev/docs/intro |
| GitHub Actions | *(not configured)* | `actions/checkout@v7`, `actions/setup-python@v7`, `actions/setup-node@v7` | Use current v7 official actions (Node 24 runtime, hardened fork defaults) in Phase 7 CI. | https://docs.github.com/en/actions |

---

## 4. Free / Low-Cost Deployment Research (2026-12-25)

No billable resources were created and no payment details were entered.

| Component / Option | Free tier status | Quotas & caveats | Persistent DB / HTTPS / GitHub | Suitability |
|---|---|---|---|---|
| **Local Demo (Mandatory baseline)** | Free, offline | Bounded RAM (`--workers 1`, Postgres 256 MB cap) | Local persistent volume; HTTP localhost (HTTPS flag ready) | **Primary acceptance path** |
| **Frontend: Vercel / Cloudflare Pages** | Free hobby tiers | Static SPA hosting, global CDN, GitHub PR previews | HTTPS included; automatic GitHub deploys (check commercial-use terms for Vercel Hobby) | Good for static React bundle |
| **Backend: Render Free Web Service** | Free (`750` instance hrs/mo) | **Spins down after 15 min idle** (30–60s cold start); ephemeral filesystem (fits in-memory TokenVault caveats) | HTTPS included; GitHub auto-deploy; env secrets supported | Acceptable for non-critical demo if cold starts are acceptable |
| **Database: Render Free Postgres** | **Expires after 30 days** (+14-day grace, then deleted) | 1 GB SSD, 1 free DB per workspace | **Not persistent long-term** | **Avoid** for persistent deployments |
| **Database: Neon Free Postgres** | Free (no 30-day wipe noted) | **100 CU-hours/mo** per project (scales to 2 CU, auto-suspends after 5 min idle), **1 GB storage**, **5 GB egress**, hard caps | Persistent PostgreSQL, TLS/SSL required, branching | Best current zero-cost Postgres option (with cold-start wake) |
| **Database: Supabase Free Postgres** | Free | Pauses after 1 week of inactivity | Persistent PostgreSQL, HTTPS/TLS | Alternative free Postgres (manual unpause risk) |
| **Railway / Fly.io** | Trial/limited credits or pay-as-you-go card required | No reliable indefinite $0 tier for new accounts | — | **Not recommended** for strict zero-cost target |

### Deployment Caveat
Cross-origin hosting (e.g., `frontend` on Vercel + `backend` on Render) complicates `SameSite=Lax` cookies and CSRF. A same-origin reverse proxy/custom subdomain or carefully tested `SameSite=None; Secure` + explicit exact-origin CORS + CSRF policy is required before any cloud deployment. Therefore, **local demonstration remains the authoritative zero-cost baseline**, and cloud hosting is optional post-acceptance (Phase 7) only with owner approval.

---

## 5. Planned Dependency Deviations & Approval Notes

1. **Keep React 18 / Vite 5 / Tailwind 3 / Recharts 2** rather than upgrading to React 19 / Vite 8 / Tailwind 4 / Recharts 3 during the FastAPI backend migration (minimizes churn and preserves verified UI).
2. **Use `vitest` compatible with Vite 5** instead of `vitest 5.x` (peer dependency compatibility).
3. **Prefer `psycopg[binary]` v3 + SQLAlchemy 2.1 (or 2.0.x pinned if 2.1 shows any ecosystem quirk with Alembic/FastAPI)** with explicit `postgresql+psycopg://` URLs.
4. **No `redis`, `celery`, `python-multipart` uploads, NLP/Presidio, or local LLMs.** Keep the single-process FastAPI modular monolith small and laptop-safe.
