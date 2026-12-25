# API Contract (FastAPI OpenAPI + CamelCase JSON)

All JSON payloads use camelCase aliases (`alias_generator=to_camel`). Cookie-authenticated state-changing requests (`POST`, `PUT`, `DELETE`) require header `X-XSRF-TOKEN` matching cookie `XSRF-TOKEN` (and the DB session CSRF hash once authenticated). Auto-generated OpenAPI 3.1 schema is served at `/openapi.json` and `/docs` during local development.

## Health (Public, No Secrets)
- `GET /health/live` → `200 {"status":"ok"}`
- `GET /health/ready` → `200 {"status":"ready"}` or `503 {"status":"unavailable"}`
- `GET /api/health` → `200 {"status":"ok","service":"aegisai-fastapi-gateway","providerMode":"MOCK_LLM"}`

## Auth
- `GET /api/auth/csrf` (Public) → `{ headerName, parameterName, token }` + sets `XSRF-TOKEN` cookie.
- `POST /api/auth/login` (Public + CSRF + Rate limit `10/min`) → `{ username, password }` → `200 UserInfo` + sets `HttpOnly` `aegisai_session` cookie (rotates any prior session) and rotates CSRF token.
- `POST /api/auth/logout` (CSRF) → revokes session in DB, clears cookies, `204`.
- `GET /api/auth/me` (Auth) → `200 UserInfo` or `401`.

## Workspace (`EMPLOYEE` | `SECURITY_ADMIN`)
- `POST /api/chat` (Auth + CSRF + Rate limit `60/min`) → `{ prompt }` (`1..8000` chars) → `GatewayResultDto` (includes `requestId`, `verdict`, `providerInvoked`, `sanitizedPrompt`, `serializedOutboundPayload`, `egressPassed`, `egressStatus`, `responseStatus`, `finalResponse`, `promptHmacDigest`, `outboundDecisions`, `restorationEvents`, `privacyReceipt: { maskedCount, blocked, egressVerified, responseInspected }`).
- `GET /api/overview/summary` (Auth) → computed KPIs, category breakdown, recent 10 activity items, vault key source, invocation counter.

## Admin (`SECURITY_ADMIN` only; `403` for `EMPLOYEE`)
- `GET /api/admin/policies`, `POST /api/admin/policies`, `PUT /api/admin/policies/{id}`
- `GET /api/admin/restricted-terms`, `POST /api/admin/restricted-terms`, `PUT /api/admin/restricted-terms/{id}`, `DELETE /api/admin/restricted-terms/{id}`
- `GET /api/admin/audit?verdict=&search=&limit=`, `GET /api/admin/audit/{id}`, `GET /api/admin/audit/export` (formula-safe CSV)
- `GET /api/admin/canary/scenarios`, `POST /api/admin/canary/run` (`{ scenarioId }`), `POST /api/admin/canary/replay` (`{ scenarioId }`), `GET /api/admin/canary/history?limit=`
- `POST /api/admin/benchmark/run` (`{ seed }`), `GET /api/admin/benchmark/results`, `GET /api/admin/benchmark/export` (formula-safe CSV)

## Error Shape
All errors return safe JSON `{ "error": "<CODE>", "message": "<SAFE_MESSAGE>" }` without stack traces or echoed secret inputs.
