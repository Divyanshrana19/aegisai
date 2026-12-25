# 02 — Architecture & Request Lifecycle

## Logical Architecture

```mermaid
flowchart LR
    U["Employee / Security Admin"] --> FE["React + TypeScript UI (Vite :5173)"]
    FE -->|"/api/* same-origin proxy"| SB["Spring Boot Security Gateway (:8080)"]
    SB --> DB["PostgreSQL 15 Alpine (:5432, 256 MB cap)"]
    SB --> TV["In-Memory TokenVault (AES-256-GCM)"]
    SB --> MP["MockLlmProvider (in-process) + ExternalContextFixture"]
    MP --> RG["ResponseGuard (scan before restore)"]
    RG --> TV
    RG --> U
```

Protectial runs as **three local runtime processes/containers** (not a single-process binary):
1. Vite dev server (`:5173`) serving React assets and proxying `/api/*` to `:8080`.
2. Spring Boot modular monolith (`:8080`, Java 21, `-Xmx384m -XX:+UseSerialGC`).
3. PostgreSQL 15 Alpine container (`:5432`, `mem_limit: 256m`, `restart: "no"`).

## Per-Request 15-Step Pipeline

```mermaid
sequenceDiagram
    participant UI as React Workspace
    participant API as WorkspaceController
    participant GW as GatewayOrchestrator
    participant DET as DetectionEngine
    participant POL as PolicyEngine
    participant TV as TokenVault (AES-GCM)
    participant EG as EgressGuard
    participant LLM as MockLlmProvider
    participant RG as ResponseGuard
    participant AUD as AuditService (PostgreSQL)

    UI->>API: POST /api/chat (cookie + X-XSRF-TOKEN)
    API->>GW: processPrompt(userId, username, role, prompt)
    GW->>GW: 1-2. Request ID, size check (<=8,000 chars), HMAC-SHA-256 digest
    GW->>DET: 3-4. Normalise (bounded) & detect 12 categories
    DET-->>GW: DetectionResult (original spans + evidence)
    GW->>POL: 5. Cluster overlaps (BLOCK > MASK > ALLOW) & apply DB snapshot
    alt Overall verdict == BLOCK
        GW->>AUD: Record metadata-only BLOCK event
        GW-->>UI: 6. Short-circuit (0 tokens, 0 provider calls)
    else ALLOW or MASK
        GW->>TV: 7. Encrypt MASK spans (96-bit nonce, AAD=req|user|tok)
        GW->>EG: 8. Verify exact serialised JSON payload & residual scan
        alt Egress failure
            GW->>TV: Purge request entries
            GW->>AUD: Record ERROR / EGRESS_GUARD_FAILURE
            GW-->>UI: 9. Halt transmission (0 provider calls)
        else Egress passed
            GW->>LLM: 10. Invoke deterministic MockLlmProvider
            LLM-->>GW: Raw provider response (<=16,000 chars)
            GW->>RG: 11-12. Scan response BEFORE restoration (redact MASK / block BLOCK)
            RG->>TV: 13-14. Restore only valid current-request/user/unexpired tokens
            RG-->>GW: Inspected response + restoration events
            GW->>AUD: 15. Persist metadata-only audit event
            GW-->>UI: Inspected response + privacy receipt
        end
    end
```

## Failure Semantics

| Failure Condition | Behaviour |
|---|---|
| Policy DB load error | **Fail closed** — returns safe `ERROR` verdict (`FAIL_CLOSED_ERROR`), invokes provider **0** times. |
| Token vault encryption error | **Fail closed** — purges partial tokens, stops before provider call. |
| Egress serialization or surviving protected original | **Fail closed** — purges request tokens, halts before provider call (`EGRESS_BLOCKED_*`). |
| Response exceeds 16,000 chars | **Fail safe** — withholds provider output (`RESPONSE_REJECTED_SIZE_LIMIT`). |
| Response inspection throws runtime error | **Fail safe** — withholds provider output (`RESPONSE_GUARD_FAILURE`), never returns uninspected response. |
| Forged, unknown, tampered, cross-request, cross-user, or expired token | Never restored to plaintext; left unresolved and reported in `restorationEvents`. |
| Unexpected controller exception | Handled by `GlobalExceptionHandler` returning safe `errorId` UUID with zero stacktrace or prompt text in logs/response. |

## Same-Origin Proxy & Cookie/CSRF Topology

During development, the browser loads `http://localhost:5173`. Vite proxies `/api/*` directly to `http://localhost:8080` (`changeOrigin: false`). Browser requests use relative paths (`/api/auth/csrf`, `/api/auth/login`, `/api/chat`, `/api/admin/...`), so cookies are strictly same-origin host-only:
- `PROTECTIAL_SESSION`: `HttpOnly`, `SameSite=Lax`, `Path=/`, `Secure` controlled by `AEGIS_COOKIE_SECURE` (`false` on local HTTP, `true` behind HTTPS).
- `XSRF-TOKEN`: `HttpOnly=false`, `SameSite=Lax`, `Path=/`; read via `GET /api/auth/csrf` and sent back in header `X-XSRF-TOKEN` on every `POST`, `PUT`, and `DELETE`.
- CSRF protection is **never disabled**, and no wildcard CORS headers are configured.
