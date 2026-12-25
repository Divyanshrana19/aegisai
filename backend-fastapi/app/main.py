"""Principal FastAPI application entrypoint for AegisAI / Protectial Privacy Gateway.

Modular monolith: single active Python/FastAPI backend with explicit dependency wiring,
safe headers, body-size limits, narrow CORS, Argon2id DB-backed sessions, and CSRF protection.
"""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from slowapi import Limiter
from slowapi.util import get_remote_address

from app.api import admin_router, auth_router, workspace_router
from app.audit.service import AuditHmacService, AuditService
from app.auth.service import AuthService
from app.benchmark.service import BenchmarkService
from app.canary.service import CanaryService
from app.core.config import Settings, get_settings
from app.core.errors import register_exception_handlers
from app.core.logging import configure_logging
from app.core.security import SECURITY_HEADERS
from app.db.seed import seed_policies_and_terms
from app.db.session import build_engine, build_sessionmaker, ping_database, session_generator
from app.detection.engine import DetectionEngine
from app.gateway.orchestrator import GatewayOrchestrator
from app.policy.engine import PolicyEngine
from app.policy.service import PolicyService
from app.provider.mock_llm import MockLlmProvider
from app.security.guards import EgressGuard, ResponseGuard
from app.tokenization.vault import TokenVault

logger = logging.getLogger("aegisai.main")


def create_app(settings_override: Settings | None = None) -> FastAPI:
    configure_logging()
    settings = settings_override or get_settings()

    vault_key, vault_source = settings.resolve_vault_key()
    hmac_key, hmac_source = settings.resolve_audit_hmac_key()
    if (
        vault_source == "CONFIGURED"
        and hmac_source == "CONFIGURED"
        and vault_key == hmac_key
    ):
        raise ValueError("AEGIS_VAULT_KEY_B64 and AEGIS_AUDIT_HMAC_KEY_B64 must be distinct 256-bit keys.")

    engine = build_engine(settings.resolved_database_url())
    session_factory = build_sessionmaker(engine)

    detection_engine = DetectionEngine()
    policy_engine = PolicyEngine()
    policy_service = PolicyService()
    token_vault = TokenVault(vault_key, key_source=vault_source, ttl_seconds=settings.vault_ttl_seconds)
    egress_guard = EgressGuard(detection_engine, policy_engine)
    response_guard = ResponseGuard(detection_engine, policy_engine)
    ai_provider = MockLlmProvider()
    audit_service = AuditService()
    hmac_service = AuditHmacService(hmac_key, key_source=hmac_source)
    orchestrator = GatewayOrchestrator(
        detection_engine=detection_engine,
        policy_engine=policy_engine,
        policy_service=policy_service,
        default_vault=token_vault,
        egress_guard=egress_guard,
        response_guard=response_guard,
        ai_provider=ai_provider,
        audit_service=audit_service,
        hmac_service=hmac_service,
        max_prompt_chars=settings.max_prompt_chars,
        max_response_chars=settings.max_response_chars,
    )
    canary_service = CanaryService(orchestrator, policy_service, ai_provider)
    benchmark_service = BenchmarkService(detection_engine, policy_engine, response_guard)
    auth_service = AuthService(settings)

    limiter = Limiter(key_func=get_remote_address, enabled=settings.rate_limit_enabled)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if ping_database(engine):
            try:
                with session_factory() as db:
                    seed_policies_and_terms(db)
            except Exception as exc:
                logger.warning("Startup seed skipped [type=%s]", type(exc).__name__)
        else:
            logger.warning("Database unreachable at startup; /health/ready will report not ready.")
        yield
        engine.dispose()

    app = FastAPI(
        title="AegisAI Privacy Gateway API",
        version="1.1.0",
        description="Indian-Context AI Privacy Gateway with Canary Leakage Verification",
        lifespan=lifespan,
    )

    app.state.settings = settings
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.get_db = lambda: session_generator(session_factory)
    app.state.limiter = limiter
    app.state.auth_service = auth_service
    app.state.token_vault = token_vault
    app.state.ai_provider = ai_provider
    app.state.audit_service = audit_service
    app.state.orchestrator = orchestrator
    app.state.canary_service = canary_service
    app.state.benchmark_service = benchmark_service

    register_exception_handlers(app)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins_list(),
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Accept", "Content-Type", settings.csrf_header_name],
    )

    @app.middleware("http")
    async def security_and_size_middleware(request: Request, call_next) -> Response:
        content_len = request.headers.get("content-length")
        if content_len:
            try:
                if int(content_len) > settings.max_body_bytes:
                    return JSONResponse(
                        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                        content={"error": "PAYLOAD_TOO_LARGE", "message": "Request body exceeds allowed size limit."},
                    )
            except ValueError:
                return JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={"error": "INVALID_CONTENT_LENGTH", "message": "Malformed Content-Length header."},
                )
        response: Response = await call_next(request)
        for header, value in SECURITY_HEADERS.items():
            response.headers.setdefault(header, value)
        if settings.cookie_secure:
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        return response

    @app.get("/health/live", tags=["health"])
    def health_live() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/health/ready", tags=["health"])
    def health_ready() -> JSONResponse:
        ready = ping_database(engine)
        code = status.HTTP_200_OK if ready else status.HTTP_503_SERVICE_UNAVAILABLE
        return JSONResponse(status_code=code, content={"status": "ready" if ready else "unavailable"})

    @app.get("/api/health", tags=["health"])
    def api_health() -> dict[str, str]:
        return {"status": "ok", "service": "aegisai-fastapi-gateway", "providerMode": ai_provider.mode}

    app.include_router(auth_router.router)
    app.include_router(workspace_router.router)
    app.include_router(admin_router.router)
    return app


app = create_app()
