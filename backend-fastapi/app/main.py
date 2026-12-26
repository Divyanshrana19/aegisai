"""Principal FastAPI application entrypoint for AegisAI / Protectial Privacy Gateway.

Modular monolith: single active Python/FastAPI backend with strict startup validation,
Gemini/OpenAI/Mock providers, privacy-aware RAG, governed tool boundary, Argon2id sessions,
CSRF protection, and safe structured observability.
"""
from __future__ import annotations

import logging
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from slowapi import Limiter
from slowapi.util import get_remote_address

from app.api import admin_router, auth_router, rag_tools_router, workspace_router
from app.audit.service import AuditHmacService, AuditService
from app.auth.service import AuthService
from app.benchmark.service import BenchmarkService
from app.canary.service import CanaryService
from app.core.config import Settings, get_settings
from app.core.errors import register_exception_handlers
from app.core.logging import configure_logging, request_id_ctx
from app.core.metrics import MetricsCollector
from app.core.security import SECURITY_HEADERS
from app.db.seed import seed_policies_and_terms
from app.db.session import build_engine, build_sessionmaker, ping_database, session_generator
from app.detection.engine import DetectionEngine
from app.gateway.orchestrator import GatewayOrchestrator
from app.policy.engine import PolicyEngine
from app.policy.service import PolicyService
from app.provider.gemini import GeminiProvider
from app.provider.mock_llm import MockLlmProvider
from app.provider.openai_adapter import OpenAiProvider
from app.provider.registry import ProviderRegistry
from app.rag.embeddings import (
    EmbeddingProvider,
    GeminiEmbeddingProvider,
    LocalHashEmbeddingProvider,
    OpenAiEmbeddingProvider,
)
from app.rag.service import RagService
from app.security.guards import EgressGuard, ResponseGuard
from app.security.outbound import OutboundSanitizer
from app.tokenization.vault import TokenVault
from app.tools.registry import GovernedToolRegistry

logger = logging.getLogger("aegisai.main")


def _build_embedding_provider(settings: Settings) -> EmbeddingProvider:
    if settings.embedding_provider == "OPENAI":
        return OpenAiEmbeddingProvider(
            api_key=settings.openai_api_key,
            model=settings.openai_embedding_model,
            base_url=settings.openai_base_url,
            timeout_seconds=settings.provider_timeout_seconds,
        )
    if settings.embedding_provider == "GEMINI":
        return GeminiEmbeddingProvider(
            api_key=settings.gemini_api_key,
            model=settings.gemini_embedding_model,
            base_url=settings.gemini_base_url,
            timeout_seconds=settings.provider_timeout_seconds,
        )
    return LocalHashEmbeddingProvider()


def create_app(settings_override: Settings | None = None) -> FastAPI:
    configure_logging()
    settings = settings_override or get_settings()
    settings.validate_startup()

    vault_key, vault_source = settings.resolve_vault_key()
    hmac_key, hmac_source = settings.resolve_audit_hmac_key()

    engine = build_engine(settings.resolved_database_url())
    session_factory = build_sessionmaker(engine)

    metrics = MetricsCollector()
    detection_engine = DetectionEngine()
    policy_engine = PolicyEngine()
    policy_service = PolicyService()
    token_vault = TokenVault(vault_key, key_source=vault_source, ttl_seconds=settings.vault_ttl_seconds)
    egress_guard = EgressGuard(detection_engine, policy_engine)
    response_guard = ResponseGuard(detection_engine, policy_engine)
    outbound_sanitizer = OutboundSanitizer(detection_engine, policy_engine, egress_guard)

    mock_provider = MockLlmProvider()
    gemini_provider = GeminiProvider(
        enabled=settings.gemini_enabled,
        api_key=settings.gemini_api_key,
        model=settings.gemini_model,
        base_url=settings.gemini_base_url,
        timeout_seconds=settings.provider_timeout_seconds,
    )
    openai_provider = OpenAiProvider(
        enabled=settings.openai_enabled,
        api_key=settings.openai_api_key,
        model=settings.openai_model,
        base_url=settings.openai_base_url,
        timeout_seconds=settings.provider_timeout_seconds,
    )
    provider_registry = ProviderRegistry(
        {
            MockLlmProvider.MODE: mock_provider,
            GeminiProvider.MODE: gemini_provider,
            OpenAiProvider.MODE: openai_provider,
        },
        default_provider=settings.default_provider,
        explicit_fallback=settings.fallback_provider or None,
    )

    audit_service = AuditService()
    hmac_service = AuditHmacService(hmac_key, key_source=hmac_source)
    tool_registry = GovernedToolRegistry(detection_engine, policy_engine, policy_service, outbound_sanitizer)
    rag_service = RagService(
        detection_engine=detection_engine,
        policy_engine=policy_engine,
        policy_service=policy_service,
        embedding_provider=_build_embedding_provider(settings),
        outbound_sanitizer=outbound_sanitizer,
        audit_service=audit_service,
        hmac_service=hmac_service,
        max_file_bytes=settings.rag_max_file_bytes,
        max_pdf_pages=settings.rag_max_pdf_pages,
        max_extracted_chars=settings.rag_max_extracted_chars,
        chunk_size=settings.rag_chunk_size,
        chunk_overlap=settings.rag_chunk_overlap,
    )
    orchestrator = GatewayOrchestrator(
        detection_engine=detection_engine,
        policy_engine=policy_engine,
        policy_service=policy_service,
        default_vault=token_vault,
        egress_guard=egress_guard,
        response_guard=response_guard,
        ai_provider=mock_provider,
        audit_service=audit_service,
        hmac_service=hmac_service,
        max_prompt_chars=settings.max_prompt_chars,
        max_response_chars=settings.max_response_chars,
        max_tool_rounds=settings.max_tool_rounds,
        provider_registry=provider_registry,
        tool_registry=tool_registry,
        rag_service=rag_service,
        outbound_sanitizer=outbound_sanitizer,
        metrics=metrics,
    )
    canary_service = CanaryService(orchestrator, policy_service, mock_provider)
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
        version="1.2.0",
        description="Privacy and Governance Gateway for AI Applications",
        lifespan=lifespan,
        docs_url=None if settings.environment == "production" else "/docs",
        redoc_url=None if settings.environment == "production" else "/redoc",
    )

    app.state.settings = settings
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.get_db = lambda: session_generator(session_factory)
    app.state.limiter = limiter
    app.state.metrics = metrics
    app.state.auth_service = auth_service
    app.state.token_vault = token_vault
    app.state.ai_provider = mock_provider
    app.state.provider_registry = provider_registry
    app.state.rag_service = rag_service
    app.state.tool_registry = tool_registry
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
        allow_headers=["Accept", "Content-Type", settings.csrf_header_name, "X-Request-ID"],
    )

    @app.middleware("http")
    async def security_and_size_middleware(request: Request, call_next) -> Response:
        corr_id = request.headers.get("x-request-id") or f"http-{uuid.uuid4().hex[:12]}"
        tok = request_id_ctx.set(corr_id[:64])
        try:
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
            response.headers["X-Request-ID"] = corr_id[:64]
            for header, value in SECURITY_HEADERS.items():
                response.headers.setdefault(header, value)
            if settings.cookie_secure:
                response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
            return response
        finally:
            request_id_ctx.reset(tok)

    @app.get("/health/live", tags=["health"])
    def health_live() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/health/ready", tags=["health"])
    def health_ready() -> JSONResponse:
        ready = ping_database(engine)
        code = status.HTTP_200_OK if ready else status.HTTP_503_SERVICE_UNAVAILABLE
        return JSONResponse(
            status_code=code,
            content={
                "status": "ready" if ready else "unavailable",
                "defaultProvider": provider_registry.default_provider,
                "embeddingProvider": rag_service._embedding_provider.mode,
            },
        )

    @app.get("/api/health", tags=["health"])
    def api_health() -> dict[str, object]:
        return {
            "status": "ok",
            "service": "aegisai-fastapi-gateway",
            "version": "1.2.0",
            "providerMode": provider_registry.default_provider,
            "isMockDefault": provider_registry.default_provider == "MOCK_LLM",
        }

    app.include_router(auth_router.router)
    app.include_router(workspace_router.router)
    app.include_router(rag_tools_router.rag_router)
    app.include_router(rag_tools_router.tools_router)
    app.include_router(admin_router.router)
    return app


app = create_app()
