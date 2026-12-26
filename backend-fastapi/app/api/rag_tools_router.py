from __future__ import annotations

from dataclasses import asdict

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from app.api.schemas import (
    RagDocumentDto,
    RagDocumentUploadRequest,
    RagSearchRequest,
    RagSearchResultDto,
    ToolDecisionDto,
    ToolDefinitionDto,
    ToolEvaluateRequest,
)
from app.auth.deps import get_current_user, get_db_dep, require_csrf
from app.db.models import User
from app.provider.base import ProviderError, ToolCallRequest
from app.rag.service import RagInspectionError, RagQueryBlockedError

rag_router = APIRouter(prefix="/api/rag", tags=["rag"])
tools_router = APIRouter(prefix="/api/tools", tags=["tools"])


@rag_router.get("/documents", response_model=list[RagDocumentDto])
def list_rag_documents(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db_dep),
) -> list[RagDocumentDto]:
    docs = request.app.state.rag_service.list_documents(db, user.id, user.role)
    return [RagDocumentDto.model_validate(d) for d in docs]


@rag_router.post(
    "/documents",
    response_model=RagDocumentDto,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_csrf)],
)
def ingest_rag_document(
    request: Request,
    payload: RagDocumentUploadRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db_dep),
) -> RagDocumentDto:
    try:
        doc = request.app.state.rag_service.ingest_document(
            db,
            owner_user_id=user.id,
            owner_role=user.role,
            title=payload.title,
            filename=payload.filename,
            visibility=payload.visibility,
            content_text=payload.content_text,
            content_base64=payload.content_base64,
        )
        request.app.state.metrics.inc("rag_ingestions")
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except RagInspectionError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc
    except ProviderError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc
    return RagDocumentDto.model_validate(doc)


@rag_router.delete(
    "/documents/{document_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(require_csrf)],
)
def delete_rag_document(
    request: Request,
    document_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db_dep),
) -> Response:
    try:
        request.app.state.rag_service.delete_document(db, document_id, user.id, user.role)
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@rag_router.post("/search", response_model=list[RagSearchResultDto], dependencies=[Depends(require_csrf)])
def search_rag_documents(
    request: Request,
    payload: RagSearchRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db_dep),
) -> list[RagSearchResultDto]:
    request.app.state.metrics.inc("rag_queries")
    try:
        hits = request.app.state.rag_service.search(
            db,
            user_id=user.id,
            username=user.username,
            role=user.role,
            query=payload.query,
            top_k=payload.top_k,
            min_score=payload.min_score,
        )
    except RagQueryBlockedError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except RagInspectionError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc
    except ProviderError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc
    return [RagSearchResultDto.model_validate(asdict(h)) for h in hits]


@tools_router.get("", response_model=list[ToolDefinitionDto])
def list_tools(
    request: Request,
    _user: User = Depends(get_current_user),
) -> list[ToolDefinitionDto]:
    defs = request.app.state.tool_registry.definitions()
    return [ToolDefinitionDto.model_validate(asdict(d)) for d in defs]


@tools_router.post("/evaluate", response_model=ToolDecisionDto, dependencies=[Depends(require_csrf)])
def evaluate_tool(
    request: Request,
    payload: ToolEvaluateRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db_dep),
) -> ToolDecisionDto:
    decision = request.app.state.tool_registry.evaluate_and_execute(
        db,
        ToolCallRequest(id="api-eval", name=payload.tool_name, arguments=payload.arguments),
        user_id=user.id,
        user_role=user.role,
        request_blocked=False,
    )
    request.app.state.metrics.inc("tool_allowed" if decision.allowed else "tool_rejected")
    return ToolDecisionDto.model_validate(asdict(decision))
