from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from app.auth.deps import (
    get_auth_service,
    get_current_user,
    get_db_dep,
    get_optional_session,
    get_settings_dep,
    require_csrf,
)
from app.auth.schemas import CsrfInfo, LoginRequest, UserInfo
from app.auth.service import AuthenticatedSession, AuthService
from app.core.config import Settings
from app.core.security import generate_opaque_token
from app.db.models import User

router = APIRouter(prefix="/api/auth", tags=["auth"])


@router.get("/csrf", response_model=CsrfInfo)
def get_csrf_token(
    request: Request,
    response: Response,
    db: Session = Depends(get_db_dep),
    settings: Settings = Depends(get_settings_dep),
    auth_service: AuthService = Depends(get_auth_service),
    auth_session: AuthenticatedSession | None = Depends(get_optional_session),
) -> CsrfInfo:
    if auth_session is not None:
        token = auth_service.rotate_csrf_for_session(db, auth_session.session)
    else:
        existing = request.cookies.get(settings.csrf_cookie_name)
        token = existing if existing and len(existing) >= 16 else generate_opaque_token(24)

    response.set_cookie(
        key=settings.csrf_cookie_name,
        value=token,
        httponly=False,
        secure=settings.cookie_secure,
        samesite="lax",
        path="/",
    )
    return CsrfInfo(
        header_name=settings.csrf_header_name,
        parameter_name="_csrf",
        token=token,
    )


@router.post("/login", response_model=UserInfo, dependencies=[Depends(require_csrf)])
def login(
    request: Request,
    payload: LoginRequest,
    response: Response,
    db: Session = Depends(get_db_dep),
    settings: Settings = Depends(get_settings_dep),
    auth_service: AuthService = Depends(get_auth_service),
) -> UserInfo:
    limiter = request.app.state.limiter
    if settings.rate_limit_enabled and limiter is not None:
        # Enforce login rate limit using slowapi helper
        _check_rate_limit(request, limiter, settings.rate_limit_login, "login")

    prev_token = request.cookies.get(settings.session_cookie_name)
    try:
        user, raw_session, raw_csrf = auth_service.authenticate_and_create_session(
            db, payload.username, payload.password, previous_raw_token=prev_token
        )
    except PermissionError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
        ) from exc

    response.set_cookie(
        key=settings.session_cookie_name,
        value=raw_session,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
        path="/",
        max_age=settings.session_absolute_seconds,
    )
    response.set_cookie(
        key=settings.csrf_cookie_name,
        value=raw_csrf,
        httponly=False,
        secure=settings.cookie_secure,
        samesite="lax",
        path="/",
    )
    return UserInfo.model_validate(user)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT, dependencies=[Depends(require_csrf)])
def logout(
    request: Request,
    response: Response,
    db: Session = Depends(get_db_dep),
    settings: Settings = Depends(get_settings_dep),
    auth_service: AuthService = Depends(get_auth_service),
) -> Response:
    auth_service.revoke_session(db, request.cookies.get(settings.session_cookie_name))
    response.delete_cookie(key=settings.session_cookie_name, path="/")
    response.delete_cookie(key=settings.csrf_cookie_name, path="/")
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/me", response_model=UserInfo)
def me(user: User = Depends(get_current_user)) -> UserInfo:
    return UserInfo.model_validate(user)


def _check_rate_limit(request: Request, limiter, limit_spec: str, bucket: str) -> None:
    from limits import parse

    client_host = request.client.host if request.client else "unknown"
    key = f"{bucket}:{client_host}"
    item = parse(limit_spec)
    if not limiter._limiter.hit(item, key):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many requests. Please wait and retry.",
        )
