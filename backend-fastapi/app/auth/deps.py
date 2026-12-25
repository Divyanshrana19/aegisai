from __future__ import annotations

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.auth.service import AuthenticatedSession, AuthService
from app.core.config import Settings
from app.core.enums import Role
from app.db.models import User


def get_settings_dep(request: Request) -> Settings:
    return request.app.state.settings  # type: ignore[no-any-return]


def get_db_dep(request: Request):
    yield from request.app.state.get_db()


def get_auth_service(request: Request) -> AuthService:
    return request.app.state.auth_service  # type: ignore[no-any-return]


def get_optional_session(
    request: Request,
    db: Session = Depends(get_db_dep),
    settings: Settings = Depends(get_settings_dep),
    auth_service: AuthService = Depends(get_auth_service),
) -> AuthenticatedSession | None:
    raw = request.cookies.get(settings.session_cookie_name)
    return auth_service.resolve_session(db, raw)


def require_csrf(
    request: Request,
    settings: Settings = Depends(get_settings_dep),
    auth_service: AuthService = Depends(get_auth_service),
    auth_session: AuthenticatedSession | None = Depends(get_optional_session),
) -> None:
    header_token = request.headers.get(settings.csrf_header_name)
    cookie_token = request.cookies.get(settings.csrf_cookie_name)
    if not auth_service.verify_csrf(header_token, cookie_token, auth_session):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or missing CSRF token.",
        )


def get_current_user(
    auth_session: AuthenticatedSession | None = Depends(get_optional_session),
) -> User:
    if auth_session is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )
    return auth_session.user


def require_admin(user: User = Depends(get_current_user)) -> User:
    if user.role != Role.SECURITY_ADMIN.value:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator role required.",
        )
    return user
