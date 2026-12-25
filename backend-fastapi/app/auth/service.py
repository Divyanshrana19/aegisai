from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.security import (
    constant_time_equals,
    generate_opaque_token,
    sha256_hex,
    verify_password,
)
from app.db.models import SessionRecord, User


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


@dataclass(frozen=True)
class AuthenticatedSession:
    user: User
    session: SessionRecord


class AuthService:
    """Server-side opaque session lifecycle using SHA-256 token hashes in DB."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    def authenticate_and_create_session(
        self,
        db: Session,
        username: str,
        password: str,
        previous_raw_token: str | None = None,
    ) -> tuple[User, str, str]:
        clean_username = username.strip()
        user = db.scalar(select(User).where(User.username == clean_username))
        if user is None or not user.enabled or not verify_password(password, user.password_hash):
            raise PermissionError("Invalid username or password.")

        now = datetime.now(UTC)
        # Session fixation protection: revoke any pre-existing session cookie before issuing a new one
        if previous_raw_token:
            prev_hash = sha256_hex(previous_raw_token)
            prev = db.scalar(select(SessionRecord).where(SessionRecord.token_hash == prev_hash))
            if prev is not None and prev.revoked_at is None:
                prev.revoked_at = now

        raw_session_token = generate_opaque_token(32)
        raw_csrf_token = generate_opaque_token(24)
        expires_at = now + timedelta(seconds=self._settings.session_absolute_seconds)

        db.add(
            SessionRecord(
                token_hash=sha256_hex(raw_session_token),
                csrf_token_hash=sha256_hex(raw_csrf_token),
                user_id=user.id,
                created_at=now,
                last_seen_at=now,
                expires_at=expires_at,
                revoked_at=None,
            )
        )
        db.commit()
        return user, raw_session_token, raw_csrf_token

    def resolve_session(self, db: Session, raw_session_token: str | None) -> AuthenticatedSession | None:
        if not raw_session_token:
            return None
        token_hash = sha256_hex(raw_session_token)
        rec = db.scalar(select(SessionRecord).where(SessionRecord.token_hash == token_hash))
        if rec is None or rec.revoked_at is not None:
            return None

        now = datetime.now(UTC)
        expires_at = _as_utc(rec.expires_at)
        last_seen_at = _as_utc(rec.last_seen_at)
        idle_limit = last_seen_at + timedelta(seconds=self._settings.session_idle_seconds)

        if now >= expires_at or now >= idle_limit:
            rec.revoked_at = now
            db.commit()
            return None

        user = db.get(User, rec.user_id)
        if user is None or not user.enabled:
            rec.revoked_at = now
            db.commit()
            return None

        # Update idle tracking lazily (avoid unnecessary DB writes on bursts < 15s)
        if (now - last_seen_at).total_seconds() >= 15:
            rec.last_seen_at = now
            db.commit()

        return AuthenticatedSession(user=user, session=rec)

    def revoke_session(self, db: Session, raw_session_token: str | None) -> None:
        if not raw_session_token:
            return
        token_hash = sha256_hex(raw_session_token)
        rec = db.scalar(select(SessionRecord).where(SessionRecord.token_hash == token_hash))
        if rec is not None and rec.revoked_at is None:
            rec.revoked_at = datetime.now(UTC)
            db.commit()

    def rotate_csrf_for_session(self, db: Session, session: SessionRecord) -> str:
        raw_csrf = generate_opaque_token(24)
        session.csrf_token_hash = sha256_hex(raw_csrf)
        db.commit()
        return raw_csrf

    def verify_csrf(
        self,
        header_token: str | None,
        cookie_token: str | None,
        auth_session: AuthenticatedSession | None,
    ) -> bool:
        if not header_token or not cookie_token:
            return False
        if not constant_time_equals(header_token, cookie_token):
            return False
        if auth_session is not None:
            return constant_time_equals(sha256_hex(header_token), auth_session.session.csrf_token_hash)
        return True
