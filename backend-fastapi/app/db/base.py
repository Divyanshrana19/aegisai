from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import BigInteger, Integer
from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    """Shared SQLAlchemy 2.x declarative base."""


# Portable autoincrement PK: BIGSERIAL on PostgreSQL, INTEGER PRIMARY KEY on SQLite
PK_BIGINT = BigInteger().with_variant(Integer(), "sqlite")


def utcnow() -> datetime:
    return datetime.now(UTC)
