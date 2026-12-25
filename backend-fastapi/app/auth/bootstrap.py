"""Explicit local account bootstrap CLI (no universal default passwords).

Usage (from backend-fastapi/ with .venv active):
  python -m app.auth.bootstrap --username secadmin --role SECURITY_ADMIN --display-name "Security Admin"
  python -m app.auth.bootstrap --username employee --role EMPLOYEE --display-name "Workspace Employee"

Reads password from --password-env <ENV_VAR> (preferred for automation) or interactive getpass prompt.
Never logs or prints plaintext passwords.
"""
from __future__ import annotations

import argparse
import getpass
import os
import sys

from sqlalchemy import select

from app.core.config import get_settings
from app.core.enums import Role
from app.core.security import hash_password
from app.db.models import User
from app.db.seed import seed_policies_and_terms
from app.db.session import build_engine, build_sessionmaker


def _validate_password(password: str) -> None:
    if len(password) < 12:
        raise SystemExit("Error: Password must be at least 12 characters long.")


def upsert_user(
    username: str,
    display_name: str,
    role: Role,
    password: str,
    database_url: str | None = None,
) -> tuple[str, int]:
    _validate_password(password)
    settings = get_settings()
    engine = build_engine(database_url or settings.resolved_database_url())
    session_factory = build_sessionmaker(engine)
    with session_factory() as db:
        seed_policies_and_terms(db)
        existing = db.scalar(select(User).where(User.username == username))
        pw_hash = hash_password(password)
        if existing is not None:
            existing.display_name = display_name
            existing.role = role.value
            existing.password_hash = pw_hash
            existing.enabled = True
            db.commit()
            return "UPDATED", existing.id
        user = User(
            username=username,
            display_name=display_name,
            role=role.value,
            password_hash=pw_hash,
            enabled=True,
        )
        db.add(user)
        db.commit()
        db.refresh(user)
        return "CREATED", user.id


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Provision a local AegisAI account safely (Argon2id).")
    parser.add_argument("--username", required=True, help="Account username (3-64 chars)")
    parser.add_argument("--display-name", required=True, help="Display name shown in UI")
    parser.add_argument("--role", required=True, choices=[r.value for r in Role])
    parser.add_argument(
        "--password-env",
        default=None,
        help="Optional project-local env var name containing the password (never logged).",
    )
    args = parser.parse_args(argv)

    username = args.username.strip()
    if len(username) < 3 or len(username) > 64:
        print("Error: Username must be between 3 and 64 characters.", file=sys.stderr)
        return 1

    if args.password_env:
        pw = os.environ.get(args.password_env, "")
        if not pw:
            print(f"Error: Environment variable {args.password_env} is empty or unset.", file=sys.stderr)
            return 1
    else:
        pw = getpass.getpass(f"Password for '{username}' (min 12 chars): ")
        confirm = getpass.getpass("Confirm password: ")
        if pw != confirm:
            print("Error: Passwords do not match.", file=sys.stderr)
            return 1

    action, user_id = upsert_user(
        username=username,
        display_name=args.display_name.strip(),
        role=Role(args.role),
        password=pw,
    )
    print(f"{action} user id={user_id} username={username} role={args.role} (Argon2id hashed).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
