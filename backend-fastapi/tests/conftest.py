from __future__ import annotations

import base64
import os
from pathlib import Path

import pytest
from alembic.config import Config
from fastapi.testclient import TestClient

from alembic import command
from app.core.config import Settings
from app.core.enums import Role
from app.core.security import hash_password
from app.db.models import User
from app.db.seed import seed_policies_and_terms
from app.main import create_app

BACKEND_ROOT = Path(__file__).resolve().parent.parent


def _b64_key(seed_byte: int) -> str:
    return base64.b64encode(bytes([seed_byte]) * 32).decode("ascii")


@pytest.fixture()
def isolated_env(tmp_path: Path):
    db_file = tmp_path / "test_aegisai.db"
    db_url = f"sqlite:///{db_file.as_posix()}"

    alembic_cfg = Config(str(BACKEND_ROOT / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(BACKEND_ROOT / "alembic"))
    alembic_cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(alembic_cfg, "head")

    settings = Settings(
        environment="test",
        database_url=db_url,
        vault_key_b64=_b64_key(0x11),
        audit_hmac_key_b64=_b64_key(0x22),
        cookie_secure=False,
        rate_limit_enabled=True,
        rate_limit_login="5/minute",
        rate_limit_chat="60/minute",
        rate_limit_admin_heavy="20/minute",
    )
    app = create_app(settings)
    with app.state.session_factory() as db:
        seed_policies_and_terms(db)
        emp = User(
            username="test_employee",
            display_name="Test Employee",
            role=Role.EMPLOYEE.value,
            password_hash=hash_password("EmpTest#Synthetic2026"),
            enabled=True,
        )
        adm = User(
            username="test_admin",
            display_name="Test Admin",
            role=Role.SECURITY_ADMIN.value,
            password_hash=hash_password("AdmTest#Synthetic2026"),
            enabled=True,
        )
        db.add_all([emp, adm])
        db.commit()
        db.refresh(emp)
        db.refresh(adm)

    yield app, emp.id, adm.id


@pytest.fixture()
def client(isolated_env):
    app, _, _ = isolated_env
    with TestClient(app) as tc:
        yield tc


def csrf_headers(client: TestClient) -> dict[str, str]:
    resp = client.get("/api/auth/csrf")
    assert resp.status_code == 200
    data = resp.json()
    return {data["headerName"]: data["token"]}


def login_as(client: TestClient, username: str, password: str) -> dict[str, str]:
    headers = csrf_headers(client)
    resp = client.post(
        "/api/auth/login",
        json={"username": username, "password": password},
        headers=headers,
    )
    assert resp.status_code == 200, resp.text
    return csrf_headers(client)


def make_vault_key() -> bytes:
    return os.urandom(32)
