from __future__ import annotations

import base64
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from app.core.config import Settings
from app.core.security import sha256_hex
from app.db.models import SessionRecord
from app.main import create_app
from tests.conftest import csrf_headers, login_as


def test_health_probes_reveal_no_secrets(client):
    live = client.get("/health/live")
    assert live.status_code == 200
    assert live.json() == {"status": "ok"}

    ready = client.get("/health/ready")
    assert ready.status_code == 200
    assert ready.json()["status"] == "ready"
    assert ready.json()["defaultProvider"] == "MOCK_LLM"
    assert "sqlite" not in ready.text.lower()
    assert "postgres" not in ready.text.lower()

    api_health = client.get("/api/health")
    assert api_health.status_code == 200
    assert api_health.headers.get("x-content-type-options") == "nosniff"
    assert api_health.headers.get("x-frame-options") == "DENY"


def test_distinct_keys_enforced_at_startup(tmp_path):
    same_key = base64.b64encode(b"\x42" * 32).decode("ascii")
    bad = Settings(
        database_url=f"sqlite:///{(tmp_path / 'k.db').as_posix()}",
        vault_key_b64=same_key,
        audit_hmac_key_b64=same_key,
    )
    with pytest.raises(ValueError, match="distinct"):
        create_app(bad)


def test_auth_lifecycle_csrf_rotation_and_hashed_sessions(isolated_env, client):
    app, _, _ = isolated_env

    # Unauthenticated access rejected
    assert client.get("/api/auth/me").status_code == 401
    assert client.get("/api/overview/summary").status_code == 401

    # Login without CSRF rejected
    no_csrf = client.post("/api/auth/login", json={"username": "test_employee", "password": "EmpTest#Synthetic2026"})
    assert no_csrf.status_code == 403

    # Wrong password rejected
    h = csrf_headers(client)
    bad = client.post("/api/auth/login", json={"username": "test_employee", "password": "wrong-password"}, headers=h)
    assert bad.status_code == 401

    # Valid login sets HttpOnly session cookie & stores only SHA-256 hash in DB
    h2 = login_as(client, "test_employee", "EmpTest#Synthetic2026")
    raw_cookie = client.cookies.get("aegisai_session")
    assert raw_cookie is not None
    with app.state.session_factory() as db:
        rows = list(db.scalars(select(SessionRecord)).all())
        assert len(rows) == 1
        assert rows[0].token_hash != raw_cookie
        assert rows[0].token_hash == sha256_hex(raw_cookie)

    me = client.get("/api/auth/me")
    assert me.status_code == 200
    assert me.json()["role"] == "EMPLOYEE"

    # Session rotation: logging in again revokes the previous session
    login_as(client, "test_employee", "EmpTest#Synthetic2026")
    with app.state.session_factory() as db:
        rows = list(db.scalars(select(SessionRecord).order_by(SessionRecord.id)).all())
        assert len(rows) == 2
        assert rows[0].revoked_at is not None
        assert rows[1].revoked_at is None

    # Logout revokes current session
    h3 = csrf_headers(client)
    out = client.post("/api/auth/logout", headers=h3)
    assert out.status_code == 204
    assert client.get("/api/auth/me").status_code == 401
    assert h2 != h3


def test_expired_session_rejected(isolated_env, client):
    app, _, _ = isolated_env
    login_as(client, "test_employee", "EmpTest#Synthetic2026")
    with app.state.session_factory() as db:
        rec = db.scalar(select(SessionRecord))
        assert rec is not None
        rec.expires_at = datetime.now(UTC) - timedelta(seconds=5)
        db.commit()
    assert client.get("/api/auth/me").status_code == 401


def test_rbac_blocks_employee_from_admin_endpoints(client):
    h = login_as(client, "test_employee", "EmpTest#Synthetic2026")
    assert client.get("/api/admin/policies").status_code == 403
    assert client.get("/api/admin/restricted-terms").status_code == 403
    assert client.get("/api/admin/audit").status_code == 403
    assert client.get("/api/admin/canary/scenarios").status_code == 403
    assert client.post("/api/admin/canary/run", json={"scenarioId": "C-01"}, headers=h).status_code == 403
    assert client.get("/api/admin/benchmark/results").status_code == 403


def test_admin_policy_and_restricted_term_crud_affects_live_gateway(client):
    h = login_as(client, "test_admin", "AdmTest#Synthetic2026")
    policies = client.get("/api/admin/policies").json()
    assert len(policies) == 18

    # Add restricted term -> verify live BLOCK
    created = client.post(
        "/api/admin/restricted-terms",
        json={
            "term": "SYNTHETIC_CODENAME_OMEGA",
            "matchMode": "EXACT",
            "action": "BLOCK",
            "enabled": True,
            "description": "Test rule",
        },
        headers=h,
    )
    assert created.status_code == 201
    term_id = created.json()["id"]

    blocked = client.post("/api/chat", json={"prompt": "Discuss SYNTHETIC_CODENAME_OMEGA now."}, headers=h)
    assert blocked.status_code == 200
    assert blocked.json()["verdict"] == "BLOCK"
    assert blocked.json()["providerInvoked"] is False

    # Update to MASK -> verify live MASK
    upd = client.put(
        f"/api/admin/restricted-terms/{term_id}",
        json={"action": "MASK", "enabled": True, "description": "Downgraded to mask"},
        headers=h,
    )
    assert upd.status_code == 200
    masked = client.post("/api/chat", json={"prompt": "Discuss SYNTHETIC_CODENAME_OMEGA now."}, headers=h)
    assert masked.status_code == 200
    assert masked.json()["verdict"] == "MASK"
    assert "SYNTHETIC_CODENAME_OMEGA" not in masked.json()["serializedOutboundPayload"]

    # Delete term -> verify clean ALLOW
    assert client.delete(f"/api/admin/restricted-terms/{term_id}", headers=h).status_code == 204
    clean = client.post("/api/chat", json={"prompt": "Discuss SYNTHETIC_CODENAME_OMEGA now."}, headers=h)
    assert clean.status_code == 200
    assert clean.json()["verdict"] == "ALLOW"


def test_oversized_body_and_malformed_requests_rejected(client):
    h = login_as(client, "test_employee", "EmpTest#Synthetic2026")
    big = client.post("/api/chat", content="{" + '"prompt":"' + ("A" * 3_200_000) + '"}', headers={**h, "Content-Type": "application/json"})
    assert big.status_code == 413

    empty = client.post("/api/chat", json={"prompt": "   "}, headers=h)
    assert empty.status_code == 400


def test_login_rate_limiting_enforced(client):
    h = csrf_headers(client)
    statuses = [
        client.post("/api/auth/login", json={"username": "no_such", "password": "wrong-password"}, headers=h).status_code
        for _ in range(6)
    ]
    assert 429 in statuses
