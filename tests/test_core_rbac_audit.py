"""Tests for Stage 1: 12-table 3NF schema, scrypt+JWT RBAC, seeding, and SHA-256 audit ledger."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import inspect

from backend.app.database import engine
from backend.app.main import app
from backend.app.security import hash_password, verify_password

EXPECTED_TABLES = {
    "users",
    "roles",
    "user_roles",
    "assets",
    "log_events",
    "detection_events",
    "incidents",
    "incident_events",
    "response_actions",
    "notifications",
    "audit_logs",
    "model_versions",
}


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def login(client: TestClient, email: str, password: str) -> str:
    res = client.post("/api/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200, res.text
    return res.json()["access_token"]


def test_scrypt_password_hashing():
    encoded = hash_password("SentinelX!Test123")
    assert encoded.startswith("scrypt$")
    assert verify_password("SentinelX!Test123", encoded) is True
    assert verify_password("WrongPassword", encoded) is False


def test_all_12_normalized_tables_exist(client):
    tables = set(inspect(engine).get_table_names())
    assert EXPECTED_TABLES.issubset(tables), f"Missing tables: {EXPECTED_TABLES - tables}"


def test_health_and_static_ui(client):
    r_health = client.get("/api/health")
    assert r_health.status_code == 200
    assert r_health.json()["status"] == "ok"

    r_ui = client.get("/")
    assert r_ui.status_code == 200
    assert "SentinelX" in r_ui.text
    assert "styles.css" in r_ui.text


def test_demo_logins_and_rbac_me(client):
    for email, pw, expected_role in [
        ("admin@sentinelx.local", "Admin@SentinelX1!", "Administrator"),
        ("analyst@sentinelx.local", "Analyst@SentinelX1!", "SOC Analyst"),
        ("viewer@sentinelx.local", "Viewer@SentinelX1!", "Viewer"),
    ]:
        token = login(client, email, pw)
        me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert me.status_code == 200
        assert me.json()["role"] == expected_role

    # Unauthenticated request rejected
    unauth = client.get("/api/overview")
    assert unauth.status_code == 401

    # Invalid password rejected
    bad = client.post("/api/auth/login", json={"email": "admin@sentinelx.local", "password": "nope"})
    assert bad.status_code == 401


def test_seeded_8_enterprise_assets(client):
    token = login(client, "viewer@sentinelx.local", "Viewer@SentinelX1!")
    res = client.get("/api/assets", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 200
    hostnames = {a["hostname"] for a in res.json()["assets"]}
    expected = {
        "DC-PRIMARY-01",
        "AUTH-GW-01",
        "PG-VAULT-01",
        "FIN-WS-04",
        "ENG-BUILD-02",
        "SOC-CONSOLE-01",
        "EDGE-FW-01",
        "API-PROD-01",
    }
    assert expected.issubset(hostnames)


def test_audit_chain_verify_and_tamper_detection(client):
    viewer_tok = login(client, "viewer@sentinelx.local", "Viewer@SentinelX1!")
    admin_tok = login(client, "admin@sentinelx.local", "Admin@SentinelX1!")

    # Chain valid
    ver = client.get("/api/audit/verify", headers={"Authorization": f"Bearer {viewer_tok}"})
    assert ver.status_code == 200
    assert ver.json()["valid"] is True
    assert ver.json()["total_entries"] >= 6

    # Viewer forbidden from tamper-check endpoint
    forbid = client.post("/api/audit/simulate-tamper-check", headers={"Authorization": f"Bearer {viewer_tok}"})
    assert forbid.status_code == 403

    # Admin proves tamper detection without mutating DB
    tamper = client.post("/api/audit/simulate-tamper-check", headers={"Authorization": f"Bearer {admin_tok}"})
    assert tamper.status_code == 200
    body = tamper.json()
    assert body["tamper_detected"] is True
    assert body["db_mutated"] is False
    assert body["tampered_verification"]["valid"] is False

    # DB chain still intact afterward
    after = client.get("/api/audit/verify", headers={"Authorization": f"Bearer {viewer_tok}"})
    assert after.json()["valid"] is True
