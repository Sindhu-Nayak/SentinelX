"""Tests for approval-gated SOAR, Red-Team Simulator, incident lifecycle, and PDF/CSV exports."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from backend.app.main import app


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def login(client: TestClient, email: str, password: str) -> str:
    res = client.post("/api/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200
    return res.json()["access_token"]


def test_soar_approval_gate_and_quarantine(client):
    viewer_tok = login(client, "viewer@sentinelx.local", "Viewer@SentinelX1!")
    analyst_tok = login(client, "analyst@sentinelx.local", "Analyst@SentinelX1!")
    admin_tok = login(client, "admin@sentinelx.local", "Admin@SentinelX1!")

    # Viewer cannot request SOAR
    r_v = client.post(
        "/api/soar/request",
        json={"kind": "ISOLATE_HOST", "target": "ENG-BUILD-02"},
        headers={"Authorization": f"Bearer {viewer_tok}"},
    )
    assert r_v.status_code == 403

    # Analyst requests SOAR
    r_req = client.post(
        "/api/soar/request",
        json={"kind": "ISOLATE_HOST", "target": "ENG-BUILD-02", "reason": "Test quarantine"},
        headers={"Authorization": f"Bearer {analyst_tok}"},
    )
    assert r_req.status_code == 200
    action_id = r_req.json()["id"]
    assert r_req.json()["status"] == "PENDING_APPROVAL"

    # Analyst CANNOT approve (403)
    r_forbid = client.post(
        f"/api/soar/{action_id}/approve",
        headers={"Authorization": f"Bearer {analyst_tok}"},
    )
    assert r_forbid.status_code == 403

    # Admin approves -> host becomes quarantined
    r_app = client.post(
        f"/api/soar/{action_id}/approve",
        headers={"Authorization": f"Bearer {admin_tok}"},
    )
    assert r_app.status_code == 200
    assert r_app.json()["status"] == "EXECUTED"

    assets = client.get("/api/assets", headers={"Authorization": f"Bearer {admin_tok}"}).json()["assets"]
    eng = next(a for a in assets if a["hostname"] == "ENG-BUILD-02")
    assert eng["quarantined"] is True

    # Admin rolls back -> host unquarantined
    r_rb = client.post(
        f"/api/soar/{action_id}/rollback",
        headers={"Authorization": f"Bearer {admin_tok}"},
    )
    assert r_rb.status_code == 200
    assert r_rb.json()["status"] == "ROLLED_BACK"

    assets_after = client.get("/api/assets", headers={"Authorization": f"Bearer {admin_tok}"}).json()["assets"]
    eng_after = next(a for a in assets_after if a["hostname"] == "ENG-BUILD-02")
    assert eng_after["quarantined"] is False


def test_simulator_all_four_scenarios_sync(client):
    analyst_tok = login(client, "analyst@sentinelx.local", "Analyst@SentinelX1!")
    for scen in ("brute_force_storm", "lateral_movement", "zero_day_exfiltration", "malformed_ipv6_burst"):
        res = client.post(
            f"/api/simulator/launch/{scen}?sync=true",
            headers={"Authorization": f"Bearer {analyst_tok}"},
        )
        assert res.status_code == 200, res.text
        data = res.json()
        assert data["status"] == "completed"
        assert data["events_generated"] == 4


def test_forensic_pdf_and_csv_exports(client):
    tok = login(client, "viewer@sentinelx.local", "Viewer@SentinelX1!")
    incidents = client.get("/api/incidents", headers={"Authorization": f"Bearer {tok}"}).json()
    assert len(incidents) >= 1
    inc_id = incidents[0]["id"]

    pdf_res = client.get(f"/api/reports/incident/{inc_id}/pdf", headers={"Authorization": f"Bearer {tok}"})
    assert pdf_res.status_code == 200
    assert pdf_res.headers["content-type"].startswith("application/pdf")
    assert pdf_res.content.startswith(b"%PDF-")

    csv_res = client.get("/api/reports/logs/csv", headers={"Authorization": f"Bearer {tok}"})
    assert csv_res.status_code == 200
    assert "event_uid,event_timestamp" in csv_res.text


def test_mitre_matrix_and_websocket_connect(client):
    tok = login(client, "viewer@sentinelx.local", "Viewer@SentinelX1!")
    mitre = client.get("/api/mitre/matrix", headers={"Authorization": f"Bearer {tok}"}).json()
    tids = {t["technique_id"] for t in mitre["techniques"]}
    assert {"T1110", "T1078", "T1021", "T1048", "T1059"}.issubset(tids)

    with client.websocket_connect("/ws/telemetry") as ws:
        hello = ws.receive_json()
        assert hello["type"] == "connected"
        ws.send_text("ping")
        pong = ws.receive_json()
        assert pong["type"] == "pong"


def test_custom_live_event_injector_and_rbac(client):
    viewer_tok = login(client, "viewer@sentinelx.local", "Viewer@SentinelX1!")
    analyst_tok = login(client, "analyst@sentinelx.local", "Analyst@SentinelX1!")

    # Viewer MUST get 403
    denied = client.post(
        "/api/simulator/inject",
        json={
            "asset_hostname": "AUTH-GW-01",
            "source_ip": "185.220.101.44",
            "event_id": "4625",
            "failed_logins": 12,
            "bytes_out_mb": 4.2,
            "off_hours": True,
        },
        headers={"Authorization": f"Bearer {viewer_tok}"},
    )
    assert denied.status_code == 403

    # Analyst custom attack injection with malformed IPv6 string
    res = client.post(
        "/api/simulator/inject",
        json={
            "asset_hostname": "PG-VAULT-01",
            "source_ip": "2001:db8:::bad::ip",
            "event_id": "4672",
            "failed_logins": 8,
            "bytes_out_mb": 12.5,
            "off_hours": True,
            "message": "Unscripted live HOD demo injection",
        },
        headers={"Authorization": f"Bearer {analyst_tok}"},
    )
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["normalized_event"]["ipv6_malformed"] is True
    assert body["normalized_event"]["asset"] == "PG-VAULT-01"
    assert body["ml_anomaly_score"] >= 0.5
    assert len(body["xai_attributions"]) >= 1
    assert body["risk"]["severity"] in ("high", "critical")
    assert body["risk"]["policy_version"] == "risk-v1"
    assert body["mitre_technique"] is not None
    assert body["incident_id"] is not None
