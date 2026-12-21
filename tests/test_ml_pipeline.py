"""Tests for Stage 2: Normalizer resilience, real Isolation Forest metrics, XAI, and retrain RBAC."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.normalizer import normalize_event


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def login(client: TestClient, email: str, password: str) -> str:
    res = client.post("/api/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200
    return res.json()["access_token"]


def test_normalizer_handles_windows_and_malformed_ipv6():
    norm, vec = normalize_event({
        "event_id": "4625",
        "asset": "AUTH-GW-01",
        "source_ip": "2001:db8:::9999::bad",
        "failed_login_count": 12,
        "bytes_out": 2_500_000,
        "command_line": "powershell.exe -EncodedCommand ABC",
    })
    assert norm["ipv6_malformed"] is True
    assert norm["event_id"] == "4625"
    assert norm["suspicious_cmd"] is True
    assert norm["timestamp"].endswith("+00:00")
    assert vec.shape == (7,)


def test_isolation_forest_meets_quality_targets(client):
    tok = login(client, "viewer@sentinelx.local", "Viewer@SentinelX1!")
    res = client.get("/api/ml/metrics", headers={"Authorization": f"Bearer {tok}"})
    assert res.status_code == 200
    m = res.json()["active_model"]
    assert 0.90 <= m["f1_score"] < 1.0, f"F1 out of realistic bounds: {m}"
    assert 0.0 < m["fpr"] < 0.03, f"FPR out of realistic bounds: {m}"
    assert m["precision"] >= 0.90
    assert m["recall"] >= 0.85
    assert len(m["score_histogram"]) == 10


def test_telemetry_ingest_produces_xai_and_risk_metadata(client):
    analyst_tok = login(client, "analyst@sentinelx.local", "Analyst@SentinelX1!")
    viewer_tok = login(client, "viewer@sentinelx.local", "Viewer@SentinelX1!")

    # Viewer cannot ingest telemetry
    denied = client.post(
        "/api/telemetry",
        json={"event_id": "4625", "asset": "AUTH-GW-01"},
        headers={"Authorization": f"Bearer {viewer_tok}"},
    )
    assert denied.status_code == 403

    res = client.post(
        "/api/telemetry",
        json={
            "event_id": "4625",
            "asset": "DC-PRIMARY-01",
            "source_ip": "2001:db8:::bad::1",
            "failed_login_count": 18,
            "bytes_out": 3_400_000,
            "privilege_escalation": True,
        },
        headers={"Authorization": f"Bearer {analyst_tok}"},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["event"]["ipv6_malformed"] is True
    assert body["ml"]["anomaly_score"] >= 0.5
    assert len(body["ml"]["xai_attributions"]) >= 1
    assert body["risk"]["severity"] in ("high", "critical")
    assert body["risk"]["policy_version"] == "risk-v1"
    assert len(body["detections"]) >= 2


def test_ml_retrain_is_admin_only(client):
    analyst_tok = login(client, "analyst@sentinelx.local", "Analyst@SentinelX1!")
    admin_tok = login(client, "admin@sentinelx.local", "Admin@SentinelX1!")

    denied = client.post(
        "/api/ml/retrain",
        json={"contamination": 0.05, "n_estimators": 100},
        headers={"Authorization": f"Bearer {analyst_tok}"},
    )
    assert denied.status_code == 403

    ok = client.post(
        "/api/ml/retrain",
        json={"contamination": 0.03, "n_estimators": 120, "seed": 42},
        headers={"Authorization": f"Bearer {admin_tok}"},
    )
    assert ok.status_code == 200
    assert ok.json()["active_model"]["f1_score"] >= 0.90
