"""Domain module contract tests preserving existing SentinelX engine APIs."""
from backend.detection_engine.rule_engine import RuleDetectionEngine
from backend.response_engine.soar_dispatcher import SimulatedSOARDispatcher
from backend.risk_scoring.risk_engine import DynamicRiskScorer


def test_rule_engine_mitre_techniques():
    engine = RuleDetectionEngine()
    hits = engine.detect({
        "event_id": "4625",
        "failed_login_count": 10,
        "privilege_escalation": True,
        "bytes_out": 2_000_000,
    })
    techs = {h["technique"] for h in hits}
    assert {"T1110", "T1078", "T1048"}.issubset(techs)

    lat_hits = engine.detect({"event_id": "5140"})
    assert any(h["technique"] == "T1021" for h in lat_hits)

    cmd_hits = engine.detect({"event_id": "4688", "command_line": "powershell.exe -EncodedCommand ABC"})
    assert any(h["technique"] == "T1059" for h in cmd_hits)


def test_dynamic_risk_scorer_contract():
    scorer = DynamicRiskScorer()
    res = scorer.score(rule_score=0.95, anomaly_score=0.9, asset_criticality=0.95, privilege_escalation=1.0)
    assert 80 <= res.score <= 100
    assert res.severity == "critical"
    assert res.requires_escalation is True
    assert res.policy_version == "risk-v1"
    assert res.audit_tag.startswith("risk:critical:")
    assert "rule=" in res.rationale


def test_simulated_soar_dispatcher_lifecycle():
    dispatcher = SimulatedSOARDispatcher()
    act = dispatcher.request("ISOLATE_HOST", "DC-PRIMARY-01")
    assert act.status == "PENDING_APPROVAL"
    approved = dispatcher.approve(act.id)
    assert approved.status == "EXECUTED"
    rolled = dispatcher.rollback(act.id)
    assert rolled.status == "ROLLED_BACK"
