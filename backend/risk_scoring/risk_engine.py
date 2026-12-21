"""Deterministic, explainable risk score used by the API and tests."""
from dataclasses import dataclass


@dataclass
class RiskResult:
    score: int
    severity: str
    requires_escalation: bool
    policy_version: str
    audit_tag: str
    rationale: str


class DynamicRiskScorer:
    def score(self, *, rule_score: float = 0, anomaly_score: float = 0,
              asset_criticality: float = 0.5, privilege_escalation: float = 0) -> RiskResult:
        raw = 52 * rule_score + 25 * anomaly_score + 13 * asset_criticality + 10 * privilege_escalation
        value = max(0, min(100, round(raw)))
        severity = "critical" if value >= 80 else "high" if value >= 60 else "medium" if value >= 35 else "low"
        return RiskResult(value, severity, value >= 75, "risk-v1", f"risk:{severity}:{value}",
                          f"rule={rule_score:.2f}; anomaly={anomaly_score:.2f}; asset_criticality={asset_criticality:.2f}")
