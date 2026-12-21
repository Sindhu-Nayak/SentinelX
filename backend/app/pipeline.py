"""End-to-end hybrid telemetry ingestion pipeline."""
from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any, Optional
from uuid import uuid4

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.app.ml_engine import IsolationForestEngine
from backend.app.models import (
    Asset,
    DetectionEvent,
    Incident,
    IncidentEvent,
    LogEvent,
    Notification,
)
from backend.app.normalizer import LatencyTracker, normalize_event
from backend.detection_engine.rule_engine import RuleDetectionEngine
from backend.risk_scoring.risk_engine import DynamicRiskScorer


def _parse_iso(ts: str) -> datetime:
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return datetime.now(timezone.utc)


def _next_incident_code(db: Session) -> str:
    count = db.execute(select(func.count(Incident.id))).scalar_one() or 0
    return f"INC-{1001 + int(count)}"


def ingest_telemetry_event(
    db: Session,
    raw_payload: dict[str, Any],
    *,
    rules: RuleDetectionEngine,
    ml_engine: IsolationForestEngine,
    risk_scorer: DynamicRiskScorer,
    latency_tracker: LatencyTracker,
    create_incident_if_triggered: bool = True,
    commit: bool = True,
) -> dict[str, Any]:
    """Normalize, score (Rule + Isolation Forest + XAI + Risk), persist, and return payload."""
    t0 = time.perf_counter()

    normalized, features = normalize_event(raw_payload)
    hostname = normalized["asset"]
    asset = db.execute(select(Asset).where(Asset.hostname == hostname)).scalar_one_or_none()

    asset_crit = float(asset.criticality) if asset else float(normalized["asset_criticality"])
    normalized["asset_criticality"] = asset_crit

    rule_matches = rules.detect(normalized)
    anomaly_score, is_ml_anomaly, xai_attrs = ml_engine.score_and_explain(features)
    max_rule_score = max((float(m["score"]) for m in rule_matches), default=0.0)

    risk_result = risk_scorer.score(
        rule_score=max_rule_score,
        anomaly_score=anomaly_score,
        asset_criticality=asset_crit,
        privilege_escalation=1.0 if normalized["privilege_escalation"] else 0.0,
    )

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    latency_tracker.record(elapsed_ms)

    event_ts = _parse_iso(normalized["timestamp"])
    log_row = LogEvent(
        event_uid=normalized["event_uid"],
        event_id=normalized["event_id"],
        source=normalized["source"],
        asset_id=asset.id if asset else None,
        asset_hostname=hostname,
        source_ip=normalized["source_ip"],
        dest_ip=normalized["dest_ip"],
        username=normalized["username"],
        event_timestamp=event_ts,
        failed_login_count=normalized["failed_login_count"],
        bytes_out=normalized["bytes_out"],
        bytes_in=normalized["bytes_in"],
        privilege_escalation=normalized["privilege_escalation"],
        process_name=normalized["process_name"],
        command_line=normalized["command_line"],
        ipv6_malformed=normalized["ipv6_malformed"],
        severity=risk_result.severity,
        anomaly_score=anomaly_score,
        ingestion_latency_ms=elapsed_ms,
        raw_payload=raw_payload,
        normalized_payload=normalized,
        scenario_tag=normalized.get("scenario_tag"),
    )
    db.add(log_row)
    db.flush()

    if asset:
        asset.last_seen_at = datetime.now(timezone.utc)
        if risk_result.score > asset.risk_score:
            asset.risk_score = risk_result.score
        elif risk_result.score >= 60:
            asset.risk_score = max(asset.risk_score, risk_result.score)
        if not asset.quarantined:
            if asset.risk_score >= 80:
                asset.status = "COMPROMISED"
            elif asset.risk_score >= 55:
                asset.status = "ELEVATED"

    detection_rows: list[DetectionEvent] = []
    if rule_matches:
        for m in rule_matches:
            src_kind = "hybrid" if is_ml_anomaly else "rule"
            det = DetectionEvent(
                log_event_id=log_row.id,
                asset_id=asset.id if asset else None,
                rule_name=m["name"],
                detection_source=src_kind,
                technique_id=m["technique"],
                tactic=m["tactic"],
                rule_score=float(m["score"]),
                anomaly_score=anomaly_score,
                risk_score=risk_result.score,
                severity=risk_result.severity,
                xai_attributions=xai_attrs,
                policy_version=risk_result.policy_version,
                audit_tag=risk_result.audit_tag,
                rationale=risk_result.rationale,
            )
            db.add(det)
            detection_rows.append(det)
    elif is_ml_anomaly and risk_result.score >= 30:
        det = DetectionEvent(
            log_event_id=log_row.id,
            asset_id=asset.id if asset else None,
            rule_name="Isolation Forest behavioral anomaly",
            detection_source="ml",
            technique_id="T1048" if normalized["bytes_out"] > 500_000 else "T1078",
            tactic="Exfiltration" if normalized["bytes_out"] > 500_000 else "Defense Evasion",
            rule_score=0.0,
            anomaly_score=anomaly_score,
            risk_score=risk_result.score,
            severity=risk_result.severity,
            xai_attributions=xai_attrs,
            policy_version=risk_result.policy_version,
            audit_tag=risk_result.audit_tag,
            rationale=risk_result.rationale,
        )
        db.add(det)
        detection_rows.append(det)

    db.flush()

    created_incident: Optional[Incident] = None
    if create_incident_if_triggered and detection_rows:
        primary = detection_rows[0]
        # Avoid flooding duplicate open incidents for same scenario/asset within short burst:
        # update existing open incident if same asset + technique exists
        existing_inc = db.execute(
            select(Incident)
            .where(
                Incident.asset_hostname == hostname,
                Incident.primary_technique == primary.technique_id,
                Incident.status.in_(["Open", "Investigating"]),
            )
            .order_by(Incident.created_at.desc())
            .limit(1)
        ).scalar_one_or_none()

        if existing_inc and normalized.get("scenario_tag"):
            existing_inc.risk_score = max(existing_inc.risk_score, risk_result.score)
            existing_inc.severity = (
                "critical"
                if existing_inc.risk_score >= 80
                else "high"
                if existing_inc.risk_score >= 60
                else "medium"
                if existing_inc.risk_score >= 35
                else "low"
            )
            existing_inc.requires_escalation = existing_inc.risk_score >= 75
            existing_inc.xai_attributions = xai_attrs
            existing_inc.rationale = risk_result.rationale
            existing_inc.audit_tag = f"risk:{existing_inc.severity}:{existing_inc.risk_score}"
            existing_inc.updated_at = datetime.now(timezone.utc)
            db.add(
                IncidentEvent(
                    incident_id=existing_inc.id,
                    log_event_id=log_row.id,
                    detection_event_id=primary.id,
                    link_reason=f"correlated:{normalized.get('scenario_tag')}",
                )
            )
            created_incident = existing_inc
        else:
            inc_code = _next_incident_code(db)
            title = f"{primary.rule_name} on {hostname}"
            desc = (
                f"Detected {primary.detection_source.upper()} threat activity ({primary.technique_id} - "
                f"{primary.tactic}) originating from {normalized['source_ip']} targeting {hostname} "
                f"(user: {normalized['username']}). Isolation Forest anomaly score: {anomaly_score:.2f}."
            )
            created_incident = Incident(
                incident_code=inc_code,
                title=title,
                description=desc,
                asset_id=asset.id if asset else None,
                asset_hostname=hostname,
                source_ip=normalized["source_ip"],
                status="Open",
                severity=risk_result.severity,
                risk_score=risk_result.score,
                requires_escalation=risk_result.requires_escalation,
                policy_version=risk_result.policy_version,
                audit_tag=risk_result.audit_tag,
                rationale=risk_result.rationale,
                primary_technique=primary.technique_id,
                primary_tactic=primary.tactic,
                xai_attributions=xai_attrs,
                notes=[],
            )
            db.add(created_incident)
            db.flush()
            for det in detection_rows:
                db.add(
                    IncidentEvent(
                        incident_id=created_incident.id,
                        log_event_id=log_row.id,
                        detection_event_id=det.id,
                        link_reason=f"hybrid:{det.technique_id}",
                    )
                )
            if risk_result.severity in ("high", "critical"):
                db.add(
                    Notification(
                        title=f"[{risk_result.severity.upper()}] {inc_code}: {primary.technique_id}",
                        message=f"{title} from {normalized['source_ip']} (risk {risk_result.score}/100).",
                        severity=risk_result.severity,
                        category="incident",
                        incident_id=created_incident.id,
                    )
                )

    if commit:
        db.commit()
        db.refresh(log_row)
        if created_incident:
            db.refresh(created_incident)

    return {
        "event": normalized,
        "detections": [
            {
                "id": d.id,
                "name": d.rule_name,
                "source": d.detection_source,
                "technique": d.technique_id,
                "tactic": d.tactic,
                "score": d.rule_score,
                "anomaly_score": d.anomaly_score,
            }
            for d in detection_rows
        ],
        "ml": {
            "anomaly_score": anomaly_score,
            "is_anomaly": is_ml_anomaly,
            "threshold": ml_engine.threshold,
            "model_version": ml_engine.version,
            "xai_attributions": xai_attrs,
        },
        "risk": {
            "score": risk_result.score,
            "severity": risk_result.severity,
            "requires_escalation": risk_result.requires_escalation,
            "policy_version": risk_result.policy_version,
            "audit_tag": risk_result.audit_tag,
            "rationale": risk_result.rationale,
        },
        "latency_ms": elapsed_ms,
        "log_id": log_row.id,
        "incident": (
            {
                "id": created_incident.id,
                "incident_code": created_incident.incident_code,
                "title": created_incident.title,
                "status": created_incident.status,
                "severity": created_incident.severity,
                "risk_score": created_incident.risk_score,
                "primary_technique": created_incident.primary_technique,
            }
            if created_incident
            else None
        ),
        "topology_beam": {
            "from_ip": normalized["source_ip"],
            "to_asset": hostname,
            "severity": risk_result.severity,
            "technique": detection_rows[0].technique_id if detection_rows else None,
            "scenario_tag": normalized.get("scenario_tag"),
        },
        "uid": uuid4().hex[:8],
    }
