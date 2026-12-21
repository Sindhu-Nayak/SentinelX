"""SentinelX Tactical SOC API & self-contained static command center entry point."""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from fastapi import (
    BackgroundTasks,
    Depends,
    FastAPI,
    HTTPException,
    Query,
    WebSocket,
    WebSocketDisconnect,
    status,
)
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import desc, func, or_, select
from sqlalchemy.orm import Session, joinedload

from backend.app.audit import append_audit, simulate_tamper_check, verify_chain
from backend.app.database import SessionLocal, get_db, init_db
from backend.app.exports import generate_incident_pdf, generate_logs_csv
from backend.app.ml_engine import IsolationForestEngine
from backend.app.models import (
    Asset,
    AuditLog,
    DetectionEvent,
    Incident,
    IncidentEvent,
    LogEvent,
    ModelVersion,
    Notification,
    ResponseAction,
    Role,
    User,
    UserRole,
)
from backend.app.normalizer import LatencyTracker
from backend.app.pipeline import ingest_telemetry_event
from backend.app.security import (
    AuthenticatedUser,
    create_access_token,
    extract_user_role,
    get_current_user,
    require_role,
    verify_password,
)
from backend.app.seed import seed_database
from backend.app.simulator import SCENARIOS, run_scenario_stream
from backend.app.ws_manager import TelemetryWebSocketManager
from backend.detection_engine.rule_engine import RuleDetectionEngine
from backend.response_engine.soar_dispatcher import Action, SimulatedSOARDispatcher
from backend.risk_scoring.risk_engine import DynamicRiskScorer

STATIC_DIR = Path(__file__).resolve().parent / "static"

# Core domain & ML singletons
rules = RuleDetectionEngine()
risk_scorer = DynamicRiskScorer()
soar = SimulatedSOARDispatcher()
ml_engine = IsolationForestEngine()
latency_tracker = LatencyTracker(maxlen=500)
ws_manager = TelemetryWebSocketManager()


MITRE_CATALOG = [
    {"tactic": "Credential Access", "technique_id": "T1110", "name": "Brute Force", "description": "Repeated authentication failures and credential stuffing bursts."},
    {"tactic": "Privilege Escalation", "technique_id": "T1078", "name": "Valid Accounts / Priv Logon", "description": "Abuse of privileged accounts or special privilege assignments (4672)."},
    {"tactic": "Execution", "technique_id": "T1059", "name": "Command & Scripting Interpreter", "description": "Encoded PowerShell or suspicious command execution (4688)."},
    {"tactic": "Lateral Movement", "technique_id": "T1021", "name": "Remote Services / SMB", "description": "Admin share traversal and pivot activity across internal subnets (5140)."},
    {"tactic": "Exfiltration", "technique_id": "T1048", "name": "Exfiltration Over Alt Protocol", "description": "High-volume outbound data transfers and malformed IPv6 beacon bursts."},
]


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    db = SessionLocal()
    try:
        seed_database(
            db,
            rules=rules,
            ml_engine=ml_engine,
            risk_scorer=risk_scorer,
            soar=soar,
            latency_tracker=latency_tracker,
        )
    finally:
        db.close()
    yield


app = FastAPI(title="SentinelX SOC Command Center", version="1.0.0", lifespan=lifespan)


# ---------------------------------------------------------------------------
# Request Schemas
# ---------------------------------------------------------------------------
class LoginRequest(BaseModel):
    email: str
    password: str


class TelemetryPayload(BaseModel):
    event_id: str = "0"
    source: Optional[str] = None
    asset: str = "UNKNOWN"
    source_ip: str = "0.0.0.0"
    dest_ip: Optional[str] = None
    username: str = "system"
    failed_login_count: int = 0
    bytes_out: int = 0
    bytes_in: int = 0
    privilege_escalation: bool = False
    lateral_movement: bool = False
    process_name: Optional[str] = None
    command_line: Optional[str] = None
    asset_criticality: float = 0.5
    off_hours: Optional[bool] = None
    scenario_tag: Optional[str] = None


class IncidentUpdateRequest(BaseModel):
    status: Optional[str] = None
    assigned_to_email: Optional[str] = None
    note: Optional[str] = None


class NoteRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=2000)


class SOARRequestBody(BaseModel):
    kind: str = "ISOLATE_HOST"
    target: str
    incident_id: Optional[int] = None
    reason: str = ""


class RetrainRequest(BaseModel):
    contamination: float = Field(default=0.03, ge=0.01, le=0.30)
    n_estimators: int = Field(default=200, ge=50, le=500)
    seed: Optional[int] = None


class CustomEventInjectRequest(BaseModel):
    asset_hostname: str = Field(..., min_length=1, max_length=64)
    source_ip: str = Field(..., min_length=1, max_length=128)
    event_id: str = Field(default="4625", min_length=1, max_length=16)
    failed_logins: int = Field(default=0, ge=0, le=10000)
    bytes_out_mb: float = Field(default=0.1, ge=0.0, le=100000.0)
    off_hours: bool = False
    message: Optional[str] = Field(default=None, max_length=500)


# ---------------------------------------------------------------------------
# Serializers
# ---------------------------------------------------------------------------
def _iso(dt: Optional[datetime]) -> Optional[str]:
    if not dt:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


def _serialize_asset(a: Asset) -> dict[str, Any]:
    return {
        "id": a.id,
        "hostname": a.hostname,
        "asset_type": a.asset_type,
        "ip_address": a.ip_address,
        "subnet": a.subnet,
        "os_name": a.os_name,
        "criticality": a.criticality,
        "quarantined": a.quarantined,
        "risk_score": a.risk_score,
        "status": "QUARANTINED" if a.quarantined else a.status,
        "node_x": a.node_x,
        "node_y": a.node_y,
        "last_seen_at": _iso(a.last_seen_at),
    }


def _serialize_log(ev: LogEvent) -> dict[str, Any]:
    return {
        "id": ev.id,
        "event_uid": ev.event_uid,
        "event_id": ev.event_id,
        "source": ev.source,
        "asset_hostname": ev.asset_hostname,
        "source_ip": ev.source_ip,
        "dest_ip": ev.dest_ip,
        "username": ev.username,
        "event_timestamp": _iso(ev.event_timestamp),
        "failed_login_count": ev.failed_login_count,
        "bytes_out": ev.bytes_out,
        "bytes_in": ev.bytes_in,
        "privilege_escalation": ev.privilege_escalation,
        "process_name": ev.process_name,
        "command_line": ev.command_line,
        "ipv6_malformed": ev.ipv6_malformed,
        "severity": ev.severity,
        "anomaly_score": ev.anomaly_score,
        "ingestion_latency_ms": ev.ingestion_latency_ms,
        "scenario_tag": ev.scenario_tag,
        "raw_payload": ev.raw_payload,
        "normalized_payload": ev.normalized_payload,
    }


def _serialize_incident(inc: Incident) -> dict[str, Any]:
    return {
        "id": inc.id,
        "incident_code": inc.incident_code,
        "title": inc.title,
        "description": inc.description,
        "asset_id": inc.asset_id,
        "asset_hostname": inc.asset_hostname,
        "source_ip": inc.source_ip,
        "status": inc.status,
        "severity": inc.severity,
        "risk_score": inc.risk_score,
        "requires_escalation": inc.requires_escalation,
        "policy_version": inc.policy_version,
        "audit_tag": inc.audit_tag,
        "rationale": inc.rationale,
        "primary_technique": inc.primary_technique,
        "primary_tactic": inc.primary_tactic,
        "xai_attributions": inc.xai_attributions or [],
        "assigned_to_id": inc.assigned_to_id,
        "assigned_to_email": inc.assigned_to.email if inc.assigned_to else None,
        "notes": inc.notes or [],
        "created_at": _iso(inc.created_at),
        "updated_at": _iso(inc.updated_at),
        "resolved_at": _iso(inc.resolved_at),
    }


def _serialize_action(act: ResponseAction) -> dict[str, Any]:
    return {
        "id": act.id,
        "action_uid": act.action_uid,
        "kind": act.kind,
        "target": act.target,
        "asset_id": act.asset_id,
        "incident_id": act.incident_id,
        "status": act.status,
        "requested_by_email": act.requested_by_email,
        "approved_by_email": act.approved_by_email,
        "rolled_back_by_email": act.rolled_back_by_email,
        "reason": act.reason,
        "execution_log": act.execution_log,
        "created_at": _iso(act.created_at),
        "updated_at": _iso(act.updated_at),
    }


def _serialize_model(m: ModelVersion) -> dict[str, Any]:
    return {
        "id": m.id,
        "model_name": m.model_name,
        "version": m.version,
        "algorithm": m.algorithm,
        "contamination": m.contamination,
        "n_estimators": m.n_estimators,
        "training_samples": m.training_samples,
        "precision": m.precision,
        "recall": m.recall,
        "f1_score": m.f1_score,
        "fpr": m.fpr,
        "threshold": m.threshold,
        "drift_detected": m.drift_detected,
        "drift_score": m.drift_score,
        "feature_means": m.feature_means or {},
        "feature_stds": m.feature_stds or {},
        "score_histogram": m.score_histogram or [],
        "is_active": m.is_active,
        "trained_by": m.trained_by,
        "created_at": _iso(m.created_at),
    }


def _resolve_soar_action(db: Session, action_ref: str) -> ResponseAction:
    row = None
    if action_ref.isdigit():
        row = db.execute(select(ResponseAction).where(ResponseAction.id == int(action_ref))).scalar_one_or_none()
    if not row:
        row = db.execute(select(ResponseAction).where(ResponseAction.action_uid == action_ref)).scalar_one_or_none()
    if not row:
        raise HTTPException(status_code=404, detail=f"SOAR action '{action_ref}' not found")
    # Ensure in-memory dispatcher stays synchronized
    if row.action_uid not in soar.actions:
        soar.actions[row.action_uid] = Action(
            id=row.action_uid,
            kind=row.kind,
            target=row.target,
            status=row.status,
        )
    return row


# ---------------------------------------------------------------------------
# Health & Auth
# ---------------------------------------------------------------------------
@app.get("/api/health")
def health(db: Session = Depends(get_db)):
    tables_ok = True
    try:
        db.execute(select(func.count(Asset.id))).scalar_one()
    except Exception:
        tables_ok = False
    return {
        "status": "ok" if tables_ok else "degraded",
        "service": "SentinelX",
        "version": "1.0.0",
        "ml_model": ml_engine.version,
        "ws_clients": ws_manager.count(),
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }


@app.post("/api/auth/login")
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    email = payload.email.strip().lower()
    user = db.execute(
        select(User)
        .options(joinedload(User.user_roles).joinedload(UserRole.role))
        .where(User.email == email)
    ).unique().scalar_one_or_none()
    if not user or not user.is_active or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")

    role_name = extract_user_role(user)
    user.last_login_at = datetime.now(timezone.utc)
    db.commit()

    token = create_access_token(
        user_id=user.id,
        email=user.email,
        full_name=user.full_name,
        role=role_name,
    )
    append_audit(
        db,
        actor_email=user.email,
        actor_role=role_name,
        action="USER_LOGIN",
        resource_type="auth",
        resource_id=str(user.id),
        details={"method": "password_scrypt_jwt"},
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "id": user.id,
            "email": user.email,
            "full_name": user.full_name,
            "role": role_name,
        },
    }


@app.get("/api/auth/me")
def me(user: AuthenticatedUser = Depends(get_current_user)):
    return {
        "id": user.id,
        "email": user.email,
        "full_name": user.full_name,
        "role": user.role,
    }


# ---------------------------------------------------------------------------
# Command Overview & Assets / Topology
# ---------------------------------------------------------------------------
@app.get("/api/overview")
def overview(
    _: AuthenticatedUser = Depends(require_role("Viewer")),
    db: Session = Depends(get_db),
):
    total_events = db.execute(select(func.count(LogEvent.id))).scalar_one() or 0
    total_incidents = db.execute(select(func.count(Incident.id))).scalar_one() or 0
    active_critical = (
        db.execute(
            select(func.count(Incident.id)).where(
                Incident.severity == "critical",
                Incident.status.in_(["Open", "Investigating"]),
            )
        ).scalar_one()
        or 0
    )
    quarantined = (
        db.execute(select(func.count(Asset.id)).where(Asset.quarantined == True)).scalar_one() or 0  # noqa: E712
    )
    pending_soar = (
        db.execute(select(func.count(ResponseAction.id)).where(ResponseAction.status == "PENDING_APPROVAL")).scalar_one()
        or 0
    )

    sev_rows = db.execute(
        select(LogEvent.severity, func.count(LogEvent.id)).group_by(LogEvent.severity)
    ).all()
    severity_breakdown = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for sev, cnt in sev_rows:
        if sev in severity_breakdown:
            severity_breakdown[sev] = int(cnt)

    recent_logs = (
        db.execute(select(LogEvent).order_by(LogEvent.event_timestamp.desc()).limit(24)).scalars().all()
    )
    timeseries = [
        {
            "t": _iso(l.event_timestamp),
            "anomaly_score": l.anomaly_score,
            "severity": l.severity,
            "asset": l.asset_hostname,
            "event_id": l.event_id,
        }
        for l in reversed(recent_logs)
    ]

    active_model = db.execute(
        select(ModelVersion).where(ModelVersion.is_active == True).order_by(ModelVersion.id.desc()).limit(1)  # noqa: E712
    ).scalar_one_or_none()

    audit_status = verify_chain(db)
    lat = latency_tracker.stats()
    return {
        "events": int(total_events),
        "incidents": int(total_incidents),
        "active_critical": int(active_critical),
        "quarantined": int(quarantined),
        "pending_soar": int(pending_soar),
        "latency_p95_ms": lat["p95_ms"],
        "latency_stats": lat,
        "severity_breakdown": severity_breakdown,
        "timeseries": timeseries,
        "ml_summary": {
            "version": active_model.version if active_model else ml_engine.version,
            "f1_score": active_model.f1_score if active_model else ml_engine.metrics.get("f1_score", 0.0),
            "precision": active_model.precision if active_model else ml_engine.metrics.get("precision", 0.0),
            "recall": active_model.recall if active_model else ml_engine.metrics.get("recall", 0.0),
            "fpr": active_model.fpr if active_model else ml_engine.metrics.get("fpr", 0.0),
            "drift_detected": active_model.drift_detected if active_model else False,
        },
        "audit_verified": bool(audit_status["valid"]),
        "audit_entries": audit_status["total_entries"],
        "ws_clients": ws_manager.count(),
    }


@app.get("/api/assets")
def list_assets(
    _: AuthenticatedUser = Depends(require_role("Viewer")),
    db: Session = Depends(get_db),
):
    assets = db.execute(select(Asset).order_by(Asset.criticality.desc())).scalars().all()
    edges = [
        ("EDGE-FW-01", "AUTH-GW-01"),
        ("EDGE-FW-01", "API-PROD-01"),
        ("AUTH-GW-01", "DC-PRIMARY-01"),
        ("AUTH-GW-01", "PG-VAULT-01"),
        ("API-PROD-01", "PG-VAULT-01"),
        ("API-PROD-01", "ENG-BUILD-02"),
        ("DC-PRIMARY-01", "FIN-WS-04"),
        ("PG-VAULT-01", "ENG-BUILD-02"),
        ("ENG-BUILD-02", "SOC-CONSOLE-01"),
        ("DC-PRIMARY-01", "SOC-CONSOLE-01"),
    ]
    return {
        "assets": [_serialize_asset(a) for a in assets],
        "edges": [{"source": s, "target": t} for s, t in edges],
        "threat_actors": [
            {"id": "EXT-BOTNET", "label": "Tor / Brute-Force Actor", "ip": "185.220.101.44", "x": 65, "y": 140},
            {"id": "EXT-C2", "label": "C2 Exfil Endpoint", "ip": "91.240.118.172", "x": 65, "y": 385},
        ],
    }


@app.get("/api/assets/{asset_ref}/blast-radius")
def asset_blast_radius(
    asset_ref: str,
    _: AuthenticatedUser = Depends(require_role("Viewer")),
    db: Session = Depends(get_db),
):
    asset = None
    if asset_ref.isdigit():
        asset = db.execute(select(Asset).where(Asset.id == int(asset_ref))).scalar_one_or_none()
    if not asset:
        asset = db.execute(select(Asset).where(Asset.hostname == asset_ref.upper())).scalar_one_or_none()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")

    incidents = (
        db.execute(
            select(Incident)
            .options(joinedload(Incident.assigned_to))
            .where(Incident.asset_id == asset.id)
            .order_by(Incident.created_at.desc())
            .limit(10)
        )
        .unique()
        .scalars()
        .all()
    )
    actions = (
        db.execute(
            select(ResponseAction)
            .where(or_(ResponseAction.asset_id == asset.id, ResponseAction.target == asset.hostname))
            .order_by(ResponseAction.created_at.desc())
            .limit(10)
        )
        .scalars()
        .all()
    )
    recent_logs = (
        db.execute(
            select(LogEvent)
            .where(LogEvent.asset_hostname == asset.hostname)
            .order_by(LogEvent.event_timestamp.desc())
            .limit(8)
        )
        .scalars()
        .all()
    )
    neighbors_map = {
        "EDGE-FW-01": ["AUTH-GW-01", "API-PROD-01"],
        "AUTH-GW-01": ["EDGE-FW-01", "DC-PRIMARY-01", "PG-VAULT-01"],
        "API-PROD-01": ["EDGE-FW-01", "PG-VAULT-01", "ENG-BUILD-02"],
        "DC-PRIMARY-01": ["AUTH-GW-01", "FIN-WS-04", "SOC-CONSOLE-01"],
        "PG-VAULT-01": ["AUTH-GW-01", "API-PROD-01", "ENG-BUILD-02"],
        "ENG-BUILD-02": ["API-PROD-01", "PG-VAULT-01", "SOC-CONSOLE-01"],
        "FIN-WS-04": ["DC-PRIMARY-01"],
        "SOC-CONSOLE-01": ["DC-PRIMARY-01", "ENG-BUILD-02"],
    }
    connected = neighbors_map.get(asset.hostname, [])
    return {
        "asset": _serialize_asset(asset),
        "connected_peers": connected,
        "blast_radius_score": min(100, int(round(asset.criticality * 60 + asset.risk_score * 0.4))),
        "incidents": [_serialize_incident(i) for i in incidents],
        "soar_actions": [_serialize_action(a) for a in actions],
        "recent_logs": [_serialize_log(l) for l in recent_logs],
    }


# ---------------------------------------------------------------------------
# Telemetry & Logs
# ---------------------------------------------------------------------------
@app.post("/api/telemetry")
async def ingest_telemetry(
    payload: TelemetryPayload,
    user: AuthenticatedUser = Depends(require_role("SOC Analyst")),
    db: Session = Depends(get_db),
):
    raw = payload.model_dump(exclude_none=True)
    record = ingest_telemetry_event(
        db,
        raw,
        rules=rules,
        ml_engine=ml_engine,
        risk_scorer=risk_scorer,
        latency_tracker=latency_tracker,
        create_incident_if_triggered=True,
        commit=True,
    )
    await ws_manager.broadcast(
        {
            "type": "telemetry_event",
            "data": record,
            "latency": latency_tracker.stats(),
        }
    )
    return record


@app.get("/api/telemetry/logs")
def list_logs(
    search: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    event_id: Optional[str] = Query(default=None),
    asset: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    _: AuthenticatedUser = Depends(require_role("Viewer")),
    db: Session = Depends(get_db),
):
    stmt = select(LogEvent).order_by(LogEvent.event_timestamp.desc())
    if severity and severity.lower() != "all":
        stmt = stmt.where(LogEvent.severity == severity.lower())
    if event_id:
        stmt = stmt.where(LogEvent.event_id == event_id.strip())
    if asset:
        stmt = stmt.where(LogEvent.asset_hostname == asset.strip().upper())
    if search:
        pattern = f"%{search.strip()}%"
        stmt = stmt.where(
            or_(
                LogEvent.asset_hostname.ilike(pattern),
                LogEvent.source_ip.ilike(pattern),
                LogEvent.username.ilike(pattern),
                LogEvent.event_id.ilike(pattern),
                LogEvent.source.ilike(pattern),
                LogEvent.scenario_tag.ilike(pattern),
            )
        )
    rows = db.execute(stmt.limit(limit)).scalars().all()
    return {"logs": [_serialize_log(r) for r in rows], "count": len(rows)}


# ---------------------------------------------------------------------------
# Detections & MITRE ATT&CK Matrix
# ---------------------------------------------------------------------------
@app.get("/api/detections")
def list_detections(
    limit: int = Query(default=100, ge=1, le=500),
    _: AuthenticatedUser = Depends(require_role("Viewer")),
    db: Session = Depends(get_db),
):
    rows = (
        db.execute(select(DetectionEvent).order_by(DetectionEvent.created_at.desc()).limit(limit))
        .scalars()
        .all()
    )
    return [
        {
            "id": d.id,
            "log_event_id": d.log_event_id,
            "rule_name": d.rule_name,
            "detection_source": d.detection_source,
            "technique_id": d.technique_id,
            "tactic": d.tactic,
            "rule_score": d.rule_score,
            "anomaly_score": d.anomaly_score,
            "risk_score": d.risk_score,
            "severity": d.severity,
            "xai_attributions": d.xai_attributions or [],
            "created_at": _iso(d.created_at),
        }
        for d in rows
    ]


@app.get("/api/mitre/matrix")
def mitre_matrix(
    _: AuthenticatedUser = Depends(require_role("Viewer")),
    db: Session = Depends(get_db),
):
    det_counts = dict(
        db.execute(
            select(DetectionEvent.technique_id, func.count(DetectionEvent.id)).group_by(DetectionEvent.technique_id)
        ).all()
    )
    inc_counts = dict(
        db.execute(
            select(Incident.primary_technique, func.count(Incident.id)).group_by(Incident.primary_technique)
        ).all()
    )
    max_risk = dict(
        db.execute(
            select(DetectionEvent.technique_id, func.max(DetectionEvent.risk_score)).group_by(DetectionEvent.technique_id)
        ).all()
    )
    matrix = []
    for entry in MITRE_CATALOG:
        tid = entry["technique_id"]
        matrix.append(
            {
                **entry,
                "detection_count": int(det_counts.get(tid, 0)),
                "incident_count": int(inc_counts.get(tid, 0)),
                "max_risk_score": int(max_risk.get(tid, 0) or 0),
                "active": int(det_counts.get(tid, 0)) > 0,
            }
        )
    return {"techniques": matrix}


# ---------------------------------------------------------------------------
# Incidents Lifecycle
# ---------------------------------------------------------------------------
@app.get("/api/incidents")
def list_incidents(
    status_filter: Optional[str] = Query(default=None, alias="status"),
    technique: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    _: AuthenticatedUser = Depends(require_role("Viewer")),
    db: Session = Depends(get_db),
):
    stmt = (
        select(Incident)
        .options(joinedload(Incident.assigned_to))
        .order_by(desc(Incident.risk_score), desc(Incident.created_at))
    )
    if status_filter and status_filter.lower() != "all":
        stmt = stmt.where(Incident.status == status_filter)
    if technique:
        stmt = stmt.where(Incident.primary_technique == technique.upper())
    if severity and severity.lower() != "all":
        stmt = stmt.where(Incident.severity == severity.lower())
    rows = db.execute(stmt).unique().scalars().all()
    return [_serialize_incident(r) for r in rows]


@app.get("/api/incidents/{incident_id}")
def get_incident(
    incident_id: int,
    _: AuthenticatedUser = Depends(require_role("Viewer")),
    db: Session = Depends(get_db),
):
    inc = db.execute(
        select(Incident)
        .options(joinedload(Incident.assigned_to))
        .where(Incident.id == incident_id)
    ).unique().scalar_one_or_none()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    links = db.execute(select(IncidentEvent).where(IncidentEvent.incident_id == incident_id)).scalars().all()
    log_ids = [lk.log_event_id for lk in links if lk.log_event_id]
    linked_logs = (
        db.execute(select(LogEvent).where(LogEvent.id.in_(log_ids)).order_by(LogEvent.event_timestamp.desc()))
        .scalars()
        .all()
        if log_ids
        else []
    )
    actions = (
        db.execute(
            select(ResponseAction)
            .where(ResponseAction.incident_id == incident_id)
            .order_by(ResponseAction.created_at.desc())
        )
        .scalars()
        .all()
    )
    return {
        **_serialize_incident(inc),
        "linked_events": [_serialize_log(l) for l in linked_logs],
        "soar_actions": [_serialize_action(a) for a in actions],
    }


@app.patch("/api/incidents/{incident_id}")
async def update_incident(
    incident_id: int,
    payload: IncidentUpdateRequest,
    user: AuthenticatedUser = Depends(require_role("SOC Analyst")),
    db: Session = Depends(get_db),
):
    inc = db.execute(
        select(Incident).options(joinedload(Incident.assigned_to)).where(Incident.id == incident_id)
    ).unique().scalar_one_or_none()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")

    changes: dict[str, Any] = {}
    valid_statuses = {"Open", "Investigating", "Contained", "Resolved"}
    if payload.status:
        if payload.status not in valid_statuses:
            raise HTTPException(status_code=400, detail=f"Invalid status. Use one of {sorted(valid_statuses)}")
        changes["status"] = {"from": inc.status, "to": payload.status}
        inc.status = payload.status
        if payload.status == "Resolved":
            inc.resolved_at = datetime.now(timezone.utc)
    if payload.assigned_to_email:
        target_user = db.execute(select(User).where(User.email == payload.assigned_to_email.strip().lower())).scalar_one_or_none()
        if target_user:
            inc.assigned_to_id = target_user.id
            changes["assigned_to"] = target_user.email
    if payload.note:
        notes = list(inc.notes or [])
        notes.append(
            {
                "author": user.email,
                "text": payload.note.strip(),
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
        )
        inc.notes = notes
        changes["note_added"] = True

    inc.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(inc)
    # Reload relationship
    inc = db.execute(
        select(Incident).options(joinedload(Incident.assigned_to)).where(Incident.id == incident_id)
    ).unique().scalar_one()

    append_audit(
        db,
        actor_email=user.email,
        actor_role=user.role,
        action="INCIDENT_UPDATED",
        resource_type="incident",
        resource_id=inc.incident_code,
        details=changes,
    )
    await ws_manager.broadcast({"type": "incident_updated", "incident": _serialize_incident(inc)})
    return _serialize_incident(inc)


@app.post("/api/incidents/{incident_id}/notes")
async def add_incident_note(
    incident_id: int,
    payload: NoteRequest,
    user: AuthenticatedUser = Depends(require_role("SOC Analyst")),
    db: Session = Depends(get_db),
):
    return await update_incident(
        incident_id=incident_id,
        payload=IncidentUpdateRequest(note=payload.text),
        user=user,
        db=db,
    )


# ---------------------------------------------------------------------------
# Approval-Gated SOAR Response Center
# ---------------------------------------------------------------------------
@app.get("/api/soar/actions")
def list_soar_actions(
    _: AuthenticatedUser = Depends(require_role("Viewer")),
    db: Session = Depends(get_db),
):
    rows = db.execute(select(ResponseAction).order_by(ResponseAction.created_at.desc())).scalars().all()
    return [_serialize_action(r) for r in rows]


@app.post("/api/soar/request")
async def request_soar(
    body: Optional[SOARRequestBody] = None,
    kind: Optional[str] = Query(default=None),
    target: Optional[str] = Query(default=None),
    incident_id: Optional[int] = Query(default=None),
    reason: Optional[str] = Query(default=""),
    user: AuthenticatedUser = Depends(require_role("SOC Analyst")),
    db: Session = Depends(get_db),
):
    eff_kind = (body.kind if body else kind) or "ISOLATE_HOST"
    eff_target = (body.target if body else target) or ""
    eff_incident_id = body.incident_id if body else incident_id
    eff_reason = (body.reason if body else reason) or f"Requested by {user.email}"
    if not eff_target.strip():
        raise HTTPException(status_code=400, detail="SOAR target is required")

    target_clean = eff_target.strip().upper() if not eff_target.strip()[0].isdigit() else eff_target.strip()
    action = soar.request(eff_kind.strip().upper(), target_clean)
    asset = db.execute(select(Asset).where(Asset.hostname == target_clean)).scalar_one_or_none()
    if not asset:
        asset = db.execute(select(Asset).where(Asset.ip_address == eff_target.strip())).scalar_one_or_none()

    row = ResponseAction(
        action_uid=action.id,
        kind=action.kind,
        target=action.target,
        asset_id=asset.id if asset else None,
        incident_id=eff_incident_id,
        status=action.status,
        requested_by_id=user.id,
        requested_by_email=user.email,
        reason=eff_reason,
        execution_log=f"Queued for Administrator approval at {datetime.now(timezone.utc).isoformat()}",
    )
    db.add(row)
    db.commit()
    db.refresh(row)

    append_audit(
        db,
        actor_email=user.email,
        actor_role=user.role,
        action="SOAR_REQUESTED",
        resource_type="response_action",
        resource_id=row.action_uid,
        details={"kind": row.kind, "target": row.target, "incident_id": eff_incident_id},
    )
    data = _serialize_action(row)
    await ws_manager.broadcast({"type": "soar_updated", "action": data})
    return data


@app.post("/api/soar/{action_ref}/approve")
async def approve_soar(
    action_ref: str,
    user: AuthenticatedUser = Depends(require_role("Administrator")),
    db: Session = Depends(get_db),
):
    row = _resolve_soar_action(db, action_ref)
    try:
        updated = soar.approve(row.action_uid)
    except (KeyError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    row.status = updated.status
    row.approved_by_id = user.id
    row.approved_by_email = user.email
    row.updated_at = datetime.now(timezone.utc)
    row.execution_log = (
        f"Approved & EXECUTED by {user.email} at {row.updated_at.isoformat()}. "
        f"Simulated firewall/EDR containment applied to {row.target}."
    )

    asset_quarantined = False
    asset = db.execute(select(Asset).where(Asset.id == row.asset_id)).scalar_one_or_none() if row.asset_id else None
    if not asset:
        asset = db.execute(select(Asset).where(Asset.hostname == row.target.upper())).scalar_one_or_none()
    if asset and row.kind in ("ISOLATE_HOST", "QUARANTINE_HOST", "RATE_LIMIT_SUBNET", "REVOKE_SESSION"):
        asset.quarantined = True
        asset.status = "QUARANTINED"
        asset_quarantined = True

    if row.incident_id:
        inc = db.execute(select(Incident).where(Incident.id == row.incident_id)).scalar_one_or_none()
        if inc and inc.status in ("Open", "Investigating"):
            inc.status = "Contained"
            inc.updated_at = datetime.now(timezone.utc)

    db.add(
        Notification(
            title=f"SOAR Executed: {row.kind}",
            message=f"{row.target} containment approved by {user.email}.",
            severity="high",
            category="soar",
            incident_id=row.incident_id,
        )
    )
    db.commit()
    db.refresh(row)

    append_audit(
        db,
        actor_email=user.email,
        actor_role=user.role,
        action="SOAR_APPROVED",
        resource_type="response_action",
        resource_id=row.action_uid,
        details={"kind": row.kind, "target": row.target, "asset_quarantined": asset_quarantined},
    )
    data = _serialize_action(row)
    await ws_manager.broadcast({"type": "soar_updated", "action": data, "asset_quarantined": asset_quarantined, "target": row.target})
    return data


@app.post("/api/soar/{action_ref}/rollback")
async def rollback_soar(
    action_ref: str,
    user: AuthenticatedUser = Depends(require_role("Administrator")),
    db: Session = Depends(get_db),
):
    row = _resolve_soar_action(db, action_ref)
    try:
        updated = soar.rollback(row.action_uid)
    except (KeyError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    row.status = updated.status
    row.rolled_back_by_email = user.email
    row.updated_at = datetime.now(timezone.utc)
    row.execution_log = (
        f"ROLLED_BACK by {user.email} at {row.updated_at.isoformat()}. "
        f"Network isolation lifted for {row.target}."
    )

    asset = db.execute(select(Asset).where(Asset.id == row.asset_id)).scalar_one_or_none() if row.asset_id else None
    if not asset:
        asset = db.execute(select(Asset).where(Asset.hostname == row.target.upper())).scalar_one_or_none()
    if asset:
        asset.quarantined = False
        asset.status = "COMPROMISED" if asset.risk_score >= 80 else "ELEVATED" if asset.risk_score >= 55 else "HEALTHY"

    db.commit()
    db.refresh(row)

    append_audit(
        db,
        actor_email=user.email,
        actor_role=user.role,
        action="SOAR_ROLLED_BACK",
        resource_type="response_action",
        resource_id=row.action_uid,
        details={"kind": row.kind, "target": row.target},
    )
    data = _serialize_action(row)
    await ws_manager.broadcast({"type": "soar_updated", "action": data, "asset_quarantined": False, "target": row.target})
    return data


# ---------------------------------------------------------------------------
# ML Diagnostics & Drift Lab
# ---------------------------------------------------------------------------
@app.get("/api/ml/metrics")
def get_ml_metrics(
    _: AuthenticatedUser = Depends(require_role("Viewer")),
    db: Session = Depends(get_db),
):
    versions = db.execute(select(ModelVersion).order_by(ModelVersion.id.desc()).limit(12)).scalars().all()
    active = next((v for v in versions if v.is_active), versions[0] if versions else None)
    return {
        "active_model": _serialize_model(active) if active else ml_engine.metrics,
        "history": [_serialize_model(v) for v in versions],
        "latency": latency_tracker.stats(),
    }


@app.post("/api/ml/retrain")
async def retrain_model(
    payload: RetrainRequest,
    user: AuthenticatedUser = Depends(require_role("Administrator")),
    db: Session = Depends(get_db),
):
    prev_model = db.execute(
        select(ModelVersion).where(ModelVersion.is_active == True).order_by(ModelVersion.id.desc()).limit(1)  # noqa: E712
    ).scalar_one_or_none()
    prev_means = prev_model.feature_means if prev_model else None

    seed = payload.seed if payload.seed is not None else int(datetime.now(timezone.utc).timestamp()) % 10000
    metrics = ml_engine.train(
        contamination=payload.contamination,
        n_estimators=payload.n_estimators,
        seed=seed,
        previous_means=prev_means,
    )
    saved = ml_engine.persist_version(db, metrics, trained_by=user.email)

    append_audit(
        db,
        actor_email=user.email,
        actor_role=user.role,
        action="ML_MODEL_RETRAINED",
        resource_type="model_version",
        resource_id=saved.version,
        details={
            "contamination": saved.contamination,
            "n_estimators": saved.n_estimators,
            "f1_score": saved.f1_score,
            "precision": saved.precision,
            "recall": saved.recall,
            "fpr": saved.fpr,
            "drift_detected": saved.drift_detected,
        },
    )
    serialized = _serialize_model(saved)
    await ws_manager.broadcast({"type": "ml_retrained", "model": serialized})
    return {"active_model": serialized, "latency": latency_tracker.stats()}


# ---------------------------------------------------------------------------
# Audit Ledger & RBAC Governance
# ---------------------------------------------------------------------------
@app.get("/api/audit/logs")
def list_audit_logs(
    limit: int = Query(default=120, ge=1, le=500),
    _: AuthenticatedUser = Depends(require_role("Viewer")),
    db: Session = Depends(get_db),
):
    rows = db.execute(select(AuditLog).order_by(AuditLog.sequence_no.desc()).limit(limit)).scalars().all()
    return [
        {
            "id": r.id,
            "sequence_no": r.sequence_no,
            "actor_email": r.actor_email,
            "actor_role": r.actor_role,
            "action": r.action,
            "resource_type": r.resource_type,
            "resource_id": r.resource_id,
            "details": r.details or {},
            "prev_hash": r.prev_hash,
            "entry_hash": r.entry_hash,
            "created_at": _iso(r.created_at),
        }
        for r in rows
    ]


@app.get("/api/audit/verify")
def verify_audit(
    _: AuthenticatedUser = Depends(require_role("Viewer")),
    db: Session = Depends(get_db),
):
    return verify_chain(db)


@app.post("/api/audit/simulate-tamper-check")
def tamper_check(
    user: AuthenticatedUser = Depends(require_role("Administrator")),
    db: Session = Depends(get_db),
):
    result = simulate_tamper_check(db)
    append_audit(
        db,
        actor_email=user.email,
        actor_role=user.role,
        action="AUDIT_TAMPER_CHECK_TESTED",
        resource_type="audit_ledger",
        resource_id=str(result.get("target_sequence", 0)),
        details={"tamper_detected": result["tamper_detected"], "db_mutated": False},
    )
    return result


@app.get("/api/rbac/users")
def list_rbac_users(
    _: AuthenticatedUser = Depends(require_role("Viewer")),
    db: Session = Depends(get_db),
):
    users = db.execute(
        select(User).options(joinedload(User.user_roles).joinedload(UserRole.role)).order_by(User.id.asc())
    ).unique().scalars().all()
    roles = db.execute(select(Role).order_by(Role.level.desc())).scalars().all()
    return {
        "users": [
            {
                "id": u.id,
                "email": u.email,
                "full_name": u.full_name,
                "role": extract_user_role(u),
                "is_active": u.is_active,
                "last_login_at": _iso(u.last_login_at),
            }
            for u in users
        ],
        "roles": [
            {
                "name": r.name,
                "level": r.level,
                "description": r.description,
            }
            for r in roles
        ],
    }


# ---------------------------------------------------------------------------
# Red-Team Simulator
# ---------------------------------------------------------------------------
@app.get("/api/simulator/scenarios")
def list_scenarios(_: AuthenticatedUser = Depends(require_role("Viewer"))):
    return {
        "scenarios": [
            {
                "id": sid,
                "name": meta["name"],
                "description": meta["description"],
                "mitre": meta["mitre"],
                "severity": meta["severity"],
                "duration_s": meta["duration_s"],
                "step_count": len(meta["steps"]),
            }
            for sid, meta in SCENARIOS.items()
        ]
    }


@app.post("/api/simulator/launch/{scenario}")
async def launch_simulator(
    scenario: str,
    background_tasks: BackgroundTasks,
    sync: bool = Query(default=False),
    user: AuthenticatedUser = Depends(require_role("SOC Analyst")),
):
    if scenario not in SCENARIOS:
        raise HTTPException(
            status_code=404,
            detail=f"Unknown scenario '{scenario}'. Available: {sorted(SCENARIOS.keys())}",
        )
    if sync:
        summary = await run_scenario_stream(
            scenario,
            actor_email=user.email,
            actor_role=user.role,
            rules=rules,
            ml_engine=ml_engine,
            risk_scorer=risk_scorer,
            latency_tracker=latency_tracker,
            ws_manager=ws_manager,
            delay_seconds=0.0,
        )
        return {"status": "completed", **summary}

    asyncio.create_task(
        run_scenario_stream(
            scenario,
            actor_email=user.email,
            actor_role=user.role,
            rules=rules,
            ml_engine=ml_engine,
            risk_scorer=risk_scorer,
            latency_tracker=latency_tracker,
            ws_manager=ws_manager,
            delay_seconds=1.1,
        )
    )
    meta = SCENARIOS[scenario]
    return {
        "status": "launched",
        "scenario_id": scenario,
        "name": meta["name"],
        "step_count": len(meta["steps"]),
        "duration_s": meta["duration_s"],
    }


@app.post("/api/simulator/inject")
async def inject_custom_event(
    payload: CustomEventInjectRequest,
    user: AuthenticatedUser = Depends(require_role("SOC Analyst")),
    db: Session = Depends(get_db),
):
    allowed_eids = {"4624", "4625", "4672", "4688", "5140", "SSH"}
    eid = payload.event_id.strip().upper()
    if eid not in allowed_eids:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid event_id '{payload.event_id}'. Use one of {sorted(allowed_eids)}",
        )

    hostname = payload.asset_hostname.strip().upper()
    asset = db.execute(select(Asset).where(Asset.hostname == hostname)).scalar_one_or_none()
    if not asset:
        raise HTTPException(
            status_code=404,
            detail=f"Unknown asset_hostname '{hostname}'. Choose one of the 8 seeded enterprise hosts.",
        )

    msg_text = (payload.message or "").strip()
    source_kind = "ssh_auth" if eid == "SSH" else "windows_security"
    norm_eid = "4625" if (eid == "SSH" and payload.failed_logins > 0) else ("4624" if eid == "SSH" else eid)
    bytes_out_int = int(round(payload.bytes_out_mb * 1_000_000))

    raw_event: dict[str, Any] = {
        "event_id": norm_eid,
        "source": source_kind,
        "asset": asset.hostname,
        "source_ip": payload.source_ip.strip(),
        "dest_ip": asset.ip_address,
        "username": "live_inject_user",
        "failed_login_count": payload.failed_logins,
        "bytes_out": bytes_out_int,
        "privilege_escalation": eid == "4672",
        "lateral_movement": eid == "5140",
        "off_hours": payload.off_hours,
        "process_name": "powershell.exe" if eid == "4688" else None,
        "command_line": msg_text if msg_text else ("powershell.exe -NoP -W Hidden -EncodedCommand LIVE_TEST" if eid == "4688" else None),
        "message": msg_text or f"Live custom injected event ({eid}) by {user.email}",
        "scenario_tag": "custom_live_inject",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    raw_event = {k: v for k, v in raw_event.items() if v is not None}

    outcome = ingest_telemetry_event(
        db,
        raw_event,
        rules=rules,
        ml_engine=ml_engine,
        risk_scorer=risk_scorer,
        latency_tracker=latency_tracker,
        create_incident_if_triggered=True,
        commit=True,
    )

    primary_tech = (
        outcome["detections"][0]["technique"]
        if outcome["detections"]
        else (outcome["incident"]["primary_technique"] if outcome.get("incident") else None)
    )

    append_audit(
        db,
        actor_email=user.email,
        actor_role=user.role,
        action="CUSTOM_EVENT_INJECTED",
        resource_type="telemetry",
        resource_id=str(outcome["log_id"]),
        details={
            "asset_hostname": asset.hostname,
            "source_ip": payload.source_ip.strip(),
            "event_id": eid,
            "risk_score": outcome["risk"]["score"],
            "anomaly_score": outcome["ml"]["anomaly_score"],
            "technique": primary_tech,
            "incident_id": outcome["incident"]["id"] if outcome.get("incident") else None,
        },
    )

    await ws_manager.broadcast(
        {
            "type": "telemetry_event",
            "scenario_id": "custom_live_inject",
            "step": 1,
            "total_steps": 1,
            "data": outcome,
            "latency": latency_tracker.stats(),
        }
    )

    return {
        "normalized_event": outcome["event"],
        "ml_anomaly_score": outcome["ml"]["anomaly_score"],
        "ml_is_anomaly": outcome["ml"]["is_anomaly"],
        "xai_attributions": outcome["ml"]["xai_attributions"],
        "risk": outcome["risk"],
        "mitre_technique": primary_tech,
        "detections": outcome["detections"],
        "incident_id": outcome["incident"]["id"] if outcome.get("incident") else None,
        "incident": outcome["incident"],
        "log_id": outcome["log_id"],
        "latency_ms": outcome["latency_ms"],
    }


# ---------------------------------------------------------------------------
# Forensic Exports (PDF & CSV)
# ---------------------------------------------------------------------------
@app.get("/api/reports/incident/{incident_id}/pdf")
def export_incident_pdf(
    incident_id: int,
    _: AuthenticatedUser = Depends(require_role("Viewer")),
    db: Session = Depends(get_db),
):
    inc = db.execute(
        select(Incident).options(joinedload(Incident.assigned_to)).where(Incident.id == incident_id)
    ).unique().scalar_one_or_none()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")

    links = db.execute(select(IncidentEvent).where(IncidentEvent.incident_id == incident_id)).scalars().all()
    log_ids = [lk.log_event_id for lk in links if lk.log_event_id]
    linked_logs = (
        db.execute(select(LogEvent).where(LogEvent.id.in_(log_ids)).order_by(LogEvent.event_timestamp.desc()))
        .scalars()
        .all()
        if log_ids
        else []
    )
    soar_rows = (
        db.execute(
            select(ResponseAction)
            .where(ResponseAction.incident_id == incident_id)
            .order_by(ResponseAction.created_at.desc())
        )
        .scalars()
        .all()
    )
    audit_status = verify_chain(db)
    pdf_bytes = generate_incident_pdf(
        _serialize_incident(inc),
        [_serialize_log(l) for l in linked_logs],
        [_serialize_action(a) for a in soar_rows],
        audit_status,
    )
    filename = f"sentinelx-{inc.incident_code.lower()}-forensic.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/api/reports/logs/csv")
def export_logs_csv(
    severity: Optional[str] = Query(default=None),
    _: AuthenticatedUser = Depends(require_role("Viewer")),
    db: Session = Depends(get_db),
):
    stmt = select(LogEvent).order_by(LogEvent.event_timestamp.desc()).limit(1000)
    if severity and severity.lower() != "all":
        stmt = stmt.where(LogEvent.severity == severity.lower())
    rows = db.execute(stmt).scalars().all()
    csv_text = generate_logs_csv([_serialize_log(r) for r in rows])
    return Response(
        content=csv_text,
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="sentinelx-telemetry-logs.csv"'},
    )


# ---------------------------------------------------------------------------
# Notifications
# ---------------------------------------------------------------------------
@app.get("/api/notifications")
def list_notifications(
    _: AuthenticatedUser = Depends(require_role("Viewer")),
    db: Session = Depends(get_db),
):
    rows = db.execute(select(Notification).order_by(Notification.created_at.desc()).limit(30)).scalars().all()
    return [
        {
            "id": n.id,
            "title": n.title,
            "message": n.message,
            "severity": n.severity,
            "category": n.category,
            "is_read": n.is_read,
            "incident_id": n.incident_id,
            "created_at": _iso(n.created_at),
        }
        for n in rows
    ]


# ---------------------------------------------------------------------------
# Live WebSocket Telemetry Feed
# ---------------------------------------------------------------------------
@app.websocket("/ws/telemetry")
async def ws_telemetry(ws: WebSocket):
    await ws_manager.connect(ws)
    await ws.send_json(
        {
            "type": "connected",
            "message": "SentinelX live telemetry stream active",
            "model_version": ml_engine.version,
            "latency": latency_tracker.stats(),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
    )
    try:
        while True:
            # Keep-alive ping listener
            msg = await ws.receive_text()
            if msg == "ping":
                await ws.send_json({"type": "pong", "ts": datetime.now(timezone.utc).isoformat()})
    except WebSocketDisconnect:
        await ws_manager.disconnect(ws)
    except Exception:
        await ws_manager.disconnect(ws)


# ---------------------------------------------------------------------------
# Static Frontend Serving (Zero-CDN Offline SPA mounted at /)
# ---------------------------------------------------------------------------
STATIC_DIR.mkdir(parents=True, exist_ok=True)


@app.get("/")
def serve_index():
    index_file = STATIC_DIR / "index.html"
    if index_file.exists():
        return FileResponse(index_file)
    return {"message": "SentinelX UI not built yet."}


app.mount("/", StaticFiles(directory=str(STATIC_DIR), html=True), name="static")
