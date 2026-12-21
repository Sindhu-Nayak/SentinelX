"""Idempotent startup database seeder for SentinelX."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.app.audit import append_audit
from backend.app.ml_engine import IsolationForestEngine
from backend.app.models import (
    Asset,
    Incident,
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
from backend.app.security import ROLE_DESCRIPTIONS, ROLE_LEVEL, hash_password
from backend.detection_engine.rule_engine import RuleDetectionEngine
from backend.response_engine.soar_dispatcher import SimulatedSOARDispatcher
from backend.risk_scoring.risk_engine import DynamicRiskScorer

DEMO_USERS = [
    ("admin@sentinelx.local", "Admin@SentinelX1!", "Elena Vance", "Administrator"),
    ("analyst@sentinelx.local", "Analyst@SentinelX1!", "Marcus Chen", "SOC Analyst"),
    ("viewer@sentinelx.local", "Viewer@SentinelX1!", "Dr. Priya Nair", "Viewer"),
]

ENTERPRISE_ASSETS = [
    ("EDGE-FW-01", "firewall", "10.10.0.1", "10.10.0.0/24", "FortiOS 7.4", 0.90, 210, 260, 28, "HEALTHY"),
    ("AUTH-GW-01", "identity_gateway", "10.10.2.15", "10.10.2.0/24", "Windows Server 2022", 0.95, 390, 145, 74, "ELEVATED"),
    ("API-PROD-01", "api_gateway", "10.10.6.40", "10.10.6.0/24", "Ubuntu 24.04 LTS", 0.85, 390, 380, 62, "ELEVATED"),
    ("DC-PRIMARY-01", "domain_controller", "10.10.1.10", "10.10.1.0/24", "Windows Server 2022", 1.00, 610, 125, 86, "COMPROMISED"),
    ("PG-VAULT-01", "database", "10.10.3.20", "10.10.3.0/24", "RHEL 9.4", 0.98, 610, 265, 81, "COMPROMISED"),
    ("ENG-BUILD-02", "ci_runner", "10.10.5.30", "10.10.5.0/24", "Ubuntu 22.04 LTS", 0.65, 610, 405, 44, "HEALTHY"),
    ("FIN-WS-04", "workstation", "10.10.4.24", "10.10.4.0/24", "Windows 11 Enterprise", 0.45, 825, 195, 58, "ELEVATED"),
    ("SOC-CONSOLE-01", "siem_console", "10.10.9.5", "10.10.9.0/24", "Windows 11 Enterprise", 0.80, 825, 355, 12, "HEALTHY"),
]


def seed_database(
    db: Session,
    *,
    rules: RuleDetectionEngine,
    ml_engine: IsolationForestEngine,
    risk_scorer: DynamicRiskScorer,
    soar: SimulatedSOARDispatcher,
    latency_tracker: LatencyTracker,
) -> None:
    # 1. Seed Roles
    role_map: dict[str, Role] = {}
    for role_name, level in ROLE_LEVEL.items():
        existing = db.execute(select(Role).where(Role.name == role_name)).scalar_one_or_none()
        if not existing:
            existing = Role(name=role_name, level=level, description=ROLE_DESCRIPTIONS[role_name])
            db.add(existing)
            db.flush()
        role_map[role_name] = existing
    db.commit()

    # 2. Seed Users & UserRoles
    for email, password, full_name, role_name in DEMO_USERS:
        user = db.execute(select(User).where(User.email == email)).scalar_one_or_none()
        if not user:
            user = User(
                email=email,
                full_name=full_name,
                password_hash=hash_password(password),
                is_active=True,
            )
            db.add(user)
            db.flush()
            db.add(UserRole(user_id=user.id, role_id=role_map[role_name].id))
    db.commit()

    # 3. Seed 8 Enterprise Assets
    for hostname, atype, ip_addr, subnet, os_name, crit, x, y, rscore, status in ENTERPRISE_ASSETS:
        existing = db.execute(select(Asset).where(Asset.hostname == hostname)).scalar_one_or_none()
        if not existing:
            db.add(
                Asset(
                    hostname=hostname,
                    asset_type=atype,
                    ip_address=ip_addr,
                    subnet=subnet,
                    os_name=os_name,
                    criticality=crit,
                    quarantined=False,
                    risk_score=rscore,
                    status=status,
                    node_x=float(x),
                    node_y=float(y),
                )
            )
    db.commit()

    # 4. Ensure active IsolationForest ModelVersion exists
    active_model = db.execute(select(ModelVersion).where(ModelVersion.is_active == True)).scalar_one_or_none()  # noqa: E712
    metrics = ml_engine.train(contamination=0.03, n_estimators=200, seed=42, version="if-v1.0.0")
    if not active_model:
        ml_engine.persist_version(db, metrics, trained_by="system@sentinelx.local")
    else:
        # Keep in-memory model trained identically to baseline
        ml_engine.version = active_model.version

    # 5. Hydrate SOAR dispatcher from persisted actions if DB already populated
    existing_actions = db.execute(select(ResponseAction)).scalars().all()
    if existing_actions:
        from backend.response_engine.soar_dispatcher import Action

        for row in existing_actions:
            soar.actions[row.action_uid] = Action(
                id=row.action_uid,
                kind=row.kind,
                target=row.target,
                status=row.status,
            )

    # 6. Seed historical telemetry, detections, incidents, SOAR, notifications, and audit chain once
    existing_logs = db.execute(select(func.count(LogEvent.id))).scalar_one() or 0
    if existing_logs > 0:
        return

    now = datetime.now(timezone.utc)
    historical_events = [
        # Baseline healthy telemetry
        {"minutes_ago": 210, "event_id": "4624", "source": "windows_security", "asset": "SOC-CONSOLE-01", "source_ip": "10.10.9.5", "username": "e.vance", "bytes_out": 42000, "failed_login_count": 0},
        {"minutes_ago": 195, "event_id": "4624", "source": "windows_security", "asset": "DC-PRIMARY-01", "source_ip": "10.10.2.15", "username": "svc_kerberos", "bytes_out": 85000, "failed_login_count": 0},
        {"minutes_ago": 182, "event_id": "0", "source": "network_flow", "asset": "API-PROD-01", "source_ip": "10.10.6.12", "dest_ip": "10.10.3.20", "username": "svc_api", "bytes_out": 190000, "failed_login_count": 0},
        {"minutes_ago": 170, "event_id": "4624", "source": "windows_security", "asset": "FIN-WS-04", "source_ip": "10.10.4.24", "username": "m.chen", "bytes_out": 64000, "failed_login_count": 0},
        {"minutes_ago": 158, "event_id": "0", "source": "ssh_auth", "asset": "ENG-BUILD-02", "source_ip": "10.10.5.12", "username": "ci_runner", "bytes_out": 115000, "failed_login_count": 0},
        {"minutes_ago": 146, "event_id": "4624", "source": "windows_security", "asset": "EDGE-FW-01", "source_ip": "10.10.9.5", "username": "netops", "bytes_out": 36000, "failed_login_count": 0},
        {"minutes_ago": 132, "event_id": "4624", "source": "windows_security", "asset": "AUTH-GW-01", "source_ip": "10.10.4.18", "username": "j.miller", "bytes_out": 28000, "failed_login_count": 1},
        # Attack 1: Brute force on AUTH-GW-01 (T1110)
        {"minutes_ago": 118, "event_id": "4625", "source": "windows_security", "asset": "AUTH-GW-01", "source_ip": "194.26.135.82", "dest_ip": "10.10.2.15", "username": "admin_backup", "failed_login_count": 14, "bytes_out": 95000, "off_hours": True},
        # Attack 2: Encoded PowerShell on FIN-WS-04 (T1059)
        {"minutes_ago": 102, "event_id": "4688", "source": "windows_security", "asset": "FIN-WS-04", "source_ip": "10.10.4.24", "username": "m.chen", "process_name": "powershell.exe", "command_line": "powershell.exe -NoP -EncodedCommand UABvAHcAZQByAA==", "failed_login_count": 1, "bytes_out": 240000},
        # Attack 3: SMB Lateral movement to ENG-BUILD-02 (T1021)
        {"minutes_ago": 89, "event_id": "5140", "source": "windows_security", "asset": "ENG-BUILD-02", "source_ip": "10.10.4.24", "dest_ip": "10.10.5.30", "username": "svc_deploy", "lateral_movement": True, "failed_login_count": 2, "bytes_out": 460000},
        # Normal telemetry
        {"minutes_ago": 78, "event_id": "4624", "source": "windows_security", "asset": "PG-VAULT-01", "source_ip": "10.10.6.40", "username": "app_ro", "bytes_out": 152000, "failed_login_count": 0},
        {"minutes_ago": 70, "event_id": "0", "source": "network_flow", "asset": "EDGE-FW-01", "source_ip": "10.10.0.1", "dest_ip": "10.10.6.40", "username": "proxy", "bytes_out": 210000, "failed_login_count": 0},
        # Attack 4: Privileged logon escalation on DC-PRIMARY-01 (T1078)
        {"minutes_ago": 58, "event_id": "4672", "source": "windows_security", "asset": "DC-PRIMARY-01", "source_ip": "185.220.101.19", "dest_ip": "10.10.1.10", "username": "krbtgt_svc", "privilege_escalation": True, "failed_login_count": 4, "bytes_out": 780000, "off_hours": True},
        # Normal telemetry
        {"minutes_ago": 49, "event_id": "4624", "source": "windows_security", "asset": "SOC-CONSOLE-01", "source_ip": "10.10.9.5", "username": "m.chen", "bytes_out": 31000, "failed_login_count": 0},
        # Attack 5: Large outbound exfiltration from PG-VAULT-01 (T1048)
        {"minutes_ago": 39, "event_id": "0", "source": "network_flow", "asset": "PG-VAULT-01", "source_ip": "10.10.3.20", "dest_ip": "91.240.118.172", "username": "db_replicator", "bytes_out": 8400000, "privilege_escalation": True, "off_hours": True},
        # Attack 6: Malformed IPv6 probe against API-PROD-01
        {"minutes_ago": 28, "event_id": "0", "source": "network_flow", "asset": "API-PROD-01", "source_ip": "2001:db8:::dead::99", "dest_ip": "10.10.6.40", "username": "edge_anon", "bytes_out": 540000, "failed_login_count": 3, "off_hours": True},
        # Recent healthy chatter
        {"minutes_ago": 21, "event_id": "4624", "source": "windows_security", "asset": "AUTH-GW-01", "source_ip": "10.10.4.12", "username": "k.patel", "bytes_out": 22000, "failed_login_count": 0},
        {"minutes_ago": 15, "event_id": "0", "source": "ssh_auth", "asset": "ENG-BUILD-02", "source_ip": "10.10.5.14", "username": "git_sync", "bytes_out": 94000, "failed_login_count": 0},
        {"minutes_ago": 9, "event_id": "4624", "source": "windows_security", "asset": "FIN-WS-04", "source_ip": "10.10.4.24", "username": "m.chen", "bytes_out": 39000, "failed_login_count": 0},
        {"minutes_ago": 4, "event_id": "0", "source": "network_flow", "asset": "API-PROD-01", "source_ip": "10.10.6.40", "dest_ip": "10.10.0.1", "username": "svc_api", "bytes_out": 125000, "failed_login_count": 0},
    ]

    for item in historical_events:
        mins = item.pop("minutes_ago")
        item["timestamp"] = (now - timedelta(minutes=mins)).isoformat()
        ingest_telemetry_event(
            db,
            item,
            rules=rules,
            ml_engine=ml_engine,
            risk_scorer=risk_scorer,
            latency_tracker=latency_tracker,
            create_incident_if_triggered=True,
            commit=False,
        )
    db.commit()

    # Adjust incident lifecycle variety & add realistic analyst notes
    incidents = db.execute(select(Incident).order_by(Incident.id.asc())).scalars().all()
    analyst_user = db.execute(select(User).where(User.email == "analyst@sentinelx.local")).scalar_one_or_none()
    if len(incidents) >= 1:
        incidents[0].status = "Investigating"
        incidents[0].assigned_to_id = analyst_user.id if analyst_user else None
        incidents[0].notes = [
            {
                "author": "analyst@sentinelx.local",
                "text": "Confirmed Tor exit node origin. Monitoring Kerberos ticket grants.",
                "created_at": (now - timedelta(minutes=80)).isoformat(),
            }
        ]
    if len(incidents) >= 2:
        incidents[1].status = "Contained"
        incidents[1].assigned_to_id = analyst_user.id if analyst_user else None
    if len(incidents) >= 3:
        incidents[2].status = "Resolved"
        incidents[2].resolved_at = now - timedelta(minutes=30)
    db.commit()

    # Seed realistic SOAR actions
    dc_asset = db.execute(select(Asset).where(Asset.hostname == "DC-PRIMARY-01")).scalar_one_or_none()
    pg_asset = db.execute(select(Asset).where(Asset.hostname == "PG-VAULT-01")).scalar_one_or_none()
    auth_asset = db.execute(select(Asset).where(Asset.hostname == "AUTH-GW-01")).scalar_one_or_none()

    seed_actions = [
        ("ISOLATE_HOST", "DC-PRIMARY-01", dc_asset.id if dc_asset else None, incidents[3].id if len(incidents) > 3 else None, "PENDING_APPROVAL", "analyst@sentinelx.local", None, None, "Anomalous privileged logon (T1078) from external IP"),
        ("BLOCK_EXTERNAL_IP", "91.240.118.172", pg_asset.id if pg_asset else None, incidents[4].id if len(incidents) > 4 else None, "PENDING_APPROVAL", "analyst@sentinelx.local", None, None, "High-volume exfiltration burst (8.4 MB) from PG-VAULT-01"),
        ("RATE_LIMIT_SUBNET", "AUTH-GW-01", auth_asset.id if auth_asset else None, incidents[0].id if len(incidents) > 0 else None, "EXECUTED", "analyst@sentinelx.local", "admin@sentinelx.local", None, "Mitigate credential stuffing burst (T1110)"),
        ("REVOKE_SESSION", "FIN-WS-04", None, incidents[1].id if len(incidents) > 1 else None, "ROLLED_BACK", "analyst@sentinelx.local", "admin@sentinelx.local", "admin@sentinelx.local", "Completed forensics; normal workstation restored"),
    ]
    for kind, target, aid, iid, status, req_by, app_by, rb_by, reason in seed_actions:
        act = soar.request(kind, target)
        if status == "EXECUTED":
            soar.approve(act.id)
        elif status == "ROLLED_BACK":
            soar.approve(act.id)
            soar.rollback(act.id)
        db.add(
            ResponseAction(
                action_uid=act.id,
                kind=kind,
                target=target,
                asset_id=aid,
                incident_id=iid,
                status=status,
                requested_by_email=req_by,
                approved_by_email=app_by,
                rolled_back_by_email=rb_by,
                reason=reason,
                execution_log=f"Seeded {status} response action for {target}.",
            )
        )
    db.commit()

    # Seed notifications
    db.add(
        Notification(
            title="Isolation Forest Baseline Active",
            message=f"Model {ml_engine.version} online — F1={metrics['f1_score']:.3f}, FPR={metrics['fpr']*100:.2f}%.",
            severity="info",
            category="ml",
        )
    )
    db.commit()

    # Seed initial SHA-256 hash-chained audit ledger
    seed_audit_events = [
        ("system@sentinelx.local", "Administrator", "SYSTEM_BOOTSTRAP", "platform", "sentinelx", {"schema_tables": 12, "mode": "offline-ready"}),
        ("system@sentinelx.local", "Administrator", "RBAC_ACCOUNTS_SEEDED", "users", "demo-3", {"accounts": [u[0] for u in DEMO_USERS]}),
        ("system@sentinelx.local", "Administrator", "MODEL_TRAINED", "model_version", ml_engine.version, {"f1_score": metrics["f1_score"], "precision": metrics["precision"], "recall": metrics["recall"], "fpr": metrics["fpr"]}),
        ("analyst@sentinelx.local", "SOC Analyst", "SOAR_REQUESTED", "response_action", "ISOLATE_HOST:DC-PRIMARY-01", {"target": "DC-PRIMARY-01"}),
        ("admin@sentinelx.local", "Administrator", "SOAR_APPROVED", "response_action", "RATE_LIMIT_SUBNET:AUTH-GW-01", {"target": "AUTH-GW-01"}),
        ("admin@sentinelx.local", "Administrator", "SOAR_ROLLED_BACK", "response_action", "REVOKE_SESSION:FIN-WS-04", {"target": "FIN-WS-04"}),
    ]
    base_ts = now - timedelta(minutes=120)
    for idx, (actor, role, action, rtype, rid, details) in enumerate(seed_audit_events):
        append_audit(
            db,
            actor_email=actor,
            actor_role=role,
            action=action,
            resource_type=rtype,
            resource_id=rid,
            details=details,
            created_at=base_ts + timedelta(minutes=idx * 15),
            commit=False,
        )
    db.commit()
