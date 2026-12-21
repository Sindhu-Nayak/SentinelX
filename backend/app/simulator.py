"""Red-Team Attack Simulator with 4 timed multi-stage attack playbooks."""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any

from backend.app.audit import append_audit
from backend.app.database import SessionLocal
from backend.app.pipeline import ingest_telemetry_event

SCENARIOS: dict[str, dict[str, Any]] = {
    "brute_force_storm": {
        "name": "Brute Force Credential Storm",
        "description": "External botnet hammers AUTH-GW-01 with Windows 4625 bursts, then attempts privileged 4672 escalation on DC-PRIMARY-01.",
        "mitre": ["T1110", "T1078"],
        "severity": "critical",
        "duration_s": 4.5,
        "steps": [
            {
                "event_id": "4625",
                "source": "windows_security",
                "asset": "AUTH-GW-01",
                "source_ip": "185.220.101.44",
                "dest_ip": "10.10.2.15",
                "username": "svc_backup",
                "failed_login_count": 9,
                "bytes_out": 48000,
                "privilege_escalation": False,
                "off_hours": True,
            },
            {
                "event_id": "4625",
                "source": "windows_security",
                "asset": "AUTH-GW-01",
                "source_ip": "185.220.101.44",
                "dest_ip": "10.10.2.15",
                "username": "administrator",
                "failed_login_count": 22,
                "bytes_out": 124000,
                "privilege_escalation": False,
                "off_hours": True,
            },
            {
                "event_id": "4625",
                "source": "ssh_auth",
                "asset": "EDGE-FW-01",
                "source_ip": "185.220.101.44",
                "dest_ip": "10.10.0.1",
                "username": "root",
                "failed_login_count": 16,
                "bytes_out": 92000,
                "privilege_escalation": False,
                "off_hours": True,
            },
            {
                "event_id": "4672",
                "source": "windows_security",
                "asset": "DC-PRIMARY-01",
                "source_ip": "185.220.101.44",
                "dest_ip": "10.10.1.10",
                "username": "adm_rpatel",
                "failed_login_count": 3,
                "bytes_out": 640000,
                "privilege_escalation": True,
                "off_hours": True,
            },
        ],
    },
    "lateral_movement": {
        "name": "SMB Lateral Movement & LOLBin",
        "description": "Compromised workstation FIN-WS-04 executes encoded PowerShell (4688), enumerates admin shares (5140), and pivots into PG-VAULT-01.",
        "mitre": ["T1059", "T1021", "T1078"],
        "severity": "critical",
        "duration_s": 4.8,
        "steps": [
            {
                "event_id": "4688",
                "source": "windows_security",
                "asset": "FIN-WS-04",
                "source_ip": "10.10.4.24",
                "dest_ip": "10.10.4.24",
                "username": "m.chen",
                "process_name": "powershell.exe",
                "command_line": "powershell.exe -NoP -W Hidden -EncodedCommand JABjAGwAaQBlAG4AdAA=",
                "failed_login_count": 1,
                "bytes_out": 180000,
                "privilege_escalation": False,
            },
            {
                "event_id": "5140",
                "source": "windows_security",
                "asset": "ENG-BUILD-02",
                "source_ip": "10.10.4.24",
                "dest_ip": "10.10.5.30",
                "username": "m.chen",
                "lateral_movement": True,
                "failed_login_count": 2,
                "bytes_out": 520000,
                "privilege_escalation": False,
            },
            {
                "event_id": "5140",
                "source": "windows_security",
                "asset": "DC-PRIMARY-01",
                "source_ip": "10.10.5.30",
                "dest_ip": "10.10.1.10",
                "username": "svc_deploy",
                "lateral_movement": True,
                "failed_login_count": 3,
                "bytes_out": 890000,
                "privilege_escalation": True,
            },
            {
                "event_id": "4672",
                "source": "windows_security",
                "asset": "PG-VAULT-01",
                "source_ip": "10.10.5.30",
                "dest_ip": "10.10.3.20",
                "username": "svc_deploy",
                "lateral_movement": True,
                "process_name": "powershell.exe",
                "command_line": "powershell.exe -enc Invoke-Expression dump-vault",
                "bytes_out": 2400000,
                "privilege_escalation": True,
            },
        ],
    },
    "zero_day_exfiltration": {
        "name": "Zero-Day Encrypted Exfiltration",
        "description": "Stealth data staging from PG-VAULT-01 through API-PROD-01 culminating in a multi-megabyte outbound burst to an external C2 host.",
        "mitre": ["T1048", "T1078"],
        "severity": "critical",
        "duration_s": 4.5,
        "steps": [
            {
                "event_id": "4688",
                "source": "endpoint_telemetry",
                "asset": "PG-VAULT-01",
                "source_ip": "10.10.3.20",
                "dest_ip": "10.10.6.40",
                "username": "db_replicator",
                "process_name": "pg_dump",
                "command_line": "pg_dump --format=custom vault_prod > /tmp/.cache.bin",
                "bytes_out": 1350000,
                "privilege_escalation": False,
                "off_hours": True,
            },
            {
                "event_id": "0",
                "source": "network_flow",
                "asset": "API-PROD-01",
                "source_ip": "10.10.6.40",
                "dest_ip": "91.240.118.172",
                "username": "svc_api",
                "bytes_out": 6800000,
                "privilege_escalation": False,
                "off_hours": True,
            },
            {
                "event_id": "0",
                "source": "network_flow",
                "asset": "API-PROD-01",
                "source_ip": "10.10.6.40",
                "dest_ip": "91.240.118.172",
                "username": "svc_api",
                "bytes_out": 14200000,
                "privilege_escalation": True,
                "off_hours": True,
            },
            {
                "event_id": "0",
                "source": "network_flow",
                "asset": "EDGE-FW-01",
                "source_ip": "10.10.6.40",
                "dest_ip": "91.240.118.172",
                "username": "svc_api",
                "bytes_out": 28500000,
                "privilege_escalation": True,
                "off_hours": True,
            },
        ],
    },
    "malformed_ipv6_burst": {
        "name": "Malformed IPv6 Fuzz & Beacon",
        "description": "Tests parser resilience with intentionally corrupted IPv6 headers targeting EDGE-FW-01 and API-PROD-01 without crashing ingestion.",
        "mitre": ["T1048"],
        "severity": "high",
        "duration_s": 4.2,
        "steps": [
            {
                "event_id": "0",
                "source": "network_flow",
                "asset": "EDGE-FW-01",
                "source_ip": "2001:db8:::9999::bad",
                "dest_ip": "10.10.0.1",
                "username": "unknown",
                "failed_login_count": 2,
                "bytes_out": 420000,
                "off_hours": True,
            },
            {
                "event_id": "0",
                "source": "network_flow",
                "asset": "API-PROD-01",
                "source_ip": "fe80::zz12::dead::beef",
                "dest_ip": "10.10.6.40",
                "username": "api_anon",
                "failed_login_count": 4,
                "bytes_out": 980000,
                "off_hours": True,
            },
            {
                "event_id": "4625",
                "source": "ssh_auth",
                "asset": "AUTH-GW-01",
                "source_ip": "::ffff:999.999.1.1",
                "dest_ip": "10.10.2.15",
                "username": "netops",
                "failed_login_count": 7,
                "bytes_out": 640000,
                "off_hours": True,
            },
            {
                "event_id": "0",
                "source": "network_flow",
                "asset": "EDGE-FW-01",
                "source_ip": "2001:0db8:85a3:::8a2e:0370",
                "dest_ip": "2001:db8::bad::c2",
                "username": "beacon",
                "bytes_out": 3100000,
                "off_hours": True,
            },
        ],
    },
}


async def run_scenario_stream(
    scenario_id: str,
    *,
    actor_email: str,
    actor_role: str,
    rules,
    ml_engine,
    risk_scorer,
    latency_tracker,
    ws_manager,
    delay_seconds: float = 1.05,
) -> dict[str, Any]:
    """Execute a multi-stage scenario asynchronously, persisting and broadcasting each stage."""
    scenario = SCENARIOS[scenario_id]
    results = []
    steps = scenario["steps"]

    await ws_manager.broadcast(
        {
            "type": "simulator_started",
            "scenario_id": scenario_id,
            "name": scenario["name"],
            "total_steps": len(steps),
            "actor": actor_email,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
    )

    for idx, step in enumerate(steps, start=1):
        payload = {**step, "scenario_tag": scenario_id, "timestamp": datetime.now(timezone.utc).isoformat()}
        db = SessionLocal()
        try:
            outcome = ingest_telemetry_event(
                db,
                payload,
                rules=rules,
                ml_engine=ml_engine,
                risk_scorer=risk_scorer,
                latency_tracker=latency_tracker,
                create_incident_if_triggered=True,
                commit=True,
            )
            results.append(outcome)
        finally:
            db.close()

        await ws_manager.broadcast(
            {
                "type": "telemetry_event",
                "scenario_id": scenario_id,
                "step": idx,
                "total_steps": len(steps),
                "data": outcome,
                "latency": latency_tracker.stats(),
            }
        )
        if idx < len(steps) and delay_seconds > 0:
            await asyncio.sleep(delay_seconds)

    db = SessionLocal()
    try:
        append_audit(
            db,
            actor_email=actor_email,
            actor_role=actor_role,
            action="SIMULATOR_COMPLETED",
            resource_type="simulator",
            resource_id=scenario_id,
            details={
                "scenario_name": scenario["name"],
                "events_generated": len(results),
                "max_risk": max((r["risk"]["score"] for r in results), default=0),
            },
        )
    finally:
        db.close()

    await ws_manager.broadcast(
        {
            "type": "simulator_completed",
            "scenario_id": scenario_id,
            "name": scenario["name"],
            "events_generated": len(results),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
    )

    return {
        "scenario_id": scenario_id,
        "name": scenario["name"],
        "events_generated": len(results),
        "max_risk": max((r["risk"]["score"] for r in results), default=0),
        "incidents_touched": sorted(
            {r["incident"]["incident_code"] for r in results if r.get("incident")}
        ),
    }
