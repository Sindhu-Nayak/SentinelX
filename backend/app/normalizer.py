"""Canonical log normalizer for Windows Security, SSH/network, and malformed IPv6 events."""
from __future__ import annotations

import ipaddress
import threading
import time
from collections import deque
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

import numpy as np

FEATURE_NAMES = [
    "failed_login_count",
    "bytes_out_mb",
    "privilege_escalation",
    "suspicious_cmd",
    "lateral_share_access",
    "ipv6_malformed",
    "off_hours",
]

FEATURE_LABELS = {
    "failed_login_count": "Failed Auth Burst",
    "bytes_out_mb": "Outbound Transfer (MB)",
    "privilege_escalation": "Privilege Escalation",
    "suspicious_cmd": "Suspicious Script/Cmd",
    "lateral_share_access": "Lateral Share / 5140",
    "ipv6_malformed": "Malformed IPv6 Header",
    "off_hours": "Off-Hours Activity",
}

WINDOWS_EVENT_LABELS = {
    "4624": "Successful Logon",
    "4625": "Failed Logon",
    "4672": "Special Privileges Assigned",
    "4688": "Process Created",
    "5140": "Network Share Accessed",
}

SUSPICIOUS_CMD_KEYWORDS = (
    "powershell",
    "-enc",
    "encodedcommand",
    "mimikatz",
    "certutil",
    "rundll32",
    "invoke-expression",
    "iex(",
    "bash -i",
    "nc -e",
    "vssadmin",
    "secretsdump",
)


class LatencyTracker:
    """Thread-safe rolling latency tracker computing P50/P95/avg/max in ms."""

    def __init__(self, maxlen: int = 500):
        self._samples: deque[float] = deque(maxlen=maxlen)
        self._lock = threading.Lock()

    def record(self, ms: float) -> None:
        with self._lock:
            self._samples.append(max(0.0, float(ms)))

    def stats(self) -> dict[str, float]:
        with self._lock:
            if not self._samples:
                return {"p50_ms": 0.0, "p95_ms": 0.0, "avg_ms": 0.0, "max_ms": 0.0, "count": 0}
            arr = np.array(self._samples, dtype=np.float64)
            return {
                "p50_ms": round(float(np.percentile(arr, 50)), 2),
                "p95_ms": round(float(np.percentile(arr, 95)), 2),
                "avg_ms": round(float(np.mean(arr)), 2),
                "max_ms": round(float(np.max(arr)), 2),
                "count": int(arr.size),
            }


def _safe_parse_ip(raw_ip: Any) -> tuple[str, bool, bool]:
    """Return (display_ip, is_valid, is_malformed_ipv6)."""
    if raw_ip is None:
        return "0.0.0.0", True, False
    ip_str = str(raw_ip).strip()
    if not ip_str:
        return "0.0.0.0", True, False
    # Strip optional brackets around IPv6 like [2001:db8::1]
    cleaned = ip_str.strip("[]")
    try:
        parsed = ipaddress.ip_address(cleaned)
        return str(parsed), True, False
    except ValueError:
        looks_ipv6 = ":" in cleaned
        return ip_str[:128], False, looks_ipv6


def _safe_parse_timestamp(raw_ts: Any) -> datetime:
    if isinstance(raw_ts, datetime):
        return raw_ts.astimezone(timezone.utc) if raw_ts.tzinfo else raw_ts.replace(tzinfo=timezone.utc)
    if isinstance(raw_ts, str) and raw_ts.strip():
        candidate = raw_ts.strip().replace("Z", "+00:00")
        try:
            dt = datetime.fromisoformat(candidate)
            return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return datetime.now(timezone.utc)


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return max(0, int(float(value)))
    except (TypeError, ValueError):
        return default


def _infer_source(raw: dict[str, Any], event_id: str) -> str:
    explicit = str(raw.get("source") or "").strip().lower()
    if explicit:
        return explicit
    if event_id in WINDOWS_EVENT_LABELS:
        return "windows_security"
    if str(raw.get("protocol", "")).lower() == "ssh" or "ssh" in str(raw.get("message", "")).lower():
        return "ssh_auth"
    if raw.get("bytes_out") or raw.get("dest_ip"):
        return "network_flow"
    return "endpoint_telemetry"


def normalize_event(raw: dict[str, Any]) -> tuple[dict[str, Any], np.ndarray]:
    """Normalize arbitrary raw event dict into canonical UTC JSON + ML feature vector."""
    start = time.perf_counter()

    raw_event_id = raw.get("event_id") or raw.get("EventID") or raw.get("win_event_id") or "0"
    event_id = str(raw_event_id).strip()
    source = _infer_source(raw, event_id)
    asset = str(raw.get("asset") or raw.get("hostname") or raw.get("Computer") or "UNKNOWN").strip().upper()
    raw_src_ip = raw.get("source_ip") or raw.get("src_ip") or raw.get("IpAddress") or "0.0.0.0"
    src_ip, src_valid, src_malformed_v6 = _safe_parse_ip(raw_src_ip)

    raw_dest_ip = raw.get("dest_ip") or raw.get("dst_ip") or None
    dest_ip: str | None = None
    dst_malformed_v6 = False
    if raw_dest_ip:
        dest_ip, _, dst_malformed_v6 = _safe_parse_ip(raw_dest_ip)

    ipv6_malformed = bool(src_malformed_v6 or dst_malformed_v6 or raw.get("ipv6_malformed"))
    username = str(raw.get("username") or raw.get("TargetUserName") or raw.get("user") or "system").strip()
    failed_login_count = _safe_int(raw.get("failed_login_count"), 1 if event_id == "4625" else 0)
    bytes_out = _safe_int(raw.get("bytes_out"), 0)
    bytes_in = _safe_int(raw.get("bytes_in"), 0)
    privilege_escalation = bool(raw.get("privilege_escalation") or event_id == "4672")
    process_name = str(raw.get("process_name") or raw.get("NewProcessName") or "").strip() or None
    command_line = str(raw.get("command_line") or raw.get("CommandLine") or "").strip() or None
    lateral_share = bool(event_id == "5140" or raw.get("lateral_movement"))

    cmd_lower = f"{process_name or ''} {command_line or ''}".lower()
    suspicious_cmd = bool(any(tok in cmd_lower for tok in SUSPICIOUS_CMD_KEYWORDS))

    ts = _safe_parse_timestamp(raw.get("timestamp") or raw.get("event_timestamp") or raw.get("TimeCreated"))
    hour = ts.hour
    # Off-hours: 22:00 - 05:59 UTC (unless caller explicitly provides off_hours)
    if "off_hours" in raw:
        off_hours = 1.0 if raw.get("off_hours") else 0.0
    else:
        off_hours = 1.0 if (hour >= 22 or hour < 6) else 0.0

    asset_criticality = float(raw.get("asset_criticality") if raw.get("asset_criticality") is not None else 0.5)
    asset_criticality = max(0.0, min(1.0, asset_criticality))

    event_uid = str(raw.get("event_uid") or f"evt-{uuid4().hex[:12]}")

    normalized = {
        "event_uid": event_uid,
        "event_id": event_id,
        "event_label": WINDOWS_EVENT_LABELS.get(event_id, "Network/Security Event"),
        "source": source,
        "asset": asset,
        "source_ip": src_ip,
        "source_ip_valid": src_valid,
        "dest_ip": dest_ip,
        "ipv6_malformed": ipv6_malformed,
        "username": username,
        "timestamp": ts.isoformat(),
        "failed_login_count": failed_login_count,
        "bytes_out": bytes_out,
        "bytes_in": bytes_in,
        "privilege_escalation": privilege_escalation,
        "lateral_movement": lateral_share,
        "process_name": process_name,
        "command_line": command_line,
        "suspicious_cmd": suspicious_cmd,
        "asset_criticality": asset_criticality,
        "off_hours": bool(off_hours),
        "scenario_tag": raw.get("scenario_tag"),
        "parser_notes": (
            "Malformed IPv6 preserved safely for anomaly scoring"
            if ipv6_malformed
            else "Canonical UTC normalization succeeded"
        ),
        "normalize_ms": round((time.perf_counter() - start) * 1000.0, 3),
    }

    features = np.array(
        [
            float(failed_login_count),
            float(bytes_out) / 1_000_000.0,
            1.0 if privilege_escalation else 0.0,
            1.0 if suspicious_cmd else 0.0,
            1.0 if lateral_share else 0.0,
            1.0 if ipv6_malformed else 0.0,
            float(off_hours),
        ],
        dtype=np.float64,
    )
    return normalized, features
