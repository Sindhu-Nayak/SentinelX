"""Append-only SHA-256 hash-chained audit ledger and tamper-detection verifier."""
from __future__ import annotations

import copy
import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.models import AuditLog

GENESIS_HASH = "0" * 64


def canonical_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def _format_ts(ts: datetime | str) -> str:
    if isinstance(ts, str):
        return ts
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(timezone.utc).isoformat()


def build_hash_payload(
    *,
    sequence_no: int,
    actor_email: str,
    actor_role: str,
    action: str,
    resource_type: str,
    resource_id: str,
    details: dict[str, Any],
    created_at: datetime | str,
) -> dict[str, Any]:
    return {
        "sequence_no": sequence_no,
        "actor_email": actor_email,
        "actor_role": actor_role,
        "action": action,
        "resource_type": resource_type,
        "resource_id": str(resource_id),
        "details": details or {},
        "created_at": _format_ts(created_at),
    }


def compute_entry_hash(prev_hash: str, payload: dict[str, Any]) -> str:
    material = f"{prev_hash}{canonical_json(payload)}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def append_audit(
    db: Session,
    *,
    actor_email: str,
    actor_role: str,
    action: str,
    resource_type: str,
    resource_id: str,
    details: Optional[dict[str, Any]] = None,
    created_at: Optional[datetime] = None,
    commit: bool = True,
) -> AuditLog:
    last = db.execute(select(AuditLog).order_by(AuditLog.sequence_no.desc()).limit(1)).scalar_one_or_none()
    seq = (last.sequence_no + 1) if last else 1
    prev_hash = last.entry_hash if last else GENESIS_HASH
    ts = (created_at or datetime.now(timezone.utc)).replace(microsecond=0)
    clean_details = details or {}
    payload = build_hash_payload(
        sequence_no=seq,
        actor_email=actor_email,
        actor_role=actor_role,
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id),
        details=clean_details,
        created_at=ts,
    )
    entry_hash = compute_entry_hash(prev_hash, payload)
    record = AuditLog(
        sequence_no=seq,
        actor_email=actor_email,
        actor_role=actor_role,
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id),
        details=clean_details,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
        created_at=ts,
    )
    db.add(record)
    if commit:
        db.commit()
        db.refresh(record)
    else:
        db.flush()
    return record


def verify_entries(entries: list[dict[str, Any]]) -> dict[str, Any]:
    checked_at = datetime.now(timezone.utc).isoformat()
    if not entries:
        return {
            "valid": True,
            "total_entries": 0,
            "verified_entries": 0,
            "head_hash": GENESIS_HASH,
            "broken_at_sequence": None,
            "reason": "Ledger is empty (genesis state verified).",
            "checked_at": checked_at,
        }

    expected_prev = GENESIS_HASH
    for idx, item in enumerate(entries):
        seq = item["sequence_no"]
        if item["prev_hash"] != expected_prev:
            return {
                "valid": False,
                "total_entries": len(entries),
                "verified_entries": idx,
                "head_hash": entries[-1]["entry_hash"],
                "broken_at_sequence": seq,
                "reason": (
                    f"Chain linkage mismatch at sequence #{seq}: "
                    f"expected prev_hash={expected_prev[:12]}... got {item['prev_hash'][:12]}..."
                ),
                "checked_at": checked_at,
            }
        payload = build_hash_payload(
            sequence_no=seq,
            actor_email=item["actor_email"],
            actor_role=item["actor_role"],
            action=item["action"],
            resource_type=item["resource_type"],
            resource_id=item["resource_id"],
            details=item.get("details") or {},
            created_at=item["created_at"],
        )
        recomputed = compute_entry_hash(expected_prev, payload)
        if item["entry_hash"] != recomputed:
            return {
                "valid": False,
                "total_entries": len(entries),
                "verified_entries": idx,
                "head_hash": entries[-1]["entry_hash"],
                "broken_at_sequence": seq,
                "reason": (
                    f"Hash integrity violation at sequence #{seq}: "
                    f"stored={item['entry_hash'][:12]}... recomputed={recomputed[:12]}..."
                ),
                "checked_at": checked_at,
            }
        expected_prev = item["entry_hash"]

    return {
        "valid": True,
        "total_entries": len(entries),
        "verified_entries": len(entries),
        "head_hash": expected_prev,
        "broken_at_sequence": None,
        "reason": f"All {len(entries)} SHA-256 hash-chained audit entries verified intact.",
        "checked_at": checked_at,
    }


def _rows_to_dicts(rows: list[AuditLog]) -> list[dict[str, Any]]:
    return [
        {
            "id": r.id,
            "sequence_no": r.sequence_no,
            "actor_email": r.actor_email,
            "actor_role": r.actor_role,
            "action": r.action,
            "resource_type": r.resource_type,
            "resource_id": r.resource_id,
            "details": copy.deepcopy(r.details or {}),
            "prev_hash": r.prev_hash,
            "entry_hash": r.entry_hash,
            "created_at": _format_ts(r.created_at),
        }
        for r in rows
    ]


def verify_chain(db: Session) -> dict[str, Any]:
    rows = db.execute(select(AuditLog).order_by(AuditLog.sequence_no.asc())).scalars().all()
    return verify_entries(_rows_to_dicts(rows))


def simulate_tamper_check(db: Session) -> dict[str, Any]:
    """Prove tamper detection in-memory without mutating the database."""
    rows = db.execute(select(AuditLog).order_by(AuditLog.sequence_no.asc())).scalars().all()
    original_dicts = _rows_to_dicts(rows)
    baseline = verify_entries(original_dicts)
    if not original_dicts:
        return {
            "tamper_detected": False,
            "db_mutated": False,
            "baseline_verification": baseline,
            "tampered_verification": baseline,
            "message": "No audit entries available to simulate tampering.",
        }

    tampered = copy.deepcopy(original_dicts)
    target_idx = len(tampered) // 2
    target = tampered[target_idx]
    original_action = target["action"]
    target["action"] = f"{original_action}_TAMPERED"
    target["details"] = {**(target.get("details") or {}), "_injected": "unauthorized_edit"}

    tampered_result = verify_entries(tampered)
    return {
        "tamper_detected": not tampered_result["valid"],
        "db_mutated": False,
        "target_sequence": target["sequence_no"],
        "original_action": original_action,
        "simulated_mutation": f"In-memory edit of action to '{target['action']}' and injected payload field.",
        "baseline_verification": baseline,
        "tampered_verification": tampered_result,
        "message": (
            f"Tamper detection SUCCEEDED: in-memory edit on seq #{target['sequence_no']} "
            f"was caught immediately while the persistent DB ledger remains intact."
        ),
    }
