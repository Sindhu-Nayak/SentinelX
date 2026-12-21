"""Pure-Python forensic export generators: valid %PDF-1.4 dossier & RFC-4180 CSV."""
from __future__ import annotations

import csv
import io
from datetime import datetime, timezone
from typing import Any


def _pdf_escape(text: str) -> str:
    clean = (
        str(text)
        .encode("latin-1", errors="replace")
        .decode("latin-1")
        .replace("\\", "\\\\")
        .replace("(", "\\(")
        .replace(")", "\\)")
    )
    return clean


def _wrap_text(text: str, width: int = 86) -> list[str]:
    words = str(text or "").split()
    if not words:
        return [""]
    lines: list[str] = []
    cur = words[0]
    for w in words[1:]:
        if len(cur) + 1 + len(w) <= width:
            cur += " " + w
        else:
            lines.append(cur)
            cur = w
    lines.append(cur)
    return lines


def generate_incident_pdf(
    incident: dict[str, Any],
    linked_events: list[dict[str, Any]],
    soar_actions: list[dict[str, Any]],
    audit_status: dict[str, Any],
) -> bytes:
    """Build a crisp, valid pure-Python %PDF-1.4 forensic incident dossier."""
    page_w, page_h = 612, 792  # US Letter
    margin_l = 44
    content_ops: list[str] = []

    def draw_rect(x: float, y: float, w: float, h: float, r: float, g: float, b: float) -> None:
        content_ops.append(f"{r:.3f} {g:.3f} {b:.3f} rg {x:.1f} {y:.1f} {w:.1f} {h:.1f} re f")

    def draw_text(x: float, y: float, text: str, font: str = "F1", size: int = 10, rgb=(0.12, 0.16, 0.22)) -> None:
        r, g, b = rgb
        content_ops.append(
            f"BT /{font} {size} Tf {r:.3f} {g:.3f} {b:.3f} rg 1 0 0 1 {x:.1f} {y:.1f} Tm ({_pdf_escape(text)}) Tj ET"
        )

    def draw_line(x1: float, y1: float, x2: float, y2: float, rgb=(0.78, 0.83, 0.89), width: float = 0.7) -> None:
        r, g, b = rgb
        content_ops.append(f"{width:.2f} w {r:.3f} {g:.3f} {b:.3f} RG {x1:.1f} {y1:.1f} m {x2:.1f} {y2:.1f} l S")

    # Header Banner (Obsidian Navy)
    draw_rect(0, page_h - 86, page_w, 86, 0.03, 0.05, 0.08)
    draw_rect(0, page_h - 89, page_w, 3, 0.00, 0.90, 0.77)  # Cyan accent strip
    draw_text(margin_l, page_h - 36, "SENTINELX  //  FORENSIC INCIDENT DOSSIER", "F2", 16, (0.00, 0.90, 0.77))
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    draw_text(
        margin_l,
        page_h - 56,
        f"Incident: {incident.get('incident_code', 'INC-N/A')}   |   Generated: {generated_at}",
        "F1",
        9,
        (0.76, 0.82, 0.89),
    )
    draw_text(
        margin_l,
        page_h - 72,
        f"Policy Version: {incident.get('policy_version', 'risk-v1')}   |   Audit Tag: {incident.get('audit_tag', 'n/a')}",
        "F3",
        8,
        (0.60, 0.72, 0.80),
    )

    y = page_h - 114

    # Severity Badge Box
    sev = str(incident.get("severity", "medium")).upper()
    sev_rgb = {
        "CRITICAL": (0.85, 0.18, 0.22),
        "HIGH": (0.90, 0.50, 0.06),
        "MEDIUM": (0.82, 0.65, 0.10),
        "LOW": (0.08, 0.62, 0.45),
    }.get(sev, (0.35, 0.45, 0.55))
    draw_rect(margin_l, y - 4, 88, 20, *sev_rgb)
    draw_text(margin_l + 8, y + 2, f"{sev}  {incident.get('risk_score', 0)}/100", "F2", 9, (1, 1, 1))
    draw_text(margin_l + 100, y + 2, incident.get("title", "Security Incident")[:68], "F2", 12, (0.07, 0.11, 0.16))
    y -= 24

    # Metadata Grid
    draw_rect(margin_l, y - 62, page_w - 2 * margin_l, 64, 0.95, 0.97, 0.99)
    draw_line(margin_l, y + 2, page_w - margin_l, y + 2, (0.78, 0.84, 0.90))
    draw_line(margin_l, y - 62, page_w - margin_l, y - 62, (0.78, 0.84, 0.90))
    meta_rows = [
        ("Status", incident.get("status", "Open"), "Asset Hostname", incident.get("asset_hostname", "UNKNOWN")),
        ("Source IP", incident.get("source_ip", "0.0.0.0"), "MITRE Technique", f"{incident.get('primary_technique', 'T1078')} ({incident.get('primary_tactic', 'N/A')})"),
        ("Escalation Req.", "YES" if incident.get("requires_escalation") else "NO", "Assigned To", incident.get("assigned_to_email") or "Unassigned"),
    ]
    row_y = y - 14
    for l1, v1, l2, v2 in meta_rows:
        draw_text(margin_l + 10, row_y, f"{l1}:", "F2", 8, (0.32, 0.39, 0.48))
        draw_text(margin_l + 92, row_y, str(v1)[:34], "F1", 9, (0.08, 0.12, 0.18))
        draw_text(margin_l + 278, row_y, f"{l2}:", "F2", 8, (0.32, 0.39, 0.48))
        draw_text(margin_l + 365, row_y, str(v2)[:30], "F1", 9, (0.08, 0.12, 0.18))
        row_y -= 18
    y -= 82

    # Section: Executive Summary & Risk Policy Rationale
    draw_text(margin_l, y, "1. EXECUTIVE SUMMARY & RISK RATIONALE", "F2", 10, (0.04, 0.28, 0.35))
    draw_line(margin_l, y - 4, page_w - margin_l, y - 4, (0.00, 0.65, 0.58), 1.0)
    y -= 18
    for line in _wrap_text(incident.get("description", "No description recorded."), 94)[:3]:
        draw_text(margin_l, y, line, "F1", 9)
        y -= 12
    draw_text(margin_l, y - 2, f"Policy Rationale: {str(incident.get('rationale', ''))[:90]}", "F3", 8, (0.20, 0.28, 0.36))
    y -= 24

    # Section: XAI Feature Attribution Waterfall
    draw_text(margin_l, y, "2. EXPLAINABLE AI (XAI) FEATURE ATTRIBUTION", "F2", 10, (0.04, 0.28, 0.35))
    draw_line(margin_l, y - 4, page_w - margin_l, y - 4, (0.00, 0.65, 0.58), 1.0)
    y -= 18
    attrs = incident.get("xai_attributions") or []
    if not attrs:
        draw_text(margin_l, y, "No Isolation Forest feature attributions attached to this incident.", "F1", 9, (0.4, 0.45, 0.5))
        y -= 14
    else:
        for attr in attrs[:6]:
            label = str(attr.get("label", attr.get("feature", "feature")))[:26]
            pct = float(attr.get("contribution_pct", 0.0))
            val = attr.get("value", 0)
            z = attr.get("z_score", 0)
            draw_text(margin_l, y, f"{label}", "F1", 8)
            bar_x = margin_l + 150
            bar_max_w = 220
            draw_rect(bar_x, y - 2, bar_max_w, 9, 0.90, 0.93, 0.96)
            bar_w = max(2.0, min(bar_max_w, (pct / 100.0) * bar_max_w))
            draw_rect(bar_x, y - 2, bar_w, 9, 0.00, 0.72, 0.64)
            draw_text(bar_x + bar_max_w + 10, y, f"{pct:5.1f}%  (val={val}, z={z})", "F3", 8)
            y -= 15
    y -= 10

    # Section: Linked Evidence / Telemetry Events
    draw_text(margin_l, y, "3. LINKED TELEMETRY EVIDENCE", "F2", 10, (0.04, 0.28, 0.35))
    draw_line(margin_l, y - 4, page_w - margin_l, y - 4, (0.00, 0.65, 0.58), 1.0)
    y -= 16
    if not linked_events:
        draw_text(margin_l, y, "No linked raw log events recorded.", "F1", 9, (0.4, 0.45, 0.5))
        y -= 14
    else:
        for ev in linked_events[:7]:
            line = (
                f"[{str(ev.get('event_timestamp', ''))[:19]}] EID:{ev.get('event_id', '-')} "
                f"SRC:{str(ev.get('source_ip', '-'))[:24]} FAIL:{ev.get('failed_login_count', 0)} "
                f"OUT:{ev.get('bytes_out', 0)}B ANOM:{float(ev.get('anomaly_score', 0)):.2f}"
            )
            draw_text(margin_l, y, line[:98], "F3", 7)
            y -= 12
    y -= 10

    # Section: SOAR Response Actions
    draw_text(margin_l, y, "4. SOAR RESPONSE HISTORY", "F2", 10, (0.04, 0.28, 0.35))
    draw_line(margin_l, y - 4, page_w - margin_l, y - 4, (0.00, 0.65, 0.58), 1.0)
    y -= 16
    if not soar_actions:
        draw_text(margin_l, y, "No automated/approval-gated SOAR actions dispatched for this incident.", "F1", 9, (0.4, 0.45, 0.5))
        y -= 14
    else:
        for act in soar_actions[:6]:
            line = (
                f"{act.get('kind', 'ACTION')} -> {act.get('target', '-')} | "
                f"Status: {act.get('status', '-')} | Approved: {act.get('approved_by_email') or 'Pending'}"
            )
            draw_text(margin_l, y, line[:95], "F1", 8)
            y -= 12
    y -= 10

    # Section: Analyst Notes
    notes = incident.get("notes") or []
    if notes and y > 120:
        draw_text(margin_l, y, "5. ANALYST INVESTIGATION NOTES", "F2", 10, (0.04, 0.28, 0.35))
        draw_line(margin_l, y - 4, page_w - margin_l, y - 4, (0.00, 0.65, 0.58), 1.0)
        y -= 16
        for n in notes[-4:]:
            if isinstance(n, dict):
                txt = f"[{str(n.get('created_at', ''))[:19]}] {n.get('author', 'analyst')}: {n.get('text', '')}"
            else:
                txt = str(n)
            draw_text(margin_l, y, txt[:94], "F1", 8)
            y -= 12

    # Footer: Cryptographic Audit Integrity Stamp
    draw_rect(0, 0, page_w, 52, 0.94, 0.96, 0.98)
    draw_line(0, 52, page_w, 52, (0.00, 0.65, 0.58), 1.0)
    chain_state = "VERIFIED INTACT" if audit_status.get("valid") else "INTEGRITY ALERT"
    draw_text(
        margin_l,
        30,
        f"SHA-256 AUDIT LEDGER STAMP: {chain_state}  |  Entries: {audit_status.get('total_entries', 0)}",
        "F2",
        8,
        (0.05, 0.45, 0.30) if audit_status.get("valid") else (0.80, 0.15, 0.15),
    )
    draw_text(
        margin_l,
        16,
        f"Chain Head Hash: {str(audit_status.get('head_hash', ''))[:64]}",
        "F3",
        7,
        (0.30, 0.38, 0.46),
    )

    stream = "\n".join(content_ops).encode("latin-1")

    objects: list[bytes] = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        f"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {page_w} {page_h}] /Resources << /Font << /F1 4 0 R /F2 5 0 R /F3 6 0 R >> >> /Contents 7 0 R >>\nendobj\n".encode("latin-1"),
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n",
        b"6 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n",
        f"7 0 obj\n<< /Length {len(stream)} >>\nstream\n".encode("latin-1") + stream + b"\nendstream\nendobj\n",
    ]

    buf = io.BytesIO()
    buf.write(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = [0]
    for obj in objects:
        offsets.append(buf.tell())
        buf.write(obj)

    xref_pos = buf.tell()
    buf.write(f"xref\n0 {len(offsets)}\n".encode("latin-1"))
    buf.write(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.write(f"{off:010d} 00000 n \n".encode("latin-1"))

    buf.write(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("latin-1")
    )
    return buf.getvalue()


def generate_logs_csv(rows: list[dict[str, Any]]) -> str:
    output = io.StringIO()
    fields = [
        "event_uid",
        "event_timestamp",
        "event_id",
        "source",
        "asset_hostname",
        "source_ip",
        "dest_ip",
        "username",
        "failed_login_count",
        "bytes_out",
        "privilege_escalation",
        "ipv6_malformed",
        "severity",
        "anomaly_score",
        "ingestion_latency_ms",
        "scenario_tag",
    ]
    writer = csv.DictWriter(output, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow(row)
    return output.getvalue()
