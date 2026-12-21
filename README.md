# SentinelX — Tactical Obsidian SOC Command Center

Offline-ready enterprise Security Operations Center (SOC) platform powered by **FastAPI**, **SQLAlchemy 2.0 (12-table 3NF schema)**, **Scikit-learn `IsolationForest` + XAI feature attribution**, **approval-gated SOAR**, **SHA-256 hash-chained audit ledger**, **WebSocket live telemetry**, and a **zero-CDN HTML5/SVG Command Center UI**.

## Quick Launch (Windows 11)

Double-click **`Launch_SentinelX.bat`** or run from PowerShell (bypasses `PSSecurityException`):

```powershell
cd C:\Users\sindh\Documents\Codex\2026-12-20\new-chat\work\SentinelX
.\Launch_SentinelX.bat
```

You can also run `.\start_sentinelx.ps1` directly if script execution is enabled. This launches FastAPI via `.venv` on `http://127.0.0.1:8000` and opens your browser automatically.

## Demo Accounts (1-Click Fill Pills on Login Screen)

| Role | Email | Password | Capabilities |
| :--- | :--- | :--- | :--- |
| **Administrator** | `admin@sentinelx.local` | `Admin@SentinelX1!` | Full governance: SOAR Approve/Rollback, ML Retrain, Tamper-Check Test |
| **SOC Analyst** | `analyst@sentinelx.local` | `Analyst@SentinelX1!` | Telemetry ingest, Incident triage, Notes, Red-Team Simulator, Request SOAR |
| **Viewer** | `viewer@sentinelx.local` | `Viewer@SentinelX1!` | Read-only executive visibility, Forensic PDF/CSV export, Chain verification |

## 3-Minute HOD Live Demo Walkthrough

1. **0:00 — Login Gateway & Command Overview**: Click the **Administrator** demo pill → **Authenticate**. Show the live KPI strip (Active Critical Incidents, P95 Latency ms, Isolation Forest F1, Audit Chain `VERIFIED ✓`, Quarantined Nodes), anomaly time-series chart, and live WebSocket ticker. Toggle **Daylight / Obsidian** theme in the top bar.
2. **0:40 — Live Red-Team Attack & Animated Topology**: Switch to **Attack Topology**, open the persistent **Red Team Simulator** drawer, and launch **`Brute Force Credential Storm`**. Watch animated directional attack beams strike `AUTH-GW-01`, `EDGE-FW-01`, and `DC-PRIMARY-01` in real time. Click `DC-PRIMARY-01` to open the **Blast-Radius Inspector** drawer.
3. **1:20 — Incident Triage, XAI & Forensic PDF**: Open **Incidents & XAI**. Press keyboard shortcuts **`A`** (Assign), **`E`** (Escalate), or **`R`** (Resolve). Walk through the **XAI Feature Attribution ("Why Flagged")** bars and risk policy metadata (`policy_version`, `audit_tag`, `rationale`). Click **Export Forensic PDF** to download a valid `%PDF-1.4` dossier.
4. **1:55 — MITRE ATT&CK Heatmap**: Open **MITRE ATT&CK**, click any active tactic/technique (`T1110`, `T1078`, `T1021`, `T1059`, `T1048`) to jump straight into filtered incidents.
5. **2:15 — Approval-Gated SOAR Quarantine**: Open **SOAR Response**, approve a pending `ISOLATE_HOST` action as Administrator. Return to **Attack Topology** to show the amber **`QUARANTINED`** lock overlay on the host, then Rollback to lift isolation cleanly.
6. **2:40 — ML Diagnostics & Cryptographic Tamper Proof**: Open **ML & Drift Lab** to show real `IsolationForest` Precision/Recall/F1/FPR and anomaly histogram (plus **Retrain Model Now**). Finish on **Audit & RBAC** and click **Verify Cryptographic Chain** → **Test Tamper Detection** (proves in-memory tamper detection without mutating the persistent DB).

## Architecture Summary

- **Backend**: `backend/app/main.py` (FastAPI + WebSocket `/ws/telemetry` + static mount at `/`)
- **Database**: 12 normalized tables (`backend/app/models.py`) supporting PostgreSQL (`DATABASE_URL`) or SQLite WAL (`sentinelx.db`)
- **Security**: Salted `hashlib.scrypt` + `hmac.compare_digest` + `PyJWT` RBAC (`backend/app/security.py`)
- **Audit**: Append-only SHA-256 hash chain (`backend/app/audit.py`)
- **ML & Detection**: Canonical log normalizer + malformed IPv6 resilience (`backend/app/normalizer.py`), Scikit-learn `IsolationForest` + XAI (`backend/app/ml_engine.py`), `RuleDetectionEngine`, `DynamicRiskScorer`, `SimulatedSOARDispatcher`
- **Exports**: Pure-Python valid `%PDF-1.4` forensic dossier and CSV exporter (`backend/app/exports.py`)
- **Frontend**: Self-contained ES-Module UI in `backend/app/static/` (`index.html`, `styles.css`, `app.js`, `charts.js`) with zero external CDNs

## Verification

```powershell
.\.venv\Scripts\pytest.exe -v
```
