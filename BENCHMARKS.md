# SentinelX Benchmarks & Verification Report

Measured on Windows 11 / Python 3.11.9 (`.venv`) on `2026-12-21`.

## 1. Automated Test Suite (`.\.venv\Scripts\pytest.exe -v`)

- **Result**: `18 passed in 4.31s` (100% pass, **0 warnings**)
- **Files**:
  - `tests/test_core_rbac_audit.py` (6 tests): scrypt hashing, 12-table 3NF schema, health & static UI, 3-role JWT login & 401 checks, 8 enterprise assets, SHA-256 audit verification & non-mutating tamper detection
  - `tests/test_domain_modules.py` (3 tests): `RuleDetectionEngine` MITRE coverage, `DynamicRiskScorer` contract, `SimulatedSOARDispatcher` lifecycle
  - `tests/test_ml_pipeline.py` (4 tests): Windows/malformed IPv6 normalizer resilience, realistic Isolation Forest metrics bounds (`0.90 <= F1 < 1.0`, `0.0 < FPR < 0.03`), telemetry ingestion XAI/risk metadata, Admin-only retrain gate
  - `tests/test_soar_simulator_exports.py` (5 tests): SOAR RBAC (`403` Analyst approve, `200` Admin approve/rollback & quarantine flip), all 4 Red-Team Simulator scenarios, `%PDF-1.4` & CSV exports, MITRE matrix & `/ws/telemetry` WebSocket ping/pong, custom live event injector (`POST /api/simulator/inject`, malformed IPv6 resilience, `403` Viewer RBAC)

## 2. Real Scikit-learn `IsolationForest` Evaluation (`seed=42` benchmark)

- **Algorithm**: `sklearn.ensemble.IsolationForest` (`n_estimators=200`, `contamination=0.03`, `StandardScaler`)
- **Training Samples**: `1,218` (held-out test split: `400` normal including overlapping borderline admin/backup/retry bursts + `120` multi-vector attacks including subtle low-and-slow probes across T1110, T1078, T1021, T1048, T1059, malformed IPv6)
- **Calibrated Threshold**: `0.61`
- **Precision**: `0.9583` (95.83%)
- **Recall**: `0.9583` (95.83%)
- **F1-Score**: `0.9583` (95.83% — target `0.91 <= F1 <= 0.97`)
- **False Positive Rate (FPR)**: `0.0125` (1.25% — target `0.5% <= FPR <= 2.5%`)

> *Note*: Evaluation metrics reflect the deterministic synthetic enterprise benchmark dataset with overlapping borderline traffic for offline reproducibility; real production telemetry will vary by environment.

## 3. End-to-End Ingestion & Inference Latency (Live Smoke Test)

Measured across normalized → rule → Isolation Forest + XAI → DynamicRiskScorer → SQLite WAL persisted events:

| Metric | Measured Latency |
| :--- | :--- |
| **P50** | `8.38 ms` |
| **Average** | `8.40 ms` |
| **P95** | `9.32 ms` |
| **Max** | `9.58 ms` |
| **Custom Live Inject (`POST /api/simulator/inject`)** | `9.13 ms` |

## 4. Live HTTP Server Smoke Test (`127.0.0.1:8019`)

- `GET /api/health` → `200 OK` (`status=ok`, `ml_model=if-v1.0.0`)
- `GET /`, `/styles.css`, `/app.js`, `/charts.js` → `200 OK` (zero external CDN requests)
- `POST /api/auth/login` (Admin, SOC Analyst, Viewer) → `200 OK` with role-scoped JWTs
- `POST /api/soar/request` (Analyst) → `200 OK` (`PENDING_APPROVAL`)
- `POST /api/soar/{id}/approve` (Analyst) → `403 Forbidden` (server-side RBAC enforced)
- `POST /api/soar/{id}/approve` (Admin) → `200 OK` (`EXECUTED`)
- `POST /api/soar/{id}/rollback` (Admin) → `200 OK` (`ROLLED_BACK`)
- `POST /api/simulator/launch/brute_force_storm?sync=true` → `200 OK` (`4` events, `max_risk=86`)
- `GET /api/audit/verify` → `200 OK` (`valid=true`, `13` entries)
- `POST /api/audit/simulate-tamper-check` (Admin) → `200 OK` (`tamper_detected=true`, `db_mutated=false`)
- `GET /api/reports/incident/{id}/pdf` → `200 OK` (`5,443` bytes, header `b'%PDF-1.4'`)
- `GET /api/reports/logs/csv` → `200 OK` (`3,827` chars)
