# System Architecture & Threat Detection Reference

## High-Level Data Flow

```text
Browser (Vanilla JS SOC UI)
   │  (HTTP JSON + XHR Multipart Upload, CSP enforced, zero secrets)
   ▼
Flask REST API (backend/app.py)
   ├── Security Layer (backend/security.py)
   │     └─ Allowlist, double-extension check, UUID quarantine, read-only chmod, streaming SHA-256
   ├── Volatility 3 Service (backend/volatility_service.py)
   │     └─ Subprocess list args (no shell=True) -> pslist, pstree, netscan (JSON renderer)
   ├── Threat Detection Engine (backend/threat_detector.py)
   │     └─ Transparent deterministic rules (TD-001..TD-016) -> Low / Medium / High (1-100)
   ├── Modular AI Assistant (backend/ai_assistant.py)
   │     └─ OpenAI / Gemini (optional backend-only) OR Rule-Based Fallback (explicitly labeled)
   ├── PDF Report Generator (backend/report_generator.py)
   │     └─ ReportLab archival PDF saved to reports/ with its own SHA-256 hash
   └── SQLite Database (backend/database.py)
         └─ database/forensics.db (parameterized SQL, WAL mode, cascading foreign keys)
```

---

## REST API Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/api/system/status` | Volatility 3 & AI engine status (non-secret metadata only) |
| `GET` | `/api/dashboard?source=all\|real\|demo` | Dashboard KPIs, charts & recent investigations |
| `POST` | `/api/demo/load` | Idempotently loads the labeled `DEMO-SAMPLE-001` scenario |
| `GET` | `/api/investigations` | List/search/filter investigations |
| `POST` | `/api/upload` | Securely upload `.raw`, `.mem`, or `.dmp` + SHA-256 hash |
| `GET` | `/api/investigations/<id>` | Full detail (processes, tree, network, plugins, findings, reports, AI history) |
| `POST` | `/api/investigations/<id>/verify` | Re-compute SHA-256 and compare against baseline |
| `POST` | `/api/investigations/<id>/analyze` | Verify hash then run Volatility 3 + threat detection |
| `PATCH` | `/api/investigations/<id>/notes` | Update analyst notes on an investigation |
| `DELETE` | `/api/investigations/<id>` | Delete investigation, quarantined evidence & reports |
| `GET` | `/api/findings` | List/filter findings across active or all investigations |
| `PATCH` | `/api/findings/<id>` | Save analyst review status & notes |
| `GET` | `/api/ai/status` | Non-secret AI provider configuration status |
| `POST` | `/api/ai/analyze/<id>` | Generate summary or answer question (honestly labeled engine) |
| `GET` | `/api/ai/history/<id>` | Retrieve prior assistant interactions for an investigation |
| `GET` | `/api/reports` | List generated PDF reports |
| `POST` | `/api/reports/generate/<id>` | Generate ReportLab PDF forensic report |
| `GET` | `/api/reports/<id>/download` | Download generated PDF attachment |

---

## Threat Detection Rules (Deterministic & Transparent)

Risk Score Mapping: **Low** (`1–34`), **Medium** (`35–64`), **High** (`65–100`).

| Rule ID | Category | Description |
|---|---|---|
| `TD-001` | `process_name` | Matches known credential-dumping, C2, miner, or post-exploitation tool names |
| `TD-002` | `process_name` | Detects typosquatted/masqueraded Windows system binaries (e.g., `svch0st.exe`, `lssas.exe`) |
| `TD-003` | `parent_child` | Unexpected parent for core Windows processes (`lsass`, `services`, `svchost`, `csrss`, `smss`, `wininit`) |
| `TD-004` | `parent_child` | Office/PDF reader spawning shell or LOLBin (`cmd`, `powershell`, `mshta`, etc.) |
| `TD-005` | `parent_child` | Web server / database daemon spawning shell or LOLBin |
| `TD-006` | `parent_child` | Browser spawning scripting host / LOLBin |
| `TD-007` | `parent_child` | Print Spooler (`spoolsv.exe`) spawning shell or LOLBin |
| `TD-008` | `process_anomaly` | Short alphanumeric/random-looking executable name (weak heuristic → Low) |
| `TD-009` | `process_anomaly` | Standalone dual-use scripting/LOLBin host present (contextual → Low) |
| `TD-010` | `process_anomaly` | Anomalous reserved PID (`0` or `4`) assigned to non-system process |
| `TD-011` | `process_anomaly` | Multiple instances of singleton Windows processes (`lsass`, `services`, `wininit`, `smss`) |
| `TD-012` | `network` | Traffic to commonly abused C2/RAT/reverse-shell ports (e.g., `4444`, `1337`, `31337`, `9050`) |
| `TD-013` | `network` | Non-browser / system / scripting process with outbound external IP connection |
| `TD-014` | `network` | Listening socket bound on a commonly abused port |
| `TD-015` | `network` | External network activity linked to a previously flagged PID |
| `TD-016` | `network` | External connection referencing a PID absent from `pslist` |
