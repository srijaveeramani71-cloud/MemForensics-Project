# AI-Powered Memory Forensics & Threat Detection System

A complete, security-hardened, web-based digital forensic investigation platform for analysing computer RAM memory dumps (`.raw`, `.mem`, `.dmp`) using **Python Flask**, **Volatility 3**, **SQLite**, **ReportLab**, and a **modular AI-assisted explanation layer** with transparent rule-based fallback.

> **Honesty & Forensic Integrity Guarantee:** This platform never invents forensic findings when Volatility 3 cannot analyse a dump, never mixes demonstration data silently with real evidence, and never pretends an external AI model ran when none is configured.

---

## Key Features (8 Integrated SOC Pages)

1. **Dashboard** — KPIs (Total Investigations, Dumps Analysed, Suspicious Processes, High-Risk Findings), interactive offline Canvas charts (Severity Doughnut, Stacked Scan Findings Timeline, Category Bars), Recent History, and a Real vs Demo data filter.
2. **Memory Dump Upload** — Drag-and-drop uploader for `.raw`, `.mem`, `.dmp` files with real XHR progress bar, speed display, strict client + server validation, double-extension rejection, UUID quarantined storage, read-only permissions, header signature hints, and streaming **SHA-256** integrity hashing.
3. **Memory Analysis (Volatility 3)** — Integrates `windows.pslist.PsList`, `windows.pstree.PsTree`, and `windows.netscan.NetScan` (when supported by the memory profile). Includes searchable tables, an interactive collapsible parent-child process tree, plugin execution logs, on-demand SHA-256 integrity re-verification, and clear errors when symbols or plugins are unavailable.
4. **Threat Detection Engine** — Transparent deterministic rules (`TD-001` through `TD-016`) scoring risk from `1–100` (`Low`, `Medium`, `High`) across suspicious tool names, masqueraded/typosquatted system processes, unusual parent-child chains, singleton process duplication, suspicious ports, and unusual outbound network sockets. Includes analyst review persistence (`Open`, `Under Review`, `Confirmed Indicator`, `False Positive` + notes).
5. **AI Forensic Assistant** — Modular backend-only provider (`none` / `openai` / `gemini`). Without an external API key, explicitly runs the **Rule-Based Explanation Engine** and labels every answer clearly. Separates **Confirmed Evidence** from **Suspicious Indicators** and avoids unverified attacker attribution.
6. **Forensic Reports (PDF)** — Generates downloadable ReportLab PDF reports containing Investigation ID, file size, SHA-256 hash, integrity status, analysis date, Volatility 3 plugin logs, extracted processes & network entries, findings & review statuses, AI/rule-based summary with engine attribution, recommendations, and explicit Analysis Limitations.
7. **History** — SQLite-backed archive with search, Real/Demo source filter, severity filter, status filter, quick open, and confirmed deletion (cleans up DB records, evidence files, and PDFs).
8. **About & Help** — Beginner-friendly explanations of RAM, memory dumps, Volatility 3, SHA-256 hashing, step-by-step workflow guide, and security architecture guarantees.

---

## Project Structure

```text
project 1/
├── .env.example                # Environment configuration template (copy to .env)
├── .gitignore                  # Prevents committing secrets, DBs, and memory dumps
├── requirements.txt            # Python dependencies
├── README.md                   # Project overview & quick start
├── backend/
│   ├── __init__.py
│   ├── app.py                  # Flask application, REST APIs & security headers
│   ├── config.py               # Environment config loader (secrets stay backend-only)
│   ├── database.py             # SQLite schema & parameterized CRUD operations
│   ├── security.py             # Upload validation, quarantine, streaming SHA-256, read-only locking
│   ├── volatility_service.py   # Volatility 3 subprocess integration & honest error classification
│   ├── threat_detector.py      # Transparent Low/Medium/High rule engine (TD-001..TD-016)
│   ├── ai_assistant.py         # Modular OpenAI/Gemini/rule-based assistant
│   ├── report_generator.py     # ReportLab archival PDF report generator
│   └── demo_data.py            # Explicitly labeled demonstration sample (is_demo=1)
├── frontend/
│   ├── index.html              # Responsive dark-navy SOC dashboard (all 8 pages)
│   ├── css/
│   │   └── styles.css          # Glassmorphism UI, blue/purple accents, animations
│   └── js/
│       ├── api.js              # Fetch & XHR upload progress API client
│       ├── charts.js           # Zero-dependency high-DPI Canvas charts
│       └── app.js              # XSS-safe UI controller
├── database/                   # SQLite database stored here at runtime (forensics.db)
├── uploads/                    # Quarantined read-only evidence files (NOT served publicly)
├── reports/                    # Generated downloadable PDF reports
├── docs/
│   ├── WINDOWS_SETUP.md        # Step-by-step Windows & VS Code setup guide
│   └── ARCHITECTURE.md         # Threat rules, API reference & security controls
└── tests/
    └── test_backend.py         # Automated unit & API integration tests
```

---

## Quick Start (Windows PowerShell & VS Code)

For the full walkthrough including Volatility 3 symbol cache setup and troubleshooting, see [docs/WINDOWS_SETUP.md](docs/WINDOWS_SETUP.md).

```powershell
# 1. Create and activate a virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Install dependencies
pip install -r requirements.txt

# 3. Create your local environment file (optional, defaults work out of the box)
Copy-Item .env.example .env

# 4. Run automated verification tests
python -m unittest discover -s tests -v

# 5. Start the Flask server
python -m backend.app
```

Then open **http://127.0.0.1:5000** in your browser.

---

## Optional External AI Configuration

By default, `AI_PROVIDER=none`, so the **Rule-Based Explanation Engine** is used and clearly labeled in the UI and PDF reports.

To enable an external LLM strictly on the backend (API keys are **never** sent to the browser), edit your `.env`:

```env
# OpenAI-compatible API
AI_PROVIDER=openai
OPENAI_API_KEY=your-key-here
OPENAI_MODEL=gpt-4o-mini

# OR Google Gemini API
AI_PROVIDER=gemini
GEMINI_API_KEY=your-key-here
GEMINI_MODEL=gemini-2.0-flash
```

---

## Security & Responsible Use Notice

- Only analyse memory dumps you **own or have explicit written authorization** to examine.
- Treat all uploaded files as untrusted binary evidence.
- Findings flagged by automated rules are **suspicious indicators** for human review — never definitive proof of malware or attacker attribution.
