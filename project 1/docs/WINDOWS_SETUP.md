# Windows & VS Code Setup Guide

This guide walks through installing, configuring, testing, and running the **AI-Powered Memory Forensics & Threat Detection System** locally on Windows 10/11 using VS Code.

---

## 1. Prerequisites

- **Python 3.10+** (note: Python 3.10–3.12 often have the smoothest Volatility 3 compatibility; Python 3.14 also works for the Flask platform and core dependencies).
- **VS Code** with the official **Python** extension installed.
- **512 MB+ free disk space** (more if storing large RAM dumps).

Verify your Python installation in VS Code Terminal (**PowerShell**):

```powershell
py --version
# If 'py' works, you can also check:
python --version
```

> **Tip (Windows Store alias):** If `python` opens the Microsoft Store or fails with "file cannot be accessed", use `py -3` or the full path to your installed `python.exe` (for example `C:\Users\<You>\AppData\Local\Python\pythoncore-3.14-64\python.exe`).

---

## 2. Create & Activate a Virtual Environment

Open the project folder (`project 1`) in VS Code and run in PowerShell:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
```

If PowerShell blocks script execution, run once for your user session:

```powershell
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
.\.venv\Scripts\Activate.ps1
```

Select the `.venv` interpreter in VS Code: press `Ctrl + Shift + P` → **Python: Select Interpreter** → choose `.venv\Scripts\python.exe`.

---

## 3. Install Python Dependencies

```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Confirm key packages are installed:

```powershell
python -c "import flask, reportlab, dotenv, volatility3; print('All core packages ready!')"
```

---

## 4. Configure `.env` (Optional)

Copy `.env.example` to `.env`:

```powershell
Copy-Item .env.example .env
```

Recommended settings for local development:

```env
FLASK_HOST=127.0.0.1
FLASK_PORT=5000
FLASK_DEBUG=false
SECRET_KEY=replace-with-a-random-64-char-hex-string
MAX_UPLOAD_SIZE_MB=512
AI_PROVIDER=none
```

Generate a random `SECRET_KEY` anytime with:

```powershell
python -c "import secrets; print(secrets.token_hex(32))"
```

---

## 5. Run the Automated Tests

```powershell
python -m unittest discover -s tests -v
```

All tests use isolated temporary databases/directories so your workspace stays clean.

---

## 6. Start the Application

```powershell
python -m backend.app
```

Open your browser to: **http://127.0.0.1:5000**

---

## 7. Using Volatility 3 on Windows

The backend auto-detects Volatility 3 in this order:
1. Custom path in `.env` (`VOLATILITY_PATH=C:\path\to\vol.exe`)
2. Python module (`python -m volatility3`)
3. `vol` / `vol.exe` on Windows `PATH`

### Troubleshooting Volatility 3 Errors
- **"Required OS kernel symbols (ISF table) could not be matched":**
  - Volatility 3 downloads Windows PDB symbol tables automatically on first scan if Internet access is available.
  - For offline labs, download Volatility 3 Windows symbol packs and set `VOLATILITY_SYMBOL_DIRS=C:\path\to\symbols` in `.env`.
- **"Could not recognize a supported Windows kernel layer":**
  - Ensure your file is a complete RAM dump (`.raw`, `.mem`, `.dmp`) and not a partial, encrypted, or non-memory file.
- **Timeouts on large dumps (4 GB+):**
  - Increase `VOLATILITY_TIMEOUT_SECONDS=360` in `.env`.
- **Want to test immediately without a real RAM dump?**
  - Click **Load Demo Sample** on the Dashboard to inspect a clearly labeled simulated Windows 10 scenario (marked `DEMO` everywhere so it is never confused with real evidence).
