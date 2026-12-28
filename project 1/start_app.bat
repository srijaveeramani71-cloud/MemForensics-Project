@echo off
title AI-Powered Memory Forensics ^& Threat Detection System
cd /d "%~dp0"

echo ========================================================
echo  Starting MemForensics SOC Server...
echo  Keep this window open while using the app.
echo  Press Ctrl+C to stop the server.
echo ========================================================
echo.

if not exist ".venv\Scripts\python.exe" (
    echo [ERROR] Virtual environment not found at .venv\Scripts\python.exe
    echo See docs\WINDOWS_SETUP.md for setup instructions.
    pause
    exit /b 1
)

set FLASK_HOST=127.0.0.1
set FLASK_PORT=5000

echo Opening browser at http://127.0.0.1:5000 ...
start "" cmd /c "timeout /t 2 /nobreak >nul & start http://127.0.0.1:5000"
".venv\Scripts\python.exe" -m backend.app
pause
