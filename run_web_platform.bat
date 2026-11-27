@echo off
setlocal EnableDelayedExpansion
title ICICI Bank - Cyber Threat Platform (Web UI)
set "BASE=%~dp0"
set "BACKEND_DIR=%BASE%Threat_Backend"
set "FRONTEND_DIR=%BASE%Threat_Frontend"

:: Find Python
set "PYTHON_EXE="
if exist "%BACKEND_DIR%\venv\Scripts\python.exe" (
    set "PYTHON_EXE=%BACKEND_DIR%\venv\Scripts\python.exe"
) else if exist "%BACKEND_DIR%\.venv\Scripts\python.exe" (
    set "PYTHON_EXE=%BACKEND_DIR%\.venv\Scripts\python.exe"
) else (
    for /f "tokens=*" %%P in ('where python 2^>nul') do (
        if not defined PYTHON_EXE set "PYTHON_EXE=%%P"
    )
)

if not defined PYTHON_EXE (
    echo [ERROR] Python not found. Please install Python 3.9+.
    pause
    exit /b 1
)

:: SSL / Zscaler Proxy Fix
set "PYTHONHTTPSVERIFY=0"
set "PYTHONWARNINGS=ignore::urllib3.exceptions.InsecureRequestWarning"
set "REQUESTS_CA_BUNDLE="
set "CURL_CA_BUNDLE="
set "PYTHONIOENCODING=utf-8"

echo ============================================================
echo   ICICI Bank - Cyber Threat Intelligence Platform (Web UI)
echo ============================================================
echo.
echo Starting Backend API Server (Port 8001)...
start "Threat Platform - Backend API" /min cmd /c "cd /d "%BACKEND_DIR%" && "!PYTHON_EXE!" -m uvicorn app.main:app --host 127.0.0.1 --port 8001"

timeout /t 2 /nobreak >nul

echo Starting Web Frontend (Streamlit Port 8501)...
start "" "http://127.0.0.1:8501"
cd /d "%BASE%"
"!PYTHON_EXE!" -m streamlit run "Threat_Frontend\streamlit_app.py" --server.port 8501 --server.headless true

pause
