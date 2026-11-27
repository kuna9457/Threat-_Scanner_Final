@echo off
setlocal EnableDelayedExpansion
title ICICI Bank - Cyber Threat Platform (Web UI)

set "BASE=%~dp0"
set "BACKEND_DIR=%BASE%Threat_Backend"
set "FRONTEND_DIR=%BASE%Threat_Frontend"
set "VENV_DIR=%BASE%venv"

:: 1. SSL / Zscaler Proxy Corporate Bypass
set "PYTHONHTTPSVERIFY=0"
set "PYTHONWARNINGS=ignore::urllib3.exceptions.InsecureRequestWarning"
set "REQUESTS_CA_BUNDLE="
set "CURL_CA_BUNDLE="
set "PYTHONIOENCODING=utf-8"
set "PIP_TRUSTED_HOST=pypi.org files.pythonhosted.org pypi.python.org"

:: 2. Find Python
set "PYTHON_EXE="
if exist "%VENV_DIR%\Scripts\python.exe" (
    set "PYTHON_EXE=%VENV_DIR%\Scripts\python.exe"
) else if exist "%BACKEND_DIR%\venv\Scripts\python.exe" (
    set "PYTHON_EXE=%BACKEND_DIR%\venv\Scripts\python.exe"
    set "VENV_DIR=%BACKEND_DIR%\venv"
) else (
    for /f "tokens=*" %%P in ('where python 2^>nul') do (
        if not defined PYTHON_EXE set "PYTHON_EXE=%%P"
    )
)

if not defined PYTHON_EXE (
    echo.
    echo ============================================================
    echo  [ERROR] Python is not installed or not in your system PATH!
    echo ============================================================
    echo  Please install Python 3.9+ from your Bank Software Portal.
    echo  Once installed, double-click this file again.
    echo ============================================================
    echo.
    pause
    exit /b 1
)

:: 3. Automatic First-Time Setup (Create venv if not present)
if not exist "%VENV_DIR%\Scripts\python.exe" (
    echo ============================================================
    echo   First-time launch: Creating virtual environment...
    echo ============================================================
    "!PYTHON_EXE!" -m venv "%VENV_DIR%"
    if exist "%VENV_DIR%\Scripts\python.exe" (
        set "PYTHON_EXE=%VENV_DIR%\Scripts\python.exe"
    )
)

:: 4. Verify / Auto-Install required dependencies if missing
"!PYTHON_EXE!" -c "import streamlit, fastapi, uvicorn, pandas, openpyxl" >nul 2>&1
if !errorlevel! neq 0 (
    echo.
    echo ============================================================
    echo   Installing required dependencies (Zscaler Bypass Active)...
    echo   Please wait 1-2 minutes while packages are installed.
    echo ============================================================
    echo.
    "!PYTHON_EXE!" -m pip install --upgrade pip --trusted-host pypi.org --trusted-host files.pythonhosted.org --trusted-host pypi.python.org
    if exist "%BASE%requirements.txt" (
        "!PYTHON_EXE!" -m pip install -r "%BASE%requirements.txt" --trusted-host pypi.org --trusted-host files.pythonhosted.org --trusted-host pypi.python.org
    ) else if exist "%BACKEND_DIR%\requirements.txt" (
        "!PYTHON_EXE!" -m pip install -r "%BACKEND_DIR%\requirements.txt" --trusted-host pypi.org --trusted-host files.pythonhosted.org --trusted-host pypi.python.org
    )
    echo.
    echo [SUCCESS] Dependencies verified and installed!
)

:: 5. Clean up any stale port 8001 process from previous runs
for /f "tokens=5" %%a in ('netstat -aon 2^>nul ^| findstr ":8001" ^| findstr "LISTENING"') do (
    taskkill /F /PID %%a >nul 2>&1
)

echo.
echo ============================================================
echo   ICICI Bank - Cyber Threat Intelligence Platform (Web UI)
echo ============================================================
echo.
echo [1/2] Starting Backend API Server (Port 8001)...
start "Threat Platform - Backend API" /min cmd /c "cd /d "%BACKEND_DIR%" && "!PYTHON_EXE!" -m uvicorn app.main:app --host 127.0.0.1 --port 8001"

timeout /t 2 /nobreak >nul

echo [2/2] Starting Web UI (Streamlit Port 8501)...
start "" "http://127.0.0.1:8501"
cd /d "%BASE%"
"!PYTHON_EXE!" -m streamlit run "Threat_Frontend\streamlit_app.py" --server.port 8501 --server.headless true

:: Clean shutdown: stop backend API process when Streamlit closes
for /f "tokens=5" %%a in ('netstat -aon 2^>nul ^| findstr ":8001" ^| findstr "LISTENING"') do (
    taskkill /F /PID %%a >nul 2>&1
)
