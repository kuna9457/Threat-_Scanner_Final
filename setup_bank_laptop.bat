@echo off
setlocal EnableDelayedExpansion
title ICICI Bank - Threat Platform Setup (Bank Laptop)

set "BASE=%~dp0"
set "BACKEND_DIR=%BASE%Threat_Backend"
set "VENV_DIR=%BASE%venv"

echo ============================================================
echo   ICICI Bank - Cyber Threat Platform Initial Setup
echo   Bank Laptop / Corporate Environment Installer
echo ============================================================
echo.

:: 1. Find Python
set "PYTHON_EXE="
where python >nul 2>&1
if !errorlevel! == 0 (
    for /f "tokens=*" %%P in ('where python') do (
        if not defined PYTHON_EXE set "PYTHON_EXE=%%P"
    )
    echo [INFO] Detected system Python: !PYTHON_EXE!
) else (
    echo [ERROR] Python is not installed or not in your system PATH.
    echo         Please install Python 3.9+ from your bank software portal.
    pause
    exit /b 1
)

"!PYTHON_EXE!" --version
echo.

:: 2. Set Zscaler / Corporate Proxy SSL Bypass for pip
set "PYTHONHTTPSVERIFY=0"
set "PYTHONWARNINGS=ignore::urllib3.exceptions.InsecureRequestWarning"
set "PIP_TRUSTED_HOST=pypi.org files.pythonhosted.org pypi.python.org"

:: 3. Create Virtual Environment
if not exist "%VENV_DIR%\Scripts\python.exe" (
    echo [INFO] Creating virtual environment at %VENV_DIR% ...
    "!PYTHON_EXE!" -m venv "%VENV_DIR%"
    if !errorlevel! neq 0 (
        echo [ERROR] Failed to create virtual environment.
        pause
        exit /b 1
    )
    echo [SUCCESS] Virtual environment created.
) else (
    echo [INFO] Existing virtual environment found at %VENV_DIR%.
)

set "VENV_PYTHON=%VENV_DIR%\Scripts\python.exe"
set "VENV_PIP=%VENV_DIR%\Scripts\pip.exe"

echo.
echo ============================================================
echo   Installing Dependencies with Corporate Proxy Bypass...
echo ============================================================
echo.

"!VENV_PIP!" install --upgrade pip --trusted-host pypi.org --trusted-host files.pythonhosted.org --trusted-host pypi.python.org

if exist "%BASE%requirements.txt" (
    echo [INFO] Installing requirements from requirements.txt ...
    "!VENV_PIP!" install -r "%BASE%requirements.txt" --trusted-host pypi.org --trusted-host files.pythonhosted.org --trusted-host pypi.python.org
) else if exist "%BACKEND_DIR%\requirements.txt" (
    echo [INFO] Installing requirements from Threat_Backend\requirements.txt ...
    "!VENV_PIP!" install -r "%BACKEND_DIR%\requirements.txt" --trusted-host pypi.org --trusted-host files.pythonhosted.org --trusted-host pypi.python.org
)

if !errorlevel! neq 0 (
    echo.
    echo [WARNING] Some packages failed to install. Check corporate network access.
) else (
    echo.
    echo [SUCCESS] All dependencies installed successfully!
)

echo.
echo ============================================================
echo   SETUP COMPLETE! YOU CAN NOW RUN THE PLATFORM:
echo ============================================================
echo.
echo   Double-click -> run_web_platform.bat
echo.
echo   It will automatically start the Backend & Web UI,
echo   and open the dashboard in your browser.
echo ============================================================
echo.
pause
