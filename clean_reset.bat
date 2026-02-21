@echo off
setlocal
echo ==========================================
echo      PERFORMING SYSTEM CLEANUP
echo ==========================================

:: Get project root
set "PROJECT_ROOT=%~dp0"
if "%PROJECT_ROOT:~-1%"=="\" set "PROJECT_ROOT=%PROJECT_ROOT:~0,-1%"

echo 1. Removing cached Backend Virtual Environment...
if exist "%PROJECT_ROOT%\backend\venv" (
    rmdir /s /q "%PROJECT_ROOT%\backend\venv"
    echo    - Backend venv removed.
)

echo 2. Removing cached Frontend Node Modules...
if exist "%PROJECT_ROOT%\frontend\node_modules" (
    rmdir /s /q "%PROJECT_ROOT%\frontend\node_modules"
    echo    - Frontend node_modules removed.
)

echo 3. Deleting Old Database (Critical for Schema Updates)...
if exist "%PROJECT_ROOT%\backend\honeypot.db" (
    del /f /q "%PROJECT_ROOT%\backend\honeypot.db"
    echo    - Backend Database deleted.
)
if exist "%PROJECT_ROOT%\honeypot.db" (
    del /f /q "%PROJECT_ROOT%\honeypot.db"
    echo    - Root Database deleted.
)

echo.
echo ==========================================
echo      STARTING FRESH SETUP
echo ==========================================
echo.

call "%PROJECT_ROOT%\start_system.bat"
