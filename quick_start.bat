@echo off
echo ==========================================
echo      AI HoneyPot - Quick Start 🚀
echo ==========================================
echo.

set "PROJECT_ROOT=%~dp0"
if "%PROJECT_ROOT:~-1%"=="\" set "PROJECT_ROOT=%PROJECT_ROOT:~0,-1%"

echo 1. Starting Backend (Standard Mode)...
start "HoneyPot Backend" /D "%PROJECT_ROOT%\backend" cmd /k "venv\Scripts\activate && uvicorn app.main:app --reload --port 8000"

echo 2. Starting Frontend...
start "SOC Dashboard" /D "%PROJECT_ROOT%\frontend" cmd /k "npm run dev"

echo.
echo System Launched! 
echo Dashboard: http://localhost:5173
echo API: http://localhost:8000/docs
echo.
pause
