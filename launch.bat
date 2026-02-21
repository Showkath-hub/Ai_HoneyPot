@echo off
echo ============================================================
echo   AI HONEYPOT v2.1 — SYSTEM LAUNCHER
echo ============================================================
echo.

:: Check if backend venv exists
if not exist "backend\venv" (
    echo ❌ Backend virtual environment not found. Please run 'setup.bat' first.
    pause
    exit /b 1
)

:: 1. Launch Backend
echo 🚀 Starting Backend on http://localhost:8000...
start "AI Honeypot - Backend" cmd /k "cd backend && call .\venv\Scripts\activate.bat && uvicorn app.main:app --host 0.0.0.0 --port 8000"

:: 2. Launch Frontend
echo 🚀 Starting Frontend on http://localhost:5173...
start "AI Honeypot - Frontend" cmd /k "cd frontend && npm run dev"

echo.
echo ============================================================
echo   ⚡ SYSTEM RUNNING IN BACKGROUND WINDOWS
echo ============================================================
echo.
echo Backend API Docs: http://localhost:8000/api/docs
echo Frontend Dashboard: http://localhost:5173
echo.
echo Close the individual windows to stop the services.
echo.
pause
