@echo off
echo ============================================================
echo   AI HONEYPOT — QUICK DB CLEAR / RESET
echo ============================================================
echo.

set /p confirm="⚠️  This will delete ALL attack logs and profiles. Are you sure? (y/n): "
if /i "!confirm!" neq "y" (
    echo Reset cancelled.
    pause
    exit /b 0
)

echo.
echo [1/2] Deleting existing database...
if exist "backend\honeypot.db" (
    del backend\honeypot.db
    echo ✅ honeypot.db deleted.
) else (
    echo ℹ️  honeypot.db already gone or not found.
)

echo.
echo [2/2] Re-initializing database schema...
cd backend
if exist "venv\Scripts\python.exe" (
    .\venv\Scripts\python.exe scripts\setup_check.py
) else (
    python scripts\setup_check.py
)
cd ..

echo.
echo ============================================================
echo   ✅ DATABASE RESET SUCCESSFUL
echo ============================================================
echo.
pause
