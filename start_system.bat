@echo off
setlocal
echo Starting AI Enhanced HoneyPot System...

:: Get absolute path of the project root
set "PROJECT_ROOT=%~dp0"
:: Remove trailing backslash
if "%PROJECT_ROOT:~-1%"=="\" set "PROJECT_ROOT=%PROJECT_ROOT:~0,-1%"

echo Project Root: "%PROJECT_ROOT%"

echo 1. Setting up Backend...
cd /d "%PROJECT_ROOT%\backend"
if not exist "venv" (
    echo Creating virtual environment...
    python -m venv venv
)
call venv\Scripts\activate

echo Installing dependencies...
pip install -r requirements.txt
if %errorlevel% neq 0 (
    echo Error installing dependencies.
    pause
    exit /b %errorlevel%
)

echo 2. Seeding Database...
:: Run from backend directory so honeypot.db is created in the same place as the app uses
cd /d "%PROJECT_ROOT%\backend"
:: "%PROJECT_ROOT%\backend\venv\Scripts\python.exe" "%PROJECT_ROOT%\scripts\seed_db.py"

echo 3. Starting Backend...
:: Use /D to specify working directory safely
start "HoneyPot Backend" /D "%PROJECT_ROOT%\backend" cmd /k "venv\Scripts\activate && uvicorn app.main:app --reload --port 8000"

echo 4. Starting Frontend...
cd /d "%PROJECT_ROOT%\frontend"
echo Installing frontend dependencies (if missing)...
call npm install
start "SOC Dashboard" /D "%PROJECT_ROOT%\frontend" cmd /k "npm run dev"

echo System Started! 
echo Dashboard: http://localhost:5173
echo API: http://localhost:8000/docs
pause
