@echo off
setlocal enabledelayedexpansion

echo ============================================================
echo   AI HONEYPOT v2.1 — ONE-CLICK SETUP
echo ============================================================
echo.

:: 1. Check Python
echo [1/5] Checking Python installation...
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo ❌ Python not found in PATH. Please install Python 3.10+ and select "Add to PATH".
    pause
    exit /b 1
)
echo ✅ Python found.

:: 2. Setup Venv
echo.
echo [2/5] Setting up Backend Virtual Environment...
cd backend
if not exist "venv" (
    echo Creating new virtual environment...
    python -m venv venv
) else (
    echo venv already exists.
)

echo Activating venv and installing packages...
call .\venv\Scripts\activate.bat
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
if %errorlevel% neq 0 (
    echo ❌ Backend dependency installation failed.
    pause
    exit /b 1
)
echo ✅ Backend dependencies installed.

:: 3. Run Setup Check (DB Init)
echo.
echo [3/5] Initializing Database and Running Environment Checks...
python scripts\setup_check.py
if %errorlevel% neq 0 (
    echo ❌ Environment check failed. See errors above.
    pause
    exit /b 1
)
cd ..

:: 4. Setup Frontend
echo.
echo [4/5] Setting up Frontend (Node.js/npm)...
npm --version >nul 2>&1
if %errorlevel% neq 0 (
    echo ❌ Node.js/npm not found. Please install Node.js (which includes npm).
    echo Frontend will not be able to build without it.
    pause
    exit /b 1
)
echo ✅ Node.js/npm found.

echo Installing frontend modules (this may take a minute)...
cd frontend
call npm install
if %errorlevel% neq 0 (
    echo ❌ Frontend dependency installation failed.
    pause
    exit /b 1
)
cd ..
echo ✅ Frontend dependencies installed.

:: 5. Final Configuration Check
echo.
echo [5/5] Finalizing...
if not exist "backend\.env" (
    echo ⚠️  backend/.env not found! Creating a template...
    copy backend\.env.example backend\.env >nul 2>&1
    if %errorlevel% neq 0 (
        echo ERROR: Could not create .env. Please copy .env.example manually.
    ) else (
        echo ✅ backend/.env template created. PLEASE OPEN IT AND ADD YOUR GEMINI_API_KEY.
    )
) else (
    echo ✅ backend/.env found.
)

echo.
echo ============================================================
echo   ✨ SETUP COMPLETE ✨
echo ============================================================
echo.
echo Next Steps:
echo 1. Edit 'backend/.env' to add your GEMINI_API_KEY and NGROK_AUTH_TOKEN.
echo 2. Run 'launch.bat' to start the system.
echo.
pause
