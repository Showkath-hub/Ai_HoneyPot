@echo off
echo ==========================================
echo      AI HoneyPot Environment Repair
echo ==========================================
echo.

echo 1. Removing corrupt environment...
if exist "backend\venv" (
    rmdir /s /q "backend\venv"
)

echo 2. Creating new virtual environment...
cd backend
python -m venv venv

echo 3. Upgrading PIP...
call venv\Scripts\activate
python -m pip install --upgrade pip

echo 4. Installing dependencies...
pip install -r requirements.txt

echo.
echo ==========================================
echo      Repair Complete!
echo ==========================================
echo Now run:
echo    1. start_system.bat
echo    2. python scripts/simulate_traffic.py
echo.
pause
