@echo off
echo Stopping any running Node.js frontend processes...
taskkill /f /im node.exe

echo Clearing Vite Cache...
cd frontend
rmdir /s /q node_modules\.vite

echo Restarting Frontend...
start "SOC Dashboard" cmd /k "npm run dev"

echo Frontend Restarted! Please close your old browser tab and open http://localhost:5173
pause
