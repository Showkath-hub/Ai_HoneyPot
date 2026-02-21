@echo off
cls
echo ==========================================
echo      AI HoneyPot - Tunnel Manager 🌍
echo ==========================================
echo.

REM Check for ngrok availability
where ngrok >nul 2>nul
if %errorlevel% neq 0 (
    echo [ERROR] ngrok is not found in your PATH.
    echo Please install ngrok from https://ngrok.com/download
    echo or ensure it is in your system PATH.
    echo.
    pause
    exit /b
)

:menu
echo.
echo Select the Honeypot to Expose:
echo.
echo [1] ERP/HTTP Honeypot (Port 8000)
echo     - Creates a Public URL for the Login Portal
echo.
echo [2] Telnet Honeypot (Port 2323)
echo     - Creates a Public TCP Address for Shell Access
echo.
set /p choice="Enter Selection (1 or 2): "

if "%choice%"=="1" goto http
if "%choice%"=="2" goto tcp
echo Invalid choice.
goto menu

:http
cls
echo.
echo Starting HTTP Tunnel (Port 8000)...
echo.
ngrok http 8000
echo.
echo Ngrok exited.
pause
goto menu

:tcp
cls
echo.
echo Starting TCP Tunnel (Port 2323)...
echo.
echo NOTE: If this fails with "authentication failed",
echo please run setup_ngrok_auth.bat first!
echo.
ngrok tcp 2323
if %errorlevel% neq 0 (
    echo.
    echo [ERROR] Ngrok failed to start the TCP tunnel.
    echo detailed error above.
)
echo.
echo Ngrok exited.
pause
goto menu
