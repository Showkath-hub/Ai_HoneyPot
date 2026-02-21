@echo off
echo ==========================================
echo      Ngrok Auth Token Setup 🔑
echo ==========================================
echo.
echo TCP Tunnels (Telnet) REQUIRE an ngrok account.
echo.
echo 1. Go to https://dashboard.ngrok.com/get-started/your-authtoken
echo 2. Copy your Authtoken.
echo.
set /p token="Paste your Authtoken here: "

if "%token%"=="" (
    echo No token provided. Exiting.
    pause
    exit /b
)

echo.
echo Setting token...
ngrok config add-authtoken %token%
echo.
echo Token saved! You can now run start_tunnel.bat and choose Option [2].
pause
