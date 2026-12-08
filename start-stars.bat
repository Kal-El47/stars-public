@echo off
REM STARS Terminal Server - Startup Script
cd /d "%~dp0"
echo Starting STARS Terminal Server...
echo Requires Node.js 22.5 or newer (Node 24 LTS recommended).
echo.
echo Server will be available at:
echo   http://localhost:3000
echo.
echo Press Ctrl+C to stop the server.
echo.
node server.js
pause
