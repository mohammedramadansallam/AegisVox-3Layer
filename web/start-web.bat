@echo off
title AegisVox-3L Web
cd /d "%~dp0\.."
where node >nul 2>&1 || (echo Run setup-web.bat first (Node.js missing). & pause & exit /b 1)
echo Starting the AegisVox backend (port 8000) and web UI (port 3000)...
start "AegisVox Backend"  cmd /k python -m uvicorn web.backend.server:app --host 0.0.0.0 --port 8000
start "AegisVox Web UI"   cmd /k npm --prefix web\frontend start
timeout /t 6 >nul
start "" http://localhost:3000
echo.
echo Opened http://localhost:3000 in your browser.
echo Keep both black windows open. Close them to stop AegisVox.
echo On each of the 3 laptops: run this, then pick the role in the browser.
pause
