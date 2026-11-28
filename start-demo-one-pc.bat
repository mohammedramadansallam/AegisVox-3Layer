@echo off
title AegisVox-3L - one-PC demo
cd /d "%~dp0"
docker info >nul 2>&1 || (echo Docker Desktop is not running. Start it and try again. & pause & exit /b 1)
docker compose --profile demo up -d --build || (echo Docker failed. & pause & exit /b 1)
timeout /t 5 >nul
start "" "http://localhost:6081"
start "" "http://localhost:6082"
start "" "http://localhost:6083"
echo Receiver: http://localhost:6081   MITM: http://localhost:6082   Sender: http://localhost:6083
echo Order: Receiver "Start listening" - MITM "Start intercepting" - Sender "Connect securely"
pause
