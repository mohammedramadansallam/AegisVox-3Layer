@echo off
title AegisVox-3L - Receiver (Laptop B)
cd /d "%~dp0"
docker info >nul 2>&1 || (echo Docker Desktop is not running. Start it and try again. & pause & exit /b 1)
call docker\detect_ip.bat
echo This laptop's IP: %HOST_IP%

docker compose up -d --build receiver || (echo Docker failed. & pause & exit /b 1)
echo.
echo AegisVox-3L Receiver (Laptop B) is running.
echo Opening http://localhost:6080 ...
timeout /t 4 >nul
start "" "http://localhost:6080"
echo To stop it later: stop.bat
pause
