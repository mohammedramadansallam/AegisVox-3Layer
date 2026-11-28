@echo off
title AegisVox-3L - Sender (Laptop A)
cd /d "%~dp0"
docker info >nul 2>&1 || (echo Docker Desktop is not running. Start it and try again. & pause & exit /b 1)
call docker\detect_ip.bat
echo This laptop's IP: %HOST_IP%
set /p CONNECT_TO=IP to connect to (MITM IP for the attack demo, or receiver IP): 
docker compose up -d --build sender || (echo Docker failed. & pause & exit /b 1)
echo.
echo AegisVox-3L Sender (Laptop A) is running.
echo Opening http://localhost:6080 ...
timeout /t 4 >nul
start "" "http://localhost:6080"
echo To stop it later: stop.bat
pause
