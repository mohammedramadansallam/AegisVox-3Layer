@echo off
cd /d "%~dp0"
docker compose --profile receiver --profile mitm --profile sender --profile demo down
pause
