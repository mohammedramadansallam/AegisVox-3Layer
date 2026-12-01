@echo off
title AegisVox-3L Web - setup
cd /d "%~dp0\.."
echo ============================================================
echo  AegisVox-3L Web - one-time setup
echo ============================================================
where python >nul 2>&1 || (echo [X] Python not found. Install Python 3.10+ first. & pause & exit /b 1)
where node >nul 2>&1 || (echo [X] Node.js not found. Install Node.js 18+ from nodejs.org first. & pause & exit /b 1)
echo Installing Python backend packages...
python -m pip install -r web\requirements-web.txt || (echo pip failed & pause & exit /b 1)
echo Installing + building the Next.js frontend (first time takes a few minutes)...
cd web\frontend
call npm install || (echo npm install failed & pause & exit /b 1)
call npm run build || (echo npm build failed & pause & exit /b 1)
echo.
echo [OK] Setup done. Run start-web.bat to launch AegisVox.
pause
