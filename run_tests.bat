@echo off
cd /d "%~dp0"
python -m pytest -v --junitxml=test_results.xml
pause
