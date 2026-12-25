@echo off
cd /d "%~dp0"
py -3 --version >nul 2>&1
if not errorlevel 1 (
  py -3 tests\run_all.py
) else (
  python tests\run_all.py
)
pause
