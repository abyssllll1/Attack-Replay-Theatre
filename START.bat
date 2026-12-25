@echo off
cd /d "%~dp0"
title Attack Replay Theatre
py -3 --version >nul 2>&1
if not errorlevel 1 (
  py -3 run.py %*
  goto end
)
python --version >nul 2>&1
if not errorlevel 1 (
  python run.py %*
  goto end
)
echo Python was not found. Install Python 3.10 or newer from python.org,
echo tick "Add python.exe to PATH" during setup, then run this file again.
:end
pause
