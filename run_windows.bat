@echo off
cd /d "%~dp0"
echo Starting Intelligent Cyber Threat Detection & SDN Mitigation Dashboard (Windows)...
.\.venv\Scripts\python.exe scripts\run_windows.py
pause
