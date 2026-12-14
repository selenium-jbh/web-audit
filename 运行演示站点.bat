@echo off
chcp 65001 >nul
cd /d "%~dp0"
set "PY=py -3"
where py >nul 2>nul
if errorlevel 1 set "PY=python"
start "Web Audit Demo Server" /min %PY% demo\demo_server.py
timeout /t 1 /nobreak >nul
start "" http://127.0.0.1:8765/
exit /b
