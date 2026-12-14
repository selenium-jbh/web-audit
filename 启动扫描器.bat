@echo off
chcp 65001 >nul
cd /d "%~dp0"
where py >nul 2>nul
if not errorlevel 1 goto use_py
where python >nul 2>nul
if not errorlevel 1 goto use_python
echo 未找到 Python 3。请先安装 Python 3.9 或更高版本，并在安装时勾选 "Add Python to PATH"。
echo 下载地址：https://www.python.org/downloads/
pause
exit /b 1

:use_py
py -3 web_audit_gui.py
if errorlevel 1 pause
exit /b

:use_python
python web_audit_gui.py
if errorlevel 1 pause
exit /b
