@echo off
setlocal
cd /d "%~dp0"
set "PYW=pythonw"
if defined NETOPS_PY set "PYW=%NETOPS_PY%"
if not defined NETOPS_PY if exist "%LOCALAPPDATA%\Programs\Python\Python313\pythonw.exe" set "PYW=%LOCALAPPDATA%\Programs\Python\Python313\pythonw.exe"
start "" "%PYW%" -m netops.gui
