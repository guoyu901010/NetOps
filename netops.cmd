@echo off
setlocal
cd /d "%~dp0"
set "PY=python"
if defined NETOPS_PY set "PY=%NETOPS_PY%"
if not defined NETOPS_PY if exist "%LOCALAPPDATA%\Programs\Python\Python313\python.exe" set "PY=%LOCALAPPDATA%\Programs\Python\Python313\python.exe"
"%PY%" -m netops %*
