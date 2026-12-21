@echo off
setlocal
cd /d "%~dp0"
set "PY=C:\Users\guoyu\AppData\Local\Programs\Python\Python313\python.exe"
if not exist "%PY%" set "PY=python"
"%PY%" -m netops %*
