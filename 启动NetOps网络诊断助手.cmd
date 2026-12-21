@echo off
setlocal
cd /d "%~dp0"
set "PYW=C:\Users\guoyu\AppData\Local\Programs\Python\Python313\pythonw.exe"
if not exist "%PYW%" set "PYW=pythonw"
start "" "%PYW%" -m netops.gui
