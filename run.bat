@echo off
setlocal
cd /d "%~dp0"
set "PY="
set "PYW="
where py >nul 2>nul && (set "PY=py -3" & set "PYW=pyw -3")
if not defined PY (
    where python >nul 2>nul && (set "PY=python" & set "PYW=pythonw")
)
if not defined PY goto nopy
%PY% -c "import tkinterdnd2" >nul 2>nul || %PY% -m pip install --user --quiet tkinterdnd2
start "" %PYW% app.py
exit /b 0
:nopy
echo Python 3 was not found. Install it from https://www.python.org/downloads/ and tick "Add python.exe to PATH".
pause
