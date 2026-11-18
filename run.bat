@echo off
setlocal
cd /d "%~dp0"
set "PORTAL_PYTHON=%~dp0.venv\Scripts\python.exe"
if not exist "%PORTAL_PYTHON%" set "PORTAL_PYTHON=%~dp0.venv\bin\python.exe"
if not exist "%PORTAL_PYTHON%" (
    echo Create a virtual environment and install requirements first. See README.md.
    pause
    exit /b 1
)
if not defined PORTAL_RELOAD set "PORTAL_RELOAD=1"
"%PORTAL_PYTHON%" "%~dp0src\app.py" %*
set "PORTAL_EXIT=%ERRORLEVEL%"
if not "%PORTAL_EXIT%"=="0" pause
exit /b %PORTAL_EXIT%
