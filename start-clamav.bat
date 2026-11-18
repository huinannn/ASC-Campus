@echo off
rem Starts the ClamAV scanner the portal needs for uploads (listens on 127.0.0.1:3310).
rem Config, signatures and logs live in %LOCALAPPDATA%\ClamAV. Keep this window open while using the portal.
setlocal
set "CLAMAV=C:\Program Files\ClamAV"
set "CONF=%LOCALAPPDATA%\ClamAV"
if not exist "%CLAMAV%\clamd.exe" (
    echo ClamAV is not installed. Run: winget install --id Cisco.ClamAV -e
    pause
    exit /b 1
)
if not exist "%CONF%\clamd.conf" (
    echo Missing %CONF%\clamd.conf. See README.md, section on ClamAV.
    pause
    exit /b 1
)
echo Updating virus signatures...
"%CLAMAV%\freshclam.exe" --config-file="%CONF%\freshclam.conf"
echo Starting ClamAV on 127.0.0.1:3310 (Ctrl+C to stop)...
"%CLAMAV%\clamd.exe" --config-file="%CONF%\clamd.conf"
