@echo off
where py.exe >nul 2>&1
if errorlevel 1 (
    echo Install Python 3.12 for Windows from https://www.python.org/downloads/ first.
    echo Include the Python launcher when installing, then open this installer again.
    pause
    exit /b 1
)
py -3 "%~dp0install.py"
pause
