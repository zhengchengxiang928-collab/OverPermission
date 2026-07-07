@echo off
setlocal

cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo [1/3] Creating Python virtual environment...
    python -m venv .venv
    if errorlevel 1 goto error
) else (
    echo [1/3] Using existing Python virtual environment...
)

echo [2/3] Installing project dependencies...
".venv\Scripts\python.exe" -m pip install --quiet -e .
if errorlevel 1 goto error

echo [3/3] Starting web UI...
".venv\Scripts\python.exe" -m streamlit run app.py
exit /b %ERRORLEVEL%

:error
echo.
echo Startup failed. Check the error message above.
pause
exit /b 1
