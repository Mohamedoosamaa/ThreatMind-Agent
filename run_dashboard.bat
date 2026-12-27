@echo off
rem Starts the local dashboard with the settings in .env. It starts no scan.
rem   run_dashboard.bat               start; stop with Ctrl+C
rem   run_dashboard.bat --port 8800   any option of treatmind-web-dashboard
rem   run_dashboard.bat copy-token    put the sign-in token on the clipboard
setlocal
set "TM_ENV="
for %%D in (.venv .venv-py313 .venv-py312 .venv-py311 .venv-py310 .venv-treatmind-py313) do (
    if not defined TM_ENV if exist "%~dp0%%D\Scripts\treatmind-web-dashboard.exe" set "TM_ENV=%~dp0%%D"
)
if not defined TM_ENV (
    echo TreatMind is not installed in this folder yet. Open PowerShell here and run:
    echo     powershell -ExecutionPolicy Bypass -File .\install_windows.ps1
    pause
    exit /b 2
)
set "PYTHONUTF8=1"
"%TM_ENV%\Scripts\python.exe" "%~dp0tools\start.py" dashboard %*
set "TM_RESULT=%ERRORLEVEL%"
if not "%TM_RESULT%"=="0" (
    echo The dashboard ended with an error. See the message above and INSTALLATION_GUIDE_WINDOWS.md.
    pause
)
exit /b %TM_RESULT%
