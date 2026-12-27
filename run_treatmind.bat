@echo off
rem Runs one assessment on the command line with the settings in .env. Without options, it shows the help.
rem   run_treatmind.bat --target evidence\sample.exe --type artifact --scope evidence\sample.exe --summary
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
"%TM_ENV%\Scripts\python.exe" "%~dp0tools\start.py" treatmind %*
set "TM_RESULT=%ERRORLEVEL%"
if "%~1"=="" pause
exit /b %TM_RESULT%
