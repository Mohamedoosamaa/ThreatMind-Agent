<#
.SYNOPSIS
Checks an installation of TreatMind on Windows. It scans nothing and changes no setting.

.DESCRIPTION
Checks the project files, the environment, the packages, all commands, the token in .env (without showing it), and starts the
dashboard for a moment with temporary data. Then it lists optional tools that are missing. Exit code 0 means that all checks passed.

.EXAMPLE
powershell -ExecutionPolicy Bypass -File .\verify_installation.ps1
#>
param([switch]$WithoutTools)
$ErrorActionPreference = 'Stop'
$env:PYTHONUTF8 = '1'
$place = @('.venv', '.venv-py313', '.venv-py312', '.venv-py311', '.venv-py310', '.venv-treatmind-py313') | ForEach-Object { Join-Path $PSScriptRoot $_ } |
    Where-Object { Test-Path (Join-Path $_ 'Scripts\treatmind-web-dashboard.exe') } | Select-Object -First 1
if (-not $place) {
    Write-Host 'TreatMind is not installed in this folder. Run: powershell -ExecutionPolicy Bypass -File .\install_windows.ps1'
    exit 2
}
$options = @()
if ($WithoutTools) { $options += '--without-tools' }
& (Join-Path $place 'Scripts\python.exe') (Join-Path $PSScriptRoot 'tools\verify_installation.py') @options
exit $LASTEXITCODE
