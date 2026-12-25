<#
.SYNOPSIS
Prepares TreatMind on Windows.

.DESCRIPTION
Lists the programs that are missing, with their names. It installs none of them. Then it starts
tools\install_dependencies.py, which shows its plan, asks, and installs Python packages only into an
environment inside this project. No firewall, network, DNS, service or registry setting is changed, and no
script is downloaded.

Windows blocks scripts by default. "-ExecutionPolicy Bypass" allows this one start and changes no setting.

.EXAMPLE
powershell -ExecutionPolicy Bypass -File tools\setup_windows.ps1 -DryRun
powershell -ExecutionPolicy Bypass -File tools\setup_windows.ps1 -Groups blue_team
#>
param(
    [string[]]$Groups = @('all'),
    [switch]$DryRun,
    [switch]$Yes,
    [switch]$Verify,
    [switch]$WithoutLock,
    [string]$Python
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
# "-File" passes "a,b" as one text, so it is split here.
$Groups = @($Groups | ForEach-Object { $_ -split ',' } | Where-Object { $_ })

# The launcher finds every installed Python. 3.13 is the version with a lock file.
$launcher = $null
if (Get-Command py -ErrorAction SilentlyContinue) {
    foreach ($version in @('-3.13', '-3')) {
        & py $version -c 'import sys' 2>$null
        if ($LASTEXITCODE -eq 0) { $launcher = @('py', $version); break }
    }
}
if (-not $launcher -and (Get-Command python -ErrorAction SilentlyContinue)) {
    & python -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2>$null
    if ($LASTEXITCODE -eq 0) { $launcher = @('python') }
}
if (-not $launcher) {
    Write-Host 'Python 3.10 or later was not found. Install Python 3.13 from python.org, then start this script again. Nothing was changed.'
    exit 2
}
$program = $launcher[0]
$first = @($launcher | Select-Object -Skip 1)
$installer = Join-Path $root 'tools\install_dependencies.py'

Push-Location $root
try {
    $missing = @(& $program @first $installer --missing-programs windows --groups @Groups | Where-Object { $_ })
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    if ($missing.Count -gt 0) {
        Write-Host 'These programs are missing. Install the ones you need yourself; the tools that use them stay unavailable until then:'
        $missing | ForEach-Object { Write-Host "  $_" }
        Write-Host ''
    }
    $options = @('--groups') + $Groups
    if ($DryRun) { $options += '--dry-run' }
    if ($Yes) { $options += '--yes' }
    if ($Verify) { $options += '--verify' }
    if ($WithoutLock) { $options += '--without-lock' }
    if ($Python) { $options += @('--python', $Python) }
    & $program @first $installer @options
    exit $LASTEXITCODE
}
finally {
    Pop-Location
}
