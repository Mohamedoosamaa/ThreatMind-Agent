<#
.SYNOPSIS
Installs TreatMind on Windows 10 or 11, in an environment inside this folder.

.DESCRIPTION
1. Looks for Python 3.10 to 3.13, 64 bit. 3.13 is preferred, because exact versions with checksums exist only for it.
2. Shows which packages it wants to install, asks, and installs them only into this folder.
3. Makes .env with a new dashboard token, if there is no .env.

It installs no program, starts no scan, and changes no system, network or firewall setting. Nothing is downgraded, and an
existing .env stays as it is. You can run it again at any time, for example after an interruption.

.PARAMETER Groups
What to install: "all" (default), "core" (engine, dashboard and command line only), "red_team", "blue_team" and others.

.EXAMPLE
powershell -ExecutionPolicy Bypass -File .\install_windows.ps1
powershell -ExecutionPolicy Bypass -File .\install_windows.ps1 -DryRun
powershell -ExecutionPolicy Bypass -File .\install_windows.ps1 -Groups core -Yes
#>
param(
    [string[]]$Groups = @('all'),
    [ValidateSet('3.10', '3.11', '3.12', '3.13')]
    [string]$Python,
    [switch]$DryRun,
    [switch]$Yes
)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$env:PYTHONUTF8 = '1'

function Get-Series([string[]]$Command) {
    # The version, such as "3.13", or nothing if this Python does not exist, is not 64 bit or is not supported.
    $program = $Command[0]
    $first = @($Command | Select-Object -Skip 1)
    if (-not (Get-Command $program -ErrorAction SilentlyContinue)) { return }
    $code = "import sys; v = sys.version_info[:2]; print('%d.%d' % v if sys.maxsize > 2**32 and (3, 10) <= v <= (3, 13) else '')"
    # Windows PowerShell turns messages of a program into errors, so they are switched off for this call.
    $before = $ErrorActionPreference
    $ErrorActionPreference = 'SilentlyContinue'
    try { $answer = & $program @first -c $code 2>$null } catch { $answer = '' } finally { $ErrorActionPreference = $before }
    if ($answer) { "$answer".Trim() }
}

$found = @()
foreach ($series in @('3.13', '3.12', '3.11', '3.10')) {
    if ((Get-Series @('py', "-$series")) -eq $series) { $found += $series }
}
foreach ($name in @('python', 'python3')) {
    $series = Get-Series @($name)
    if ($series -and $found -notcontains $series) { $found += $series }
}
if ($found.Count -eq 0) {
    Write-Host 'No suitable Python was found. TreatMind needs Python 3.10 to 3.13, 64 bit.'
    Write-Host 'Install Python 3.13 (Windows installer, 64-bit) from https://www.python.org/downloads/windows/, open a new PowerShell window, and start this script again.'
    Write-Host 'Nothing was changed.'
    exit 2
}
if (-not $Python) { $Python = @($found | Sort-Object { [version]$_ } -Descending)[0] }
if ($found -notcontains $Python) {
    Write-Host "Python $Python was not found. Present: $($found -join ', '). Nothing was changed."
    exit 2
}
Write-Host "Python $Python is used. Found: $($found -join ', ')."

$options = @{ Groups = $Groups; Python = $Python; DryRun = $DryRun; Yes = $Yes }
if ($Python -ne '3.13') {
    Write-Host 'Exact versions with checksums exist only for Python 3.13. For this version, pip chooses compatible packages, and some tools may be missing.'
    $options.WithoutLock = $true
}
& (Join-Path $root 'tools\setup_windows.ps1') @options
$result = $LASTEXITCODE
if ($DryRun -or $result -eq 2) { exit $result }

$place = @('.venv', '.venv-py313', '.venv-py312', '.venv-py311', '.venv-py310', '.venv-treatmind-py313') | ForEach-Object { Join-Path $root $_ } |
    Where-Object { Test-Path (Join-Path $_ 'Scripts\treatmind-web-dashboard.exe') } | Select-Object -First 1
if (-not $place) {
    Write-Host 'TreatMind itself could not be installed. See the messages above and INSTALLATION_GUIDE_WINDOWS.md. You can start this script again.'
    exit 1
}
& (Join-Path $place 'Scripts\python.exe') (Join-Path $root 'tools\start.py') prepare
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host ''
if ($result -eq 0) { Write-Host 'The installation is complete.' }
else { Write-Host 'TreatMind is installed, but some optional packages are missing. They are named above. Tools that need them say so; the rest works.' }
Write-Host 'Check it:             powershell -ExecutionPolicy Bypass -File .\verify_installation.ps1'
Write-Host 'Start the dashboard:  .\run_dashboard.bat'
exit $result
