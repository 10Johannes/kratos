param([switch]$Strict, [switch]$SharedOnly)
# Kratos verification harness (Windows) - thin wrapper over the shared check list.
#   1. scripts/verify/checks.json via scripts/verify/runner.py, exercising scripts/kx.ps1
#   2. the Windows deep suite (scripts/verify/deep.ps1) unless -SharedOnly
# verify.sh runs the same list, so a check added once is enforced on both shells.
$Root = Split-Path -Parent $PSScriptRoot

$candidates = @()
foreach ($c in @("python", "python3", "py")) {
    $p = Get-Command $c -ErrorAction SilentlyContinue
    if ($p) { $candidates += $p.Source }
}
foreach ($g in @(
    (Join-Path $env:LOCALAPPDATA "Programs\Python\Python*\python.exe"),
    "C:\Python3*\python.exe",
    "C:\Program Files\Python3*\python.exe"
)) {
    $candidates += @(Get-Item $g -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
}
$py = $null
foreach ($exe in $candidates) {
    try {
        $v = & $exe --version 2>&1
        if ($LASTEXITCODE -eq 0 -and "$v" -match "Python 3") { $py = $exe; break }
    } catch { }
}
if (-not $py) {
    Write-Host "SKIP  shared checks (python missing)"
    Write-Host ""
    Write-Host "0 passed, 0 failed, 1 skipped"
    Write-Host "VERIFY INCOMPLETE (python is required for the shared check list)"
    exit 1
}

$runner = Join-Path $PSScriptRoot "verify\runner.py"
$sharedArgs = @($runner, "--shell", "pwsh")
if ($Strict) { $sharedArgs += "--strict" }
& $py @sharedArgs
$sharedRc = $LASTEXITCODE

if ($SharedOnly) { exit $sharedRc }

Write-Host ""
Write-Host "Windows deep suite" -ForegroundColor White
Write-Host ""
$deep = Join-Path $PSScriptRoot "verify\deep.ps1"
if ($Strict) { & $deep -Strict } else { & $deep }
$deepRc = $LASTEXITCODE

if ($sharedRc -ne 0 -or $deepRc -ne 0) { exit 1 }
exit 0
