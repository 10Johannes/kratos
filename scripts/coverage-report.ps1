#requires -Version 5.1
# Generate coverage.md from playbook frontmatter tags.
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Push-Location $Root
try {
    if (Get-Command python -ErrorAction SilentlyContinue) { & python "scripts\coverage-report.py" }
    elseif (Get-Command python3 -ErrorAction SilentlyContinue) { & python3 "scripts\coverage-report.py" }
    else { Write-Host "FAIL  python not found"; exit 1 }
    exit $LASTEXITCODE
}
finally { Pop-Location }
