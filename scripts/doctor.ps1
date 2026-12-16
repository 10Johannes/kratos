#requires -Version 5.1
<#
Kratos doctor --- pre-flight environment and repo checks.
Usage: .\scripts\doctor.ps1
Exit code: 0 = all pass (warnings allowed), 1 = at least one failure.
#>
param()

$ErrorActionPreference = "Continue"
$Root = Split-Path -Parent $PSScriptRoot
$failures = 0
$warnings = 0

function Pass($msg) { Write-Host "PASS  $msg" -ForegroundColor Green }
function Warn($msg) { Write-Host "WARN  $msg" -ForegroundColor Yellow; $script:warnings++ }
function Fail($msg) { Write-Host "FAIL  $msg" -ForegroundColor Red; $script:failures++ }

Write-Host "Kratos doctor - $Root`n"

# ------ docker ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
if (Get-Command docker -ErrorAction SilentlyContinue) {
    $server = & docker info --format "{{.ServerVersion}}" 2>$null
    if ($LASTEXITCODE -eq 0 -and $server) { Pass "docker daemon running ($server)" }
    else { Fail "docker CLI present but daemon not running --- start Docker Desktop" }
} else { Fail "docker CLI not found --- install Docker Desktop (Windows) or Docker (Linux)" }

foreach ($img in @("kratos-tools:core-v1", "kratos-tools:full-v1", "kratos-vpn-gateway:v1")) {
    if (Get-Command docker -ErrorAction SilentlyContinue) {
        $id = & docker image inspect $img --format "{{.Id}}" 2>$null
        if ($LASTEXITCODE -eq 0 -and $id) { Pass "image present: $img" }
        elseif ($img -eq "kratos-tools:core-v1" -or $img -eq "kratos-vpn-gateway:v1") { Fail "image missing: $img --- run scripts\build-image.ps1" }
    }
}

# ------ egress config ------------------------------------------------------------------------------------------------------------------------------------------------------------------------
$conf = Join-Path $Root "docker\secrets\wg0.conf"
if (Test-Path $conf) {
    if ((Get-Item $conf).Length -gt 0) { Pass "WireGuard config present: docker\secrets\wg0.conf" }
    else { Fail "WireGuard config is empty: docker\secrets\wg0.conf" }
    $wgScript = Join-Path $Root "scripts\check-wg-conf.ps1"
    if (Test-Path $wgScript) {
        $rot = & powershell -NoProfile -ExecutionPolicy Bypass -File $wgScript -Path $conf -RotationOnly 2>$null
        foreach ($line in @($rot)) {
            $s = ([string]$line).Trim()
            if ($s -match '^PASS\s+(.+)$') { Pass $Matches[1] }
            elseif ($s -match '^WARN\s+(.+)$') { Warn $Matches[1] }
            elseif ($s -match '^FAIL\s+(.+)$') { Fail $Matches[1] }
        }
    }
} else {
    Warn "no WireGuard config (docker\secrets\wg0.conf) --- gateway will fail closed; see .example"
}

# --- egress runtime health (only when the stack is up) -------------------
if (Get-Command docker -ErrorAction SilentlyContinue) {
    $gwRunning = (& docker inspect -f "{{.State.Running}}" kratos-vpn-gateway 2>$null)
    if ("$gwRunning".Trim() -eq "true") {
        $ec = Join-Path $Root "scripts\egress-check.ps1"
        if (Test-Path $ec) {
            & powershell -ExecutionPolicy Bypass -File $ec | Out-Null
            if ($LASTEXITCODE -eq 0) { Pass "egress tunnel healthy" }
            else { Warn "egress tunnel unhealthy - run scripts\egress-check.ps1 (subscription expired? config changed?)" }
        }
    } else {
        Warn "egress stack not running - start with: docker compose -f docker/compose.egress.yml up -d"
    }
}

# ------ repo integrity ---------------------------------------------------------------------------------------------------------------------------------------------------------------------
$pbs = @(Get-ChildItem (Join-Path $Root "playbooks") -Recurse -Filter SKILL.md -ErrorAction SilentlyContinue)
if ($pbs.Count -gt 0) { Pass "playbooks found: $($pbs.Count)" } else { Fail "no playbooks found under playbooks\" }

$lint = Join-Path $Root "scripts\lint-playbooks.py"
if (Test-Path $lint) {
    if (Get-Command python -ErrorAction SilentlyContinue) {
        & python $lint | Out-Null
        if ($LASTEXITCODE -eq 0) { Pass "playbook lint clean" } else { Fail "playbook lint reported errors --- run scripts\lint-playbooks.py" }
    } else { Warn "python not found --- cannot run playbook lint" }
} else { Fail "scripts\lint-playbooks.py missing" }

foreach ($f in @("scripts\kx.ps1", "docker\compose.egress.yml", "docker\tools.yml", "docker\Dockerfile")) {
    if (Test-Path (Join-Path $Root $f)) { Pass "file present: $f" } else { Fail "file missing: $f" }
}

# ------ archive / plaintext engagement tree (W6.1) ---------------------------------------------------------------------------------------------------------
$archivePy = Join-Path $Root "scripts\kratos-archive.py"
if ((Test-Path $archivePy) -and (Get-Command python -ErrorAction SilentlyContinue)) {
    $archOut = & python $archivePy check --root $Root 2>$null
    foreach ($line in @($archOut)) {
        $s = ([string]$line).Trim()
        if ($s -match '^OK\s+(.+)$') { Pass $Matches[1] }
        elseif ($s -match '^WARN\s+(.+)$') { Warn $Matches[1] }
        elseif ($s -match '^FAIL\s+(.+)$') { Fail $Matches[1] }
    }
}

# ------ harness detection ------------------------------------------------------------------------------------------------------------------------------------------------------------
if (Get-Command opencode -ErrorAction SilentlyContinue) { Pass "OpenCode CLI found" }
elseif (Test-Path (Join-Path $env:USERPROFILE ".config\opencode")) { Pass "OpenCode config dir found (~\.config\opencode)" }
else { Warn "OpenCode not detected (adapter install comes in M3)" }

if ((Test-Path (Join-Path $Root ".cline")) -or (Test-Path (Join-Path $Root ".clinerules")) -or (Test-Path (Join-Path $env:USERPROFILE ".cline")) -or @(Get-ChildItem (Join-Path $env:USERPROFILE ".vscode\extensions") -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "saoudrizwan\.claude-dev" }).Count -gt 0) { Pass "Cline detected" }
else { Warn "Cline not detected (M4 adapter ready: scripts\sync-playbooks.ps1)" }

if ((Get-Command freebuff -ErrorAction SilentlyContinue) -or (Test-Path (Join-Path $env:USERPROFILE ".agents")) -or @(Get-ChildItem (Join-Path $env:LOCALAPPDATA "Programs") -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "freebuff" }).Count -gt 0) { Pass "Freebuff detected" }
else { Warn "Freebuff not detected (M4 adapter ready: scripts\sync-playbooks.ps1)" }

Write-Host "`n$($failures) failure(s), $($warnings) warning(s)"
if ($failures -gt 0) { Write-Host "NOT READY"; exit 1 }
Write-Host "READY"
exit 0
