#requires -Version 5.1
<#
Kratos egress health check - detects a dead tunnel before an engagement does.

Catches the cases that matter in practice:
  - ProtonVPN subscription expired / account changed / key revoked
  - endpoint blocked by the network
  - gateway not running (fail-closed, but nothing can egress)
  - egress IP changed since the last baseline (account rotation)

Usage:  .\scripts\egress-check.ps1 [-MaxHandshakeSeconds 300]
Exit:   0 healthy, 1 unhealthy.

Rotation workflow after an account change:
  1. drop the new config at docker\secrets\wg0.conf
  2. .\scripts\check-wg-conf.ps1
  3. docker compose -f docker/compose.egress.yml up -d --force-recreate
  4. .\scripts\egress-check.ps1     (updates the IP baseline on success)
#>
param([int]$MaxHandshakeSeconds = 300)

$ErrorActionPreference = "Continue"
$Root = Split-Path -Parent $PSScriptRoot
$fail = 0
$warn = 0
function Pass($m) { Write-Host "PASS  $m" -ForegroundColor Green }
function Warn($m) { Write-Host "WARN  $m" -ForegroundColor Yellow; $script:warn++ }
function Fail($m) { Write-Host "FAIL  $m" -ForegroundColor Red; $script:fail++ }

Write-Host "Kratos egress check`n"

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Fail "docker not found"
    exit 1
}

# optional expected egress IP from pentest.json
$expectedIp = $null
$cfgPath = Join-Path $Root "pentest.json"
if (Test-Path $cfgPath) {
    try {
        $cfg = Get-Content $cfgPath -Raw | ConvertFrom-Json
        if ($cfg.egress -and $cfg.egress.expected_ip) { $expectedIp = [string]$cfg.egress.expected_ip }
    } catch { Warn "pentest.json unreadable - continuing without expected_ip" }
}

# 1. gateway running
$running = (& docker inspect -f "{{.State.Running}}" kratos-vpn-gateway 2>$null)
if ($LASTEXITCODE -ne 0 -or "$running".Trim() -ne "true") {
    Fail "gateway not running - docker compose -f docker/compose.egress.yml up -d"
    Write-Host "`n$fail failure(s), $warn warning(s)"
    Write-Host "EGRESS UNHEALTHY"
    exit 1
}
Pass "gateway container running"

# 2. interface up + handshake freshness
$hs = (& docker exec kratos-vpn-gateway wg show wg0 latest-handshakes 2>$null)
if ($LASTEXITCODE -ne 0 -or -not $hs) {
    Fail "wg0 interface not up - tunnel failed (check: docker logs kratos-vpn-gateway)"
} else {
    $epoch = 0L
    foreach ($l in (@($hs) -split "`r?`n")) {
        $p = @($l -split "\s+")
        if ($p.Count -ge 2) {
            $e = 0L
            if ([int64]::TryParse($p[-1], [ref]$e) -and $e -gt $epoch) { $epoch = $e }
        }
    }
    if ($epoch -eq 0) {
        Fail "no WireGuard handshake yet - subscription/account invalid, or endpoint unreachable"
    } else {
        $age = [int]([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - $epoch)
        if ($age -gt $MaxHandshakeSeconds) {
            Fail "last handshake ${age}s ago (> ${MaxHandshakeSeconds}s) - tunnel stale; subscription expired or config rotated?"
        } elseif ($age -gt 120) {
            Warn "last handshake ${age}s ago (slightly stale)"
        } else {
            Pass "WireGuard handshake fresh (${age}s)"
        }
    }
}

# 3. egress IP through the tunnel
$ip = $null
$raw = (& docker exec kratos-tools curl -s --max-time 12 https://ifconfig.me 2>$null)
if ($LASTEXITCODE -eq 0 -and $raw) {
    $ip = ($raw | Out-String).Trim()
    if ($ip -match '^\d{1,3}(\.\d{1,3}){3}$') {
        Pass "egress IP: $ip"
        if ($expectedIp -and $ip -ne $expectedIp) {
            Warn "egress IP differs from expected_ip ($expectedIp) - account/IP rotation?"
        }
        # baseline tracking
        $baselineDir = Join-Path $Root ".pentest"
        $baseline = Join-Path $baselineDir "egress-baseline.json"
        if (Test-Path $baseline) {
            try {
                $prev = Get-Content $baseline -Raw | ConvertFrom-Json
                if ($prev.ip -and $prev.ip -ne $ip) { Warn "egress IP changed since baseline ($($prev.ip) -> $ip) - expected on account change" }
            } catch { }
        }
        New-Item -ItemType Directory -Force -Path $baselineDir | Out-Null
        @{ ip = $ip; checked = (Get-Date).ToString("o") } | ConvertTo-Json | Set-Content $baseline
    } else {
        Fail "egress returned an unexpected response: $ip"
    }
} else {
    Fail "egress request failed - tunnel down or blocked (fail-closed is working; engagement cannot proceed)"
}

# 4. DNS through the tunnel
$dns = (& docker exec kratos-tools getent hosts ifconfig.me 2>$null)
if ($LASTEXITCODE -eq 0 -and $dns) { Pass "DNS resolution through tunnel works" }
else { Fail "DNS resolution failed inside the container" }

Write-Host "`n$fail failure(s), $warn warning(s)"
if ($fail -gt 0) { Write-Host "EGRESS UNHEALTHY"; exit 1 }
Write-Host "EGRESS HEALTHY"
exit 0
