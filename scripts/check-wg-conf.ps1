#requires -Version 5.1
<#
Validate a WireGuard config for the Kratos gateway WITHOUT printing any keys.
Usage: .\scripts\check-wg-conf.ps1 [-Path docker\secrets\wg0.conf]
Exit: 0 = config OK, 1 = problems found.
#>
param([string]$Path = "docker\secrets\wg0.conf")

$Root = Split-Path -Parent $PSScriptRoot
if (-not [System.IO.Path]::IsPathRooted($Path)) { $Path = Join-Path $Root $Path }

$fail = 0
$warn = 0
function Pass($m) { Write-Host "PASS  $m" -ForegroundColor Green }
function Warn($m) { Write-Host "WARN  $m" -ForegroundColor Yellow; $script:warn++ }
function Fail($m) { Write-Host "FAIL  $m" -ForegroundColor Red; $script:fail++ }

Write-Host "Checking WireGuard config: $Path`n"

if (-not (Test-Path $Path)) {
    Fail "file not found - copy docker\secrets\wg0.conf.example and fill it, or download from ProtonVPN"
    Write-Host "`nNOT READY"
    exit 1
}

$text = Get-Content $Path -Raw
if ([string]::IsNullOrWhiteSpace($text)) {
    Fail "file is empty"
    Write-Host "`nNOT READY"
    exit 1
}

# Parse sections and keys (never echo values)
$sections = @{}
$cur = $null
foreach ($line in ($text -split "`r?`n")) {
    $l = $line.Trim()
    if ($l -match '^\[(.+)\]$') { $cur = $matches[1].ToLower(); $sections[$cur] = @{}; continue }
    if (-not $cur -or $l -eq '' -or $l.StartsWith('#')) { continue }
    $kv = $l -split '=', 2
    if ($kv.Count -eq 2) { $sections[$cur][$kv[0].Trim().ToLower()] = $kv[1].Trim() }
}

if (-not $sections.ContainsKey('interface')) {
    Fail "missing [Interface] section"
} else {
    $i = $sections['interface']
    if ($i['privatekey']) {
        if ($i['privatekey'].Length -eq 44) { Pass "Interface.PrivateKey present (44 chars)" }
        else { Warn "Interface.PrivateKey length $($i['privatekey'].Length) - expected 44" }
    } else { Fail "missing Interface.PrivateKey" }

    $addr = [string]$i['address']
    if ($addr -match '\d{1,3}(\.\d{1,3}){3}/\d{1,2}' -or $addr -match '[0-9a-fA-F:]+/\d{1,3}') {
        Pass "Interface.Address set (IPv4/IPv6 CIDR list)"
    } else {
        Fail "missing/invalid Interface.Address (expected CIDR, e.g. 10.2.0.2/32)"
    }

    if ($i['dns']) { Warn "Interface.DNS present - the gateway strips it and uses tunneled DNS (harmless)" }
}

if (-not $sections.ContainsKey('peer')) {
    Fail "missing [Peer] section"
} else {
    $p = $sections['peer']
    if ($p['publickey']) {
        if ($p['publickey'].Length -eq 44) { Pass "Peer.PublicKey present (44 chars)" }
        else { Warn "Peer.PublicKey length $($p['publickey'].Length) - expected 44" }
    } else { Fail "missing Peer.PublicKey" }

    if ($p['endpoint'] -match '^[^:\s]+:\d{1,5}$') { Pass "Peer.Endpoint set (host:port)" }
    else { Fail "missing/invalid Peer.Endpoint (expected host:port)" }

    $aips = [string]$p['allowedips']
    if ($aips -match '0\.0\.0\.0/0' -or ($aips -match '0\.0\.0\.0/1' -and $aips -match '128\.0\.0\.0/1')) { Pass "Peer.AllowedIPs covers IPv4 default route" }
    else { Fail "Peer.AllowedIPs must include 0.0.0.0/0 (or 0.0.0.0/1 + 128.0.0.0/1) for a full tunnel" }

    if (-not $p['persistentkeepalive']) { Warn "Peer.PersistentKeepalive missing - recommend 25" }
}

Write-Host "`n$fail failure(s), $warn warning(s)"
if ($fail -gt 0) { Write-Host "NOT READY"; exit 1 }
Write-Host "CONFIG OK - restart the stack: docker compose -f docker/compose.egress.yml up -d --force-recreate"
exit 0
