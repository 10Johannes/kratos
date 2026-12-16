#requires -Version 5.1
<#
Validate a WireGuard config for the Kratos gateway WITHOUT printing any keys.
Usage: .\scripts\check-wg-conf.ps1 [-Path docker\secrets\wg0.conf]
Exit: 0 = config OK, 1 = problems found.
#>
param(
    [string]$Path = "docker\secrets\wg0.conf",
    [switch]$RotationOnly
)

$Root = Split-Path -Parent $PSScriptRoot
if (-not [System.IO.Path]::IsPathRooted($Path)) { $Path = Join-Path $Root $Path }

$fail = 0
$warn = 0
function Pass($m) { Write-Host "PASS  $m" -ForegroundColor Green }
function Warn($m) { Write-Host "WARN  $m" -ForegroundColor Yellow; $script:warn++ }
function Fail($m) { Write-Host "FAIL  $m" -ForegroundColor Red; $script:fail++ }

function Get-PrivateKey([string]$file) {
    if (-not (Test-Path $file)) { return $null }
    $m = [regex]::Match((Get-Content $file -Raw), '(?im)^\s*PrivateKey\s*=\s*(\S+)')
    if ($m.Success) { return $m.Groups[1].Value.Trim() }
    return $null
}
function Get-KeyHash([string]$key) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $bytes = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($key))
    return ([BitConverter]::ToString($bytes) -replace '-', '').ToLower()
}
function Invoke-RotationCheck {
    if (-not (Test-Path $Path)) { Fail "no active WireGuard config - cannot verify rotation proof"; return }
    $active = Get-PrivateKey $Path
    if (-not $active) { Fail "active WireGuard config has no PrivateKey - cannot verify rotation proof"; return }
    $activeHash = Get-KeyHash $active
    $dir = Split-Path -Parent $Path
    $proof = Join-Path $dir "wg0.revoked"
    $found = 0
    foreach ($f in @(Get-ChildItem -Path $dir -File -ErrorAction SilentlyContinue)) {
        if ($f.Name -ieq (Split-Path -Leaf $Path)) { continue }
        if ($f.Name -like "*.example") { continue }
        $key = Get-PrivateKey $f.FullName
        if (-not $key) { continue }
        $found++
        $h = Get-KeyHash $key
        $ref = $null
        if (Test-Path $proof) {
            foreach ($line in (Get-Content $proof -ErrorAction SilentlyContinue)) {
                $parts = ($line.Trim() -split '\s+', 2)
                if ($parts.Count -ge 2 -and $parts[0].ToLower() -eq $h -and $parts[1].Trim()) { $ref = $parts[1].Trim(); break }
            }
        }
        if ($h -eq $activeHash) {
            Fail "WireGuard rotation NOT proven: $($f.Name) carries the ACTIVE private key (still-active, not rotated)"
        } elseif ($ref) {
            Warn "old WireGuard key in $($f.Name) is recorded as revoked (ref: $ref); remove the old file"
        } else {
            Fail "WireGuard rotation NOT proven: old WireGuard key still-active/unrevoked in renamed file $($f.Name) (a renamed file is not revocation; record it in wg0.revoked and remove it)"
        }
    }
    if ($found -eq 0) { Pass "WireGuard rotation proof: no old private-key material in $(Split-Path -Leaf $dir)/" }
}

if ($RotationOnly) {
    Invoke-RotationCheck
    if ($fail -gt 0) { exit 1 }
    exit 0
}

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

Write-Host ""
Invoke-RotationCheck
Write-Host "`n$fail failure(s), $warn warning(s)"
if ($fail -gt 0) { Write-Host "NOT READY"; exit 1 }
Write-Host "CONFIG OK - restart the stack: docker compose -f docker/compose.egress.yml up -d --force-recreate"
exit 0
