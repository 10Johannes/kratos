#requires -Version 5.1
<#
Kratos host wrapper (kx) - the sanctioned entry point for target-touching commands.

  - validates command targets against the engagement scope (strict mode)
  - adapts flags under proxychains egress (SOCKS cannot carry raw sockets)
  - syncs the gateway scope allowlist for this engagement (best effort)
  - points /workspace at the current engagement and runs the command in the sandbox

Usage:
  .\scripts\kx.ps1 'nmap -Pn -sV in-scope-host'
  .\scripts\kx.ps1 -DryRun 'nmap -Pn -sV in-scope-host'

Env:
  KRATOS_ENGAGEMENT  engagement slug override (when several exist)
  KRATOS_DRY_RUN=1   validate only, do not execute
  KRATOS_INTENSITY   overrides pentest.json .intensity
  KRATOS_LAB_MODE=1  required for any pre-check bypass (never for client work)
  KRATOS_EGRESS_OFFLINE=1  skip the egress health check (needs KRATOS_LAB_MODE=1)
#>
param(
    [switch]$DryRun,
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$Command
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot

$ServiceAllowlist = @(
    'crt.sh', 'github.com', 'raw.githubusercontent.com', 'api.github.com',
    'objects.githubusercontent.com', 'ifconfig.me', 'ipinfo.io', 'ip-api.com'
)

function Get-KratosConfig {
    $p = Join-Path $Root "pentest.json"
    if (Test-Path $p) {
        try { return (Get-Content $p -Raw | ConvertFrom-Json) }
        catch { throw "pentest.json is not valid JSON: $($_.Exception.Message)" }
    }
    return [pscustomobject]@{
        scope_enforcement = "strict"
        intensity         = "balanced"
        aggression_guard  = [pscustomobject]@{ enabled = $true; max_rate = $null; backoff = $true }
        egress            = [pscustomobject]@{ enforce = $true; profile = "wireguard"; conf = "docker/secrets/wg0.conf" }
    }
}

function Write-Ledger {
    param([string]$Slug, [string]$Json)
    try {
        $dir = Join-Path $Root ".pentest\engagement\$Slug"
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        # AppendAllText with UTF8Encoding($false): Add-Content -Encoding UTF8 writes a BOM,
        # and a BOM makes the first line unparseable for jq and strict JSON readers.
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::AppendAllText((Join-Path $dir "ledger.jsonl"), $Json + "`n", $utf8NoBom)
    } catch { }
}

function Get-Engagement {
    if ($env:KRATOS_ENGAGEMENT) { return $env:KRATOS_ENGAGEMENT }
    $dir = Join-Path $Root ".pentest\engagement"
    if (Test-Path $dir) {
        $dirs = @(Get-ChildItem $dir -Directory)
        if ($dirs.Count -eq 1) { return $dirs[0].Name }
        if ($dirs.Count -gt 1) { throw "Multiple engagements found - set KRATOS_ENGAGEMENT to one of: $($dirs.Name -join ', ')" }
    }
    return $null
}

function Get-Scope {
    param([string]$Slug)
    $entries = @()
    if (-not $Slug) { return $entries }
    $f = Join-Path $Root ".pentest\engagement\$Slug\scope.txt"
    if (-not (Test-Path $f)) { return $entries }
    foreach ($raw in Get-Content $f) {
        $line = ($raw -replace '#.*$', '').Trim()
        if (-not $line -or $line.StartsWith('!')) { continue }
        $t, $v = $line.Split(':', 2)
        if ($t -and $v) { $entries += [pscustomobject]@{ Type = $t.Trim().ToLower(); Value = $v.Trim() } }
    }
    return $entries
}

function Test-Cidr {
    param([string]$Ip, [string]$Cidr)
    if ($Cidr -notmatch '/') { return ($Ip -eq $Cidr) }
    $parts = $Cidr.Split('/', 2)
    $net = $parts[0]; $bits = [int]$parts[1]
    try {
        $ipb  = [System.Net.IPAddress]::Parse($Ip).GetAddressBytes()
        $netb = [System.Net.IPAddress]::Parse($net).GetAddressBytes()
    } catch { return $false }
    if ($ipb.Length -ne $netb.Length) { return $false }
    for ($i = 0; $i -lt $ipb.Length; $i++) {
        $b = [Math]::Min(8, [Math]::Max(0, $bits - $i * 8))
        $m = if ($b -eq 8) { 255 } elseif ($b -eq 0) { 0 } else { 256 - [int][Math]::Pow(2, 8 - $b) }
        if (($ipb[$i] -band $m) -ne ($netb[$i] -band $m)) { return $false }
    }
    return $true
}

function Test-InScope {
    param([string]$HostName, $Scope)
    foreach ($e in $Scope) {
        switch ($e.Type) {
            'host' { if ($HostName -ieq $e.Value -or $HostName.ToLower().EndsWith('.' + $e.Value.ToLower())) { return $true } }
            'ip'   { if ($HostName -eq $e.Value) { return $true } }
            'cidr' { if (Test-Cidr -Ip $HostName -Cidr $e.Value) { return $true } }
        }
    }
    return $false
}

function Test-AllowedService {
    param([string]$HostName, $Scope)
    foreach ($s in $ServiceAllowlist) {
        if ($HostName -ieq $s -or $HostName.ToLower().EndsWith('.' + $s)) { return $true }
    }
    # Engagement-scoped `service:` lines (decision 31) - reachable, never a target.
    foreach ($e in $Scope) {
        if ($e.Type -ne 'service') { continue }
        $v = $e.Value.ToLower()
        if ($HostName -ieq $v -or $HostName.ToLower().EndsWith('.' + $v)) { return $true }
    }
    return $false
}

function Get-Targets {
    param([string]$Text)
    $urlHosts = @(); $ips = @(); $domains = @()
    foreach ($m in [regex]::Matches($Text, 'https?://([^/\s"''<>]+)')) {
        $h = ($m.Groups[1].Value -replace ':\d+$', '')
        if ($h -match '[<>]') { continue }
        $urlHosts += $h
    }
    foreach ($m in [regex]::Matches($Text, '\b(\d{1,3}(?:\.\d{1,3}){3})\b')) { $ips += $m.Groups[1].Value }
    foreach ($m in [regex]::Matches($Text, '\b([A-Za-z0-9][A-Za-z0-9\-]{0,62}(?:\.[A-Za-z0-9][A-Za-z0-9\-]{0,62})+)\b')) {
        $d = $m.Groups[1].Value
        if ($d -match '\.(txt|conf|json|log|js|php|html?|xml|yml|yaml|md|py|sh|ps1|go|exe|dll|so|bin|zip|tar|gz|jpg|png|svg|css|sql|bak)$') { continue }
        $domains += $d
    }
    return [pscustomobject]@{
        UrlHosts = @($urlHosts | Sort-Object -Unique)
        Ips      = @($ips | Sort-Object -Unique)
        Domains  = @($domains | Sort-Object -Unique)
    }
}

function Assert-Scope {
    param([string]$Text, $Scope)
    $t = Get-Targets -Text $Text
    $violations = @()
    foreach ($h in $t.UrlHosts) {
        if ($h -match '^\d{1,3}(\.\d{1,3}){3}$') {
            if (-not (Test-InScope -HostName $h -Scope $Scope)) { $violations += "URL host '$h' (IP) is out of scope" }
            continue
        }
        if (Test-InScope -HostName $h -Scope $Scope) { continue }
        if (Test-AllowedService -HostName $h -Scope $Scope) { continue }
        if ($h -in @('localhost', '127.0.0.1')) { continue }
        $violations += "URL host '$h' is not in scope (add it to scope.txt or the service allowlist)"
    }
    foreach ($ip in $t.Ips) {
        if ($ip -match '^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|0\.)') { continue }
        if (Test-InScope -HostName $ip -Scope $Scope) { continue }
        $violations += "IP '$ip' is out of scope"
    }
    foreach ($d in $t.Domains) {
        if ($d -match '^\d{1,3}(\.\d{1,3}){3}$') { continue }
        if (Test-InScope -HostName $d -Scope $Scope) { continue }
        if (Test-AllowedService -HostName $d -Scope $Scope) { continue }
        Write-Warning "bare host token '$d' not in scope - treating as payload/content (network allowlist is the backstop)"
    }
    return $violations
}

# Aggression guard: inject or clamp rate/concurrency flags per intensity, so a
# single command cannot exceed the engagement's agreed traffic profile.
function Add-RateGuard {
    param([string]$Command, $Config)
    $guard = $Config.aggression_guard
    if ($guard -and $guard.enabled -eq $false) { return $Command }

    $intensity = if ($env:KRATOS_INTENSITY) { $env:KRATOS_INTENSITY } else { [string]$Config.intensity }
    if (-not $intensity) { $intensity = "balanced" }
    $maxRate   = switch ($intensity) { "stealth" { 10 } "aggressive" { 100 } default { 40 } }
    $massMax   = switch ($intensity) { "stealth" { 500 } "aggressive" { 10000 } default { 2000 } }
    $threadMax = switch ($intensity) { "stealth" { 10 } "aggressive" { 200 } default { 50 } }
    $hydraMax  = switch ($intensity) { "stealth" { 4 } "aggressive" { 64 } default { 16 } }
    if ($guard -and $null -ne $guard.max_rate) { $maxRate = [int]$guard.max_rate }

    $rx = '^\s*(?<prefix>proxychains4\s+-q\s+)?(?<tool>ffuf|feroxbuster|nuclei|masscan|hydra)\b(?<args>.*)$'
    $m = [regex]::Match($Command, $rx, [System.Text.RegularExpressions.RegexOptions]::Singleline)
    if (-not $m.Success) { return $Command }

    $prefix = $m.Groups['prefix'].Value
    $tool = $m.Groups['tool'].Value
    $a = $m.Groups['args'].Value

    switch ($tool) {
        'ffuf' {
            if ($a -match '-rate\s+(\d+)') {
                if ([int]$Matches[1] -gt $maxRate) { $a = $a -replace '(-rate\s+)\d+', ('${1}' + $maxRate) }
            } else { $a += " -rate $maxRate" }
            if ($a -match '\s-t\s+(\d+)') {
                if ([int]$Matches[1] -gt $threadMax) { $a = $a -replace '(\s-t\s+)\d+', ('${1}' + $threadMax) }
            } else { $a += " -t $threadMax" }
        }
        'feroxbuster' {
            if ($a -match '--rate-limit\s+(\d+)') {
                if ([int]$Matches[1] -gt $maxRate) { $a = $a -replace '(--rate-limit\s+)\d+', ('${1}' + $maxRate) }
            } else { $a += " --rate-limit $maxRate" }
            if ($a -match '\s-t\s+(\d+)') {
                if ([int]$Matches[1] -gt $threadMax) { $a = $a -replace '(\s-t\s+)\d+', ('${1}' + $threadMax) }
            }
        }
        'nuclei' {
            if ($a -match '-rl\s+(\d+)') {
                if ([int]$Matches[1] -gt $maxRate) { $a = $a -replace '(-rl\s+)\d+', ('${1}' + $maxRate) }
            } else { $a += " -rl $maxRate" }
        }
        'masscan' {
            if ($a -match '--rate\s+(\d+)') {
                if ([int]$Matches[1] -gt $massMax) { $a = $a -replace '(--rate\s+)\d+', ('${1}' + $massMax) }
            } else { $a += " --rate $massMax" }
        }
        'hydra' {
            if ($a -match '\s-t\s+(\d+)') {
                if ([int]$Matches[1] -gt $hydraMax) { $a = $a -replace '(\s-t\s+)\d+', ('${1}' + $hydraMax) }
            } else { $a += " -t $hydraMax" }
        }
    }
    return "$prefix$tool$a"
}

$config = Get-KratosConfig
$slug = Get-Engagement
if (-not $slug) { throw "No engagement found - run engagement-start first (creates .pentest\engagement\<slug>)." }

$cmd = ($Command -join ' ').Trim()
if (-not $cmd) { throw 'usage: kx "<command to run inside kratos-tools>"' }

# State-changing commands require a recorded precondition: blast radius and,
# where reversible, a rollback plan.
$destructiveRx = '(--dump\b|--file-write|--os-shell|--os-cmd|--sql-shell|(^|\s)rm\s+-|(^|\s)dd\s|mkfs|shred|truncate|DROP\s+TABLE|DELETE\s+FROM|UPDATE\s+\S+\s+SET|wmiexec|smbexec|atexec|psexec|evil-winrm|secretsdump|ntdsutil|vssadmin|crontab\s+-|schtasks|reg\s+add|systemctl\s+enable|(-X|--request)\s+(PUT|DELETE|PATCH))'
$cmdClass = if ($cmd -match $destructiveRx) { 'destructive' } else { 'exploit' }
$blastRadius = [string]$env:KRATOS_BLAST_RADIUS
$rollback = [string]$env:KRATOS_ROLLBACK
if ($cmdClass -eq 'destructive' -and -not $blastRadius) {
    Write-Host "REFUSED: destructive command requires a blast-radius note."
    Write-Host "  re-run with KRATOS_BLAST_RADIUS='what changes, what it affects'"
    Write-Host "  and optionally KRATOS_ROLLBACK='how to restore it'"
    exit 4
}

# C2 gate: an open session without a teardown record blocks new C2 actions.
$c2Rx = '(sliver|msfconsole|msfvenom|meterpreter|gophish|evilginx|(^|\s)(nc|ncat)\s+.*(-l|--listen))'
$teardownRx = '(kill|close|stop|teardown|remove|--clean)'
if ($cmd -match $c2Rx -and $cmd -notmatch $teardownRx) {
    $sessPath = Join-Path $Root ".pentest\engagement\$slug\sessions.json"
    if ((Test-Path $sessPath) -and (Select-String -Path $sessPath -Pattern '"status"\s*:\s*"open"' -Quiet)) {
        Write-Host "REFUSED: an open C2 session has no teardown record."
        Write-Host "  list : python scripts/c2-session.py list"
        Write-Host "  close: python scripts/c2-session.py close <id> --killed --removed --verified"
        exit 5
    }
}

$profile = if ($config.egress -and $config.egress.profile) { [string]$config.egress.profile } else { "wireguard" }
if ($profile -eq 'proxychains') {
    if ($cmd -match '(^|[;&|]\s*)masscan\b') {
        throw "masscan cannot traverse SOCKS (raw sockets) - use nmap -sT or wireguard egress."
    }
    $cmd = $cmd -replace '\s-sS\b', ' -sT -Pn'
    $cmd = "proxychains4 -q $cmd"
}

function Assert-FileTargets {
    param([string[]]$CommandArgs, $Scope, [string]$Slug)
    # Target-list flags are tool-specific: curl's -w/-i mean write-out and include-headers,
    # ffuf's -w means wordlist. Dispatching on the tool avoids flagging curl requests as
    # unscanned file targets.
    $fileFlags = @{
        'nmap'        = @('-iL', '--target-list')
        'masscan'     = @('-iL', '--includefile')
        'ffuf'        = @('-w')
        'feroxbuster' = @('-w', '--wordlist')
        'gobuster'    = @('-w', '--wordlist')
        'dirsearch'   = @('-w', '--wordlist')
        'nuclei'      = @('-l', '--list')
        'httpx'       = @('-l', '--list')
        'katana'      = @('-list')
        'dalfox'      = @('-w', '--wordlist')
    }
    if ($CommandArgs.Count -eq 0) { return @() }
    $tool = [System.IO.Path]::GetFileNameWithoutExtension($CommandArgs[0]).ToLower()
    if (-not $fileFlags.ContainsKey($tool)) { return @() }
    $flagArgs = $fileFlags[$tool]

    for ($i = 0; $i -lt $CommandArgs.Count - 1; $i++) {
        if ($flagArgs -notcontains $CommandArgs[$i]) { continue }
        $f = $CommandArgs[$i + 1]
        $cand = Join-Path $Root ".pentest\engagement\$Slug\$f"
        if (-not (Test-Path $cand)) { $cand = $f }
        if (-not (Test-Path $cand)) {
            Write-Warning "target list '$f' is not readable from the engagement directory - targets are not pre-checked; the network allowlist governs."
            continue
        }
        foreach ($raw in Get-Content $cand) {
            $t = ($raw -replace '#.*$', '').Trim()
            if (-not $t) { continue }
            $t = ($t -split ':')[0]
            if (Test-InScope -HostName $t -Scope $Scope) { continue }
            if ($t -match '^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|0\.)') { continue }
            if (Test-AllowedService -HostName $t -Scope $Scope) { continue }
            return @("target '$t' from file '$f' is out of scope")
        }
    }
    return @()
}

$scopeBypass = $false
if ([string]$config.scope_enforcement -eq 'strict') {
    $scope = @(Get-Scope -Slug $slug)
    if ($scope.Count -eq 0) {
        Write-Host "REFUSED: scope.txt is missing or empty for engagement '$slug'."
        Write-Host "  add in-scope targets to .pentest\engagement\$slug\scope.txt (host:<fqdn> / ip:<addr> / cidr:<net>/<bits>)"
        exit 2
    }
    $violations = @(Assert-Scope -Text $cmd -Scope $scope)
    $violations += @(Assert-FileTargets -CommandArgs (($Command -join ' ') -split '\s+') -Scope $scope -Slug $slug)
    if ($violations.Count -gt 0) {
        Write-Host "BLOCKED by scope enforcement (engagement: $slug):"
        $violations | ForEach-Object { Write-Host "  - $_" }
        exit 2
    }
} elseif ([string]$config.scope_enforcement -eq 'off') {
    if ($env:KRATOS_LAB_MODE -ne '1') {
        Write-Host "REFUSED: scope_enforcement 'off' requires KRATOS_LAB_MODE=1 (lab use only)."
        exit 1
    }
    $scopeBypass = $true
    Write-Warning "scope pre-check bypassed (KRATOS_LAB_MODE=1); the network allowlist still applies."
}

$cmd = Add-RateGuard -Command $cmd -Config $config

# ------ pre-check bypasses require lab mode (validated before any early exit) ----------------------------
$egressBypass = $false
if ($env:KRATOS_EGRESS_OFFLINE -eq '1') {
    if ($env:KRATOS_LAB_MODE -ne '1') {
        Write-Host "REFUSED: KRATOS_EGRESS_OFFLINE=1 requires KRATOS_LAB_MODE=1 (lab use only)."
        exit 1
    }
    $egressBypass = $true
    Write-Warning "egress health check bypassed (KRATOS_LAB_MODE=1)."
}

if ($egressBypass -or $scopeBypass) {
    $scopeState = if ($scopeBypass) { "skipped" } else { "enforced" }
    $egressFlag = if ($egressBypass) { "true" } else { "false" }
    $ts = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    $cmdJson = ConvertTo-Json -InputObject $cmd -Compress
    Write-Ledger -Slug $slug -Json ('{"ts":"' + $ts + '","event":"bypass","scope_check":"' + $scopeState + '","egress_bypass":' + $egressFlag + ',"cmd":' + $cmdJson + '}')
}

if ($DryRun -or $env:KRATOS_DRY_RUN -eq '1') {
    Write-Host "DRY RUN - would run inside kratos-tools:"
    Write-Host "  cd /workspace && $cmd"
    exit 0
}

# ------ egress health gate (fail closed) ---------------------------------------------------------------------------------------------------------------
# Runs before every command: a dead tunnel must never fall back to the bare IP.
$egressEnforce = $true
if ($config.egress -and $null -ne $config.egress.enforce) { $egressEnforce = [bool]$config.egress.enforce }
if ($egressEnforce -and ($profile -eq 'wireguard' -or $profile -eq 'protonvpn') -and -not $egressBypass) {
    $gateRunning = $null
    try { $gateRunning = (& docker inspect -f "{{.State.Running}}" kratos-vpn-gateway 2>$null) } catch { $gateRunning = $null }
    if ($LASTEXITCODE -ne 0 -or "$gateRunning".Trim() -ne 'true') {
        Write-Host "EGRESS DOWN: kratos-vpn-gateway is not running."
        Write-Host "  start:  docker compose -f docker/compose.egress.yml up -d"
        Write-Host "  check:  .\scripts\egress-check.ps1"
        exit 3
    }
    try { $hs = (& docker exec kratos-vpn-gateway wg show wg0 latest-handshakes 2>$null) } catch { $hs = $null }
    $epoch = 0L
    if ($LASTEXITCODE -eq 0) {
        foreach ($l in (@($hs) -split "`r?`n")) {
            $p = @($l -split '\s+')
            if ($p.Count -ge 2) {
                $e = 0L
                if ([int64]::TryParse($p[-1], [ref]$e) -and $e -gt $epoch) { $epoch = $e }
            }
        }
    }
    $nowTs = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    if ($epoch -eq 0 -or ($nowTs - $epoch) -gt 300) {
        Write-Host "EGRESS UNHEALTHY: no recent WireGuard handshake."
        Write-Host "  likely causes: subscription expired, key revoked, account changed, endpoint blocked."
        Write-Host "  diagnose: .\scripts\egress-check.ps1"
        Write-Host "  lab override (NOT for client work): KRATOS_EGRESS_OFFLINE=1"
        exit 3
    }
}

try { docker exec kratos-vpn-gateway /usr/local/bin/scope-sync.sh "/config/engagement/$slug/scope.txt" 2>$null | Out-Null } catch { }
# Relative target: the link lives on the host-mounted engagement directory, so an
    # absolute /engagements/... target would dangle on the host and break enumeration.
    try { docker exec kratos-tools ln -sfn "$slug" /engagements/current 2>$null | Out-Null } catch { }
# Transport the command via base64: PowerShell 5.1 mangles embedded double quotes
# when forwarding an interpolated string to a native command, which truncates
# scripts containing quotes. Base64 makes the exec argument quote-proof.

# Traffic capture (optional): evidence, not enforcement - degrade to a warning.
$proxyEnv = ""
$captureState = "off"
if (([string]$config.traffic_capture).ToLower() -eq "true") {
    $mport = if ($env:KRATOS_TRAFFIC_PORT) { $env:KRATOS_TRAFFIC_PORT } else { "8081" }
    $flow = "/engagements/$slug/evidence/traffic/flows.mitm"
    $captureUp = $false
    try { & docker exec kratos-tools bash -lc "exec 3<>/dev/tcp/127.0.0.1/$mport" *> $null; $captureUp = ($LASTEXITCODE -eq 0) } catch { $captureUp = $false }
    $scopedOk = $false
    try { & docker exec kratos-tools bash -lc "pgrep -f 'mitmdump.*$slug' >/dev/null 2>&1" *> $null; $scopedOk = ($LASTEXITCODE -eq 0) } catch { $scopedOk = $false }
    if (-not ($captureUp -and $scopedOk)) {
        if ($captureUp -and -not $scopedOk) {
            # a capture for a different engagement is running; it would write to the wrong directory
            try { & docker exec kratos-tools bash -lc 'pkill -f mitmdump >/dev/null 2>&1 || true' | Out-Null } catch { }
        }
        try {
            & docker exec -d kratos-tools bash -lc "mkdir -p /engagements/$slug/evidence/traffic /workspace/.mitm /workspace/logs && nohup mitmdump --listen-port $mport --set confdir=/workspace/.mitm -w $flow >/workspace/logs/mitmdump.log 2>&1 &" | Out-Null
        } catch { }
        for ($i = 0; $i -lt 12; $i++) {
            try {
                & docker exec kratos-tools bash -lc "exec 3<>/dev/tcp/127.0.0.1/$mport" *> $null
                if ($LASTEXITCODE -eq 0) { $captureUp = $true; break }
            } catch { }
            Start-Sleep -Milliseconds 250
        }
    }
    if ($captureUp) {
        $ca = "/workspace/.mitm/mitmproxy-ca-cert.pem"
        $proxyEnv = "HTTP_PROXY=http://127.0.0.1:$mport HTTPS_PROXY=http://127.0.0.1:$mport http_proxy=http://127.0.0.1:$mport https_proxy=http://127.0.0.1:$mport REQUESTS_CA_BUNDLE=$ca SSL_CERT_FILE=$ca CURL_CA_BUNDLE=$ca"
        $captureState = "on"
    } else {
        Write-Warning "traffic capture requested but mitmdump is not listening - continuing without capture"
    }
}

$wrapped = "cd /workspace && $proxyEnv $cmd"
$b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($wrapped))
$startEpoch = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
docker exec kratos-tools bash -lc "echo $b64 | base64 -d | bash"
$rc = $LASTEXITCODE
$endEpoch = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()

$t = Get-Targets -Text $cmd
$targets = (@($t.UrlHosts) + @($t.Ips) | Sort-Object -Unique) -join ','
$scopeState = if ($scopeBypass) { 'skipped' } else { 'enforced' }
$egressFlag = if ($egressBypass) { 'true' } else { 'false' }

# Egress IP comes from the engagement record, not a per-command docker exec.
$egressIp = ''
$metaPath = Join-Path $Root ".pentest\engagement\$slug\metadata.json"
if (Test-Path $metaPath) {
    try {
        $meta = Get-Content $metaPath -Raw | ConvertFrom-Json
        if ($meta.egress -and $meta.egress.verified_ip) { $egressIp = [string]$meta.egress.verified_ip }
    } catch { }
}

$ts = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
$line = '{"ts":"' + $ts + '","event":"exec","cmd":' + (ConvertTo-Json -InputObject $cmd -Compress) +
        ',"class":"' + $cmdClass + '","targets":' + (ConvertTo-Json -InputObject $targets -Compress) +
        ',"scope_check":"' + $scopeState + '","egress_bypass":' + $egressFlag +
        ',"egress_ip":' + (ConvertTo-Json -InputObject $egressIp -Compress) +
        ',"traffic_capture":"' + $captureState + '"' +
        ',"blast_radius":' + (ConvertTo-Json -InputObject $blastRadius -Compress) +
        ',"rollback":' + (ConvertTo-Json -InputObject $rollback -Compress) +
        ',"exit":' + $rc + ',"duration_s":' + ($endEpoch - $startEpoch) + '}'
Write-Ledger -Slug $slug -Json $line

exit $rc
