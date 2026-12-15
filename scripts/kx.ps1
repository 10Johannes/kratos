#requires -Version 5.1
<#
Kratos host wrapper (kx) - the sanctioned entry point for target-touching commands.

  - validates command targets against the engagement scope (strict mode)
  - adapts flags under proxychains egress (SOCKS cannot carry raw sockets)
  - syncs the gateway scope allowlist for this engagement (best effort)
  - points /workspace at the current engagement and runs the command in the sandbox
  - refuses when the engagement's command budget (pentest.json budgets.max_commands) is spent

Usage:
  .\scripts\kx.ps1 'nmap -Pn -sV in-scope-host'
  .\scripts\kx.ps1 -DryRun 'nmap -Pn -sV in-scope-host'

Exit codes:
  1 usage/engagement error   2 target out of scope   3 egress unavailable
  4 state-changing without blast radius   5 C2 action while a session is open
  6 command budget exhausted   7 irreversible without a disposition authority
  8 paused by the operator, or outside the engagement's agreed testing window
  9 policy deny   10 operator handoff pending (CAPTCHA/2FA/operator step)

Env:
  KRATOS_ENGAGEMENT  engagement slug override (when several exist)
  KRATOS_DRY_RUN=1   validate only, do not execute
  KRATOS_INTENSITY   overrides pentest.json .intensity
  KRATOS_BLAST_RADIUS / KRATOS_ROLLBACK / KRATOS_AUTH_REF  recorded preconditions
  KRATOS_LAB_MODE=1  required for any pre-check bypass (never for client work)
  KRATOS_EGRESS_OFFLINE=1  skip the egress health check (needs KRATOS_LAB_MODE=1)
  KRATOS_AUTH=<profile>    load this engagement's stored auth headers into the sandbox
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

function Count-ExecLedger {
    param([string]$Slug)
    $p = Join-Path $Root ".pentest\engagement\$Slug\ledger.jsonl"
    if (-not (Test-Path $p)) { return 0 }
    $n = 0
    foreach ($line in [System.IO.File]::ReadLines($p)) {
        if ($line -match '"event"\s*:\s*"exec"') { $n++ }
    }
    return $n
}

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
    param([string]$Slug, [switch]$Exclusions)
    $entries = @()
    if (-not $Slug) { return $entries }
    # The approved copy, not the declaration: the engagement tree is writable from inside the sandbox.
    $f = Join-Path $Root ".pentest\guard\$Slug\scope.approved.txt"
    if (-not (Test-Path $f)) { return $entries }
    foreach ($raw in Get-Content $f) {
        $line = ($raw -replace '#.*$', '').Trim()
        if (-not $line) { continue }
        $isExclusion = $line.StartsWith('!')
        if ($isExclusion -ne [bool]$Exclusions) { continue }
        if ($isExclusion) { $line = $line.Substring(1).Trim() }
        $t, $v = $line.Split(':', 2)
        if (-not $t -or -not $v) { continue }
        $t = $t.Trim().ToLower(); $v = $v.Trim()
        # Deny wins: an exclusion this wrapper cannot evaluate would otherwise be dropped, which is
        # how every '!' line was treated before. Refuse instead of running with a stale exception.
        if ($isExclusion -and @('host', 'ip', 'cidr') -notcontains $t) {
            Write-Host "REFUSED: unreadable exclusion in scope.txt: '!${t}:${v}' (use !host:, !ip: or !cidr:)"
            exit 1
        }
        $entries += [pscustomobject]@{ Type = $t; Value = $v }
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

function Test-Excluded {
    param([string]$HostName, $Exclusions)
    # An exclusion wins over any include and over any `service:` entry. Name targets are matched by
    # `!host:` only; a `!cidr:` is evaluated against literal addresses here and, for names, at the
    # gateway allowlist where the resolution happens.
    if (-not $Exclusions) { return $false }
    $h = $HostName.ToLower()
    $isIp = $h -match '^\d{1,3}(\.\d{1,3}){3}$'
    foreach ($e in $Exclusions) {
        $v = $e.Value.ToLower()
        switch ($e.Type) {
            'host' { if ($h -eq $v -or $h.EndsWith('.' + $v)) { return $true } }
            'ip'   { if ($h -eq $v) { return $true } }
            'cidr' { if ($isIp -and (Test-Cidr -Ip $h -Cidr $v)) { return $true } }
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
    # A header value is payload, not a fetch target: `-H 'Origin: https://attacker'` is how every
    # CORS probe is written and must not be refused as an out-of-scope request. Strip header
    # arguments before extracting URLs; a real URL elsewhere in the command is still checked.
    $Text = [regex]::Replace($Text, '(?i)(?:-H|--header)(?:\s+|=)(?:"[^"]*"|''[^'']*''|\S+)', ' ')
    # Values that carry payload rather than a target: SNI/vhost/origin overrides, resolvers, wordlists
    # and output paths. A hostname inside one of these is data the tool sends, not a host it fetches.
    $Text = [regex]::Replace($Text, '(?i)(?:--sni|--sni-name|--vhost|--origin|--referer|--dns-servers|--resolver|--wordlist|-w|-o[A-Za-z]?)(?:\s+|=)(?:"[^"]*"|''[^'']*''|\S+)', ' ')
    $urlHosts = @(); $ips = @(); $domains = @()
    foreach ($m in [regex]::Matches($Text, 'https?://([^/\s"''<>]+)')) {
        $h = ($m.Groups[1].Value -replace ':\d+$', '')
        if ($h -match '[<>]') { continue }
        $urlHosts += $h
    }
    foreach ($m in [regex]::Matches($Text, '\b(\d{1,3}(?:\.\d{1,3}){3})\b')) { $ips += $m.Groups[1].Value }
    # The last label must be alphabetic: that is what separates a hostname from a command name with a
    # dot in it (`mkfs.ext4`, `python3.12`), which no DNS name can have.
    foreach ($m in [regex]::Matches($Text, '\b([A-Za-z0-9][A-Za-z0-9\-]{0,62}(?:\.[A-Za-z0-9][A-Za-z0-9\-]{0,62})*\.[A-Za-z]{2,63})\b')) {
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
    param([string]$Text, $Scope, $Exclusions)
    $t = Get-Targets -Text $Text
    $violations = @()
    foreach ($h in $t.UrlHosts) {
        if (Test-Excluded -HostName $h -Exclusions $Exclusions) { $violations += "URL host '$h' is excluded by scope.txt"; continue }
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
        if (Test-Excluded -HostName $ip -Exclusions $Exclusions) { $violations += "IP '$ip' is excluded by scope.txt"; continue }
        if ($ip -match '^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|0\.)') { continue }
        if (Test-InScope -HostName $ip -Scope $Scope) { continue }
        $violations += "IP '$ip' is out of scope"
    }
    foreach ($d in $t.Domains) {
        if ($d -match '^\d{1,3}(\.\d{1,3}){3}$') { continue }
        if (Test-Excluded -HostName $d -Exclusions $Exclusions) { $violations += "host '$d' is excluded by scope.txt"; continue }
        if (Test-InScope -HostName $d -Scope $Scope) { continue }
        if (Test-AllowedService -HostName $d -Scope $Scope) { continue }
        # A bare hostname is how every scan names its target (`nmap -Pn host`), so an unauthorised one is
        # a violation, not a warning: the gateway would block it anyway, and the wrapper must not report
        # a command as scope-clean when the scope never covered it.
        $violations += "host '$d' is not in scope (add it to scope.txt; pass payload hostnames as -H/-w/--vhost values)"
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
    $maxRate   = switch ($intensity) { "stealth" { 1 } "aggressive" { 20 } default { 5 } }
    $massMax   = switch ($intensity) { "stealth" { 0 } "aggressive" { 2000 } default { 500 } }
    $threadMax = switch ($intensity) { "stealth" { 2 } "aggressive" { 10 } default { 4 } }
    $hydraMax  = switch ($intensity) { "stealth" { 1 } "aggressive" { 8 } default { 4 } }
    $nucleiMax = switch ($intensity) { "stealth" { 1 } "aggressive" { 4 } default { 2 } }
    if ($guard -and $null -ne $guard.max_rate) { $maxRate = [int]$guard.max_rate }

    # Client-authorised impact envelope (guard, not writable by the agent). It can only raise the
    # caps to its own numbers, it expires, and it is clamped to the absolute maximum below.
    $impactProfile = ""
    $impactRef = ""
    $impactPath = Join-Path $Root (".pentest\guard\" + $Slug + "\impact.json")
    if (Test-Path $impactPath) {
        try {
            $ia = Get-Content $impactPath -Raw | ConvertFrom-Json
            $iaActive = (-not $ia.revoked_at) -and $ia.not_after -and
                        ([datetimeoffset]::Parse([string]$ia.not_after).ToUniversalTime() -ge [datetimeoffset]::UtcNow)
            if ($iaActive) {
                $impactProfile = [string]$ia.profile
                $impactRef = [string]$ia.client_authority_ref
                if ($ia.ceiling.max_rate -and [int]$ia.ceiling.max_rate -gt $maxRate) { $maxRate = [int]$ia.ceiling.max_rate }
                if ($ia.ceiling.thread_max -and [int]$ia.ceiling.thread_max -gt $threadMax) { $threadMax = [int]$ia.ceiling.thread_max }
                if ($ia.ceiling.mass_max -and [int]$ia.ceiling.mass_max -gt $massMax) { $massMax = [int]$ia.ceiling.mass_max }
                if ($ia.ceiling.hydra_max -and [int]$ia.ceiling.hydra_max -gt $hydraMax) { $hydraMax = [int]$ia.ceiling.hydra_max }
            }
        } catch { }
    }
    # 3.3 caps are data: intel/scanner-flags.json (same numbers as the switch above and kx.sh).
    $nmapT = switch ($intensity) { "stealth" { 2 } "aggressive" { 4 } default { 3 } }
    $nmapMaxRate = $maxRate
    $script:CacheTtlS = 30
    $flagsPath = Join-Path $Root "intel\scanner-flags.json"
    $flagProfile = if ($impactProfile) { $impactProfile } else { $intensity }
    if (Test-Path $flagsPath) {
        try {
            $fj = Get-Content $flagsPath -Raw | ConvertFrom-Json
            $pf = $fj.profiles.$flagProfile
            if ($pf) {
                $maxRate     = [int]$pf.max_rate
                $massMax     = [int]$pf.mass_max
                $threadMax   = [int]$pf.thread_max
                $hydraMax    = [int]$pf.hydra_max
                $nucleiMax   = [int]$pf.nuclei_max
                $nmapT       = [int]$pf.nmap_t
                $nmapMaxRate = [int]$pf.nmap_max_rate
                $script:CacheTtlS = [int]$pf.cache_ttl_s
            }
        } catch { }
    }
    # Absolute maximum compiled in: a bad grant cannot make the wrapper unbounded.
    if ($maxRate   -gt 400)   { $maxRate = 400 }
    if ($threadMax -gt 800)   { $threadMax = 800 }
    if ($massMax   -gt 50000) { $massMax = 50000 }
    if ($hydraMax  -gt 256)   { $hydraMax = 256 }
    $script:ImpactProfile = $impactProfile
    $script:ImpactRef = $impactRef

    $rx = '^\s*(?<prefix>proxychains4\s+-q\s+)?(?<tool>nmap|ffuf|feroxbuster|nuclei|masscan|hydra)\b(?<args>.*)$'
    $m = [regex]::Match($Command, $rx, [System.Text.RegularExpressions.RegexOptions]::Singleline)
    if (-not $m.Success) { return $Command }

    $prefix = $m.Groups['prefix'].Value
    $tool = $m.Groups['tool'].Value
    $a = $m.Groups['args'].Value

    switch ($tool) {
        'nmap' {
            # nmap timing is a profile lever too: clamp -T to the profile cap and bound --max-rate.
            $tCap = if ($nmapT) { $nmapT } else { switch ($intensity) { "stealth" { 2 } "aggressive" { 4 } default { 3 } } }
            if ($a -match '-T([0-5])') {
                if ([int]$Matches[1] -gt $tCap) { $a = $a -replace '-T[0-5]', ('-T' + $tCap) }
            } else { $a += " -T$tCap" }
            if ($a -match '--max-rate\s+(\d+)') {
                if ([int]$Matches[1] -gt $nmapMaxRate) { $a = $a -replace '(--max-rate\s+)\d+', ('${1}' + $nmapMaxRate) }
            } else { $a += " --max-rate $nmapMaxRate" }
        }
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
            # -t / --threads: the lever the playbooks push to 200; clamp when present, set when absent
            if ($a -match '(?<=\s)(-t|--threads)\s+(\d+)') {
                if ([int]$Matches[2] -gt $threadMax) { $a = $a -replace '((?<=\s)(?:-t|--threads)\s+)\d+', ('${1}' + $threadMax) }
            } else { $a += " -t $threadMax" }
        }
        'nuclei' {
            if ($a -match '(-rl|-rate-limit)\s+(\d+)') {
                if ([int]$Matches[2] -gt $maxRate) { $a = $a -replace '((?:-rl|-rate-limit)\s+)\d+', ('${1}' + $maxRate) }
            } else { $a += " -rl $maxRate" }
            # -c / -concurrency: previously not clamped at all
            if ($a -match '(?<=\s)(-c|-concurrency)\s+(\d+)') {
                if ([int]$Matches[2] -gt $nucleiMax) { $a = $a -replace '((?<=\s)(?:-c|-concurrency)\s+)\d+', ('${1}' + $nucleiMax) }
            } else { $a += " -c $nucleiMax" }
        }
        'masscan' {
            if ($massMax -le 0) {
                Write-Host "REFUSED: masscan is refused at stealth intensity - use nmap -sT, or raise intensity."
                exit 1
            }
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

# ------ stop conditions (operator pause, agreed testing window) ----------------------------------
# Doctrine: a client complaint is an immediate stop, and the engagement's window is a contract
# term. Both are enforced here rather than remembered, because "carry on and sort it out later"
# is exactly the failure the stop conditions exist to prevent. Either one means exit 8.
$pauseFile = Join-Path $Root ".pentest\pause.json"
if (Test-Path $pauseFile) {
    $pauseJson = ""
    try { $pauseJson = Get-Content $pauseFile -Raw } catch { $pauseJson = "" }
    if ($pauseJson -match '"paused"\s*:\s*true') {
        $reason = ""
        if ($pauseJson -match '"reason"\s*:\s*"([^"]*)"') { $reason = $Matches[1] }
        if ($reason) { Write-Host "PAUSED: the operator stopped work on this engagement - $reason" }
        else { Write-Host "PAUSED: the operator stopped work on this engagement." }
        Write-Host "  resume: .\kratos.ps1 unpause"
        exit 8
    }
}
$metaFile = Join-Path $Root ".pentest\engagement\$slug\metadata.json"
# ------ scope approval (the allowlist the agent cannot widen) --------------------------------------
# The sandbox can write the whole engagement directory, so scope.txt is a declaration, not the
# authority: an agent that appends one line there would otherwise widen both this validation and the
# gateway's nftables set. The authority is .pentest\guard\<slug>\, which is mounted read-only into the
# gateway and not mounted into kratos-tools at all. Drift is refused (exit 2).
$guardDir = Join-Path $Root ".pentest\guard\$slug"
$approvedScope = Join-Path $guardDir "scope.approved.txt"
$approvalJsonPath = Join-Path $guardDir "approval.json"
$declaredScope = Join-Path $Root ".pentest\engagement\$slug\scope.txt"
$scopeEnforcement = "strict"
$cfgPath = Join-Path $Root "pentest.json"
if (Test-Path $cfgPath) {
    $cfgRaw = ""
    try { $cfgRaw = Get-Content $cfgPath -Raw } catch { $cfgRaw = "" }
    if ($cfgRaw -match '"scope_enforcement"\s*:\s*"([^"]+)"') { $scopeEnforcement = $Matches[1] }
}
if ($scopeEnforcement -eq "strict") {
    if (-not (Test-Path $approvedScope) -or -not (Test-Path $approvalJsonPath)) {
        Write-Host "REFUSED: scope for '$slug' has no operator approval."
        Write-Host "  approve it: .\kratos.ps1 scope approve"
        Write-Host "  the approved allowlist lives outside the sandbox's reach (.pentest\guard\)"
        exit 2
    }
    $snapshot = Join-Path $guardDir "scope.declared.txt"
    $drift = $true
    if ((Test-Path $declaredScope) -and (Test-Path $snapshot)) {
        try {
            $drift = ((Get-FileHash $declaredScope -Algorithm SHA256).Hash -ne
                      (Get-FileHash $snapshot -Algorithm SHA256).Hash)
        } catch { $drift = $true }
    }
    if ($drift) {
        Write-Host "REFUSED: scope.txt changed since it was approved."
        Write-Host "  any edit needs the operator: .\kratos.ps1 scope approve --note 'why'"
        Write-Host "  current state: .\kratos.ps1 scope show"
        exit 2
    }
}

# The agreed testing window is a contract term: the approved record wins over metadata.json, so an
# agent that rewrites metadata.json cannot widen it.
if (Test-Path $approvalJsonPath) {
    $appRaw = ""
    try { $appRaw = Get-Content $approvalJsonPath -Raw } catch { $appRaw = "" }
    if ($appRaw -match '"window"\s*:\s*\{') { $metaFile = $approvalJsonPath }
}
if (Test-Path $metaFile) {
    $windowStart = $null
    $windowEnd = $null
    $meta = $null
    try { $meta = Get-Content $metaFile -Raw | ConvertFrom-Json } catch { $meta = $null }
    if ($meta -and $meta.window) {
        try {
            if ($meta.window.start) { $windowStart = [datetimeoffset]::Parse([string]$meta.window.start).ToUniversalTime() }
            if ($meta.window.end) { $windowEnd = [datetimeoffset]::Parse([string]$meta.window.end).ToUniversalTime() }
        } catch {
            Write-Host "REFUSED: metadata.json window is not a parseable ISO-8601 time."
            Write-Host "  fix window.start / window.end (e.g. 2026-12-01T09:00:00Z) or remove the window"
            exit 1
        }
        $utcNow = [datetimeoffset]::UtcNow
        if (($windowStart -and $utcNow -lt $windowStart) -or ($windowEnd -and $utcNow -gt $windowEnd)) {
            Write-Host "OUTSIDE WINDOW: the engagement's agreed testing window does not cover now."
            Write-Host "  window: $windowStart .. $windowEnd (UTC), now $($utcNow.ToString('u'))"
            Write-Host "  kx refuses traffic outside it - metadata.json changes only when the client agrees"
            exit 8
        }
    }
}

# 5.7 operator handoff: while a CAPTCHA/2FA/operator step is with the operator, acting tools stay
# out of the way (exit 10) until the operator completes the handoff or it expires.
$handoffFile = Join-Path $guardDir "handoff.json"
if (Test-Path $handoffFile) {
    $hData = $null
    try { $hData = Get-Content $handoffFile -Raw | ConvertFrom-Json } catch { $hData = $null }
    if ($hData -and $hData.handoffs) {
        $hNow = [datetimeoffset]::UtcNow
        foreach ($h in $hData.handoffs) {
            if ([string]$h.status -ne 'pending') { continue }
            $hExp = $null
            try { $hExp = [datetimeoffset]::Parse([string]$h.expires_at).ToUniversalTime() } catch { $hExp = $null }
            if ($hExp -and $hExp -gt $hNow) {
                Write-Host "OPERATOR HANDOFF PENDING: $($h.id) ($($h.reason)) for $($h.target) until $($h.expires_at) UTC"
                Write-Host "  complete: .\kratos.ps1 operator complete $($h.id) --note `"done`""
                Write-Host "  target traffic stays refused (kx exit 10) until completion or expiry"
                exit 10
            }
        }
    } elseif ($null -eq $hData) {
        $rawH = ""
        try { $rawH = Get-Content $handoffFile -Raw } catch { $rawH = "" }
        if ($rawH -match '"status"\s*:\s*"pending"') {
            Write-Host "REFUSED: handoff.json is unreadable while a handoff may be pending (fail-closed)."
            exit 10
        }
    }
}

# Command budget (a turn budget): an optional per-engagement ceiling on executed commands,
# counted from the ledger. 0 or absent means unlimited. This is not a token budget -- kx cannot
# see model usage; it bounds how many target-touching commands an engagement may spend.
$maxCommands = 0
if ($config.budgets -and $config.budgets.max_commands) { $maxCommands = [int]$config.budgets.max_commands }
# A dry run executes nothing and spends nothing, so it is not refused at the ceiling.
$isDryRun = $DryRun -or $env:KRATOS_DRY_RUN -eq '1'
if ($maxCommands -gt 0 -and -not $isDryRun) {
    $execUsed = Count-ExecLedger -Slug $slug
    if ($execUsed -ge $maxCommands) {
        Write-Host "REFUSED: command budget exhausted for '$slug' ($execUsed/$maxCommands)."
        Write-Host "  raise budgets.max_commands in pentest.json, or start a new engagement"
        exit 6
    }
}
# 3.7 task budget: KRATOS_TASK names the task; max_task_commands caps it and reserve_commands triggers
# a WRAP-UP notice. Token spend is not visible to this layer (documented as such).
$maxTask = 0; $reserveCmd = 1
if ($config.budgets) {
    if ($null -ne $config.budgets.max_task_commands) { $maxTask = [int]$config.budgets.max_task_commands }
    if ($null -ne $config.budgets.reserve_commands) { $reserveCmd = [int]$config.budgets.reserve_commands }
}
$taskName = [string]$env:KRATOS_TASK
if ($maxTask -gt 0 -and $taskName -and -not $isDryRun) {
    $ledgerPath = Join-Path $Root ".pentest\engagement\$slug\ledger.jsonl"
    $taskUsed = 0
    if (Test-Path $ledgerPath) {
        foreach ($line in Get-Content $ledgerPath -ErrorAction SilentlyContinue) {
            if ($line -match '"event":"exec"' -and $line -match ('"task":' + [regex]::Escape((ConvertTo-Json -InputObject $taskName -Compress)))) { $taskUsed++ }
        }
    }
    if ($taskUsed -ge $maxTask) {
        Write-Host "REFUSED: task budget exhausted for task '$taskName' ($taskUsed/$maxTask)."
        exit 6
    }
    if ($taskUsed -ge ($maxTask - $reserveCmd)) {
        Write-Host "WRAP-UP: task '$taskName' has $($maxTask - $taskUsed) command(s) left - wrap up now."
    }
}
if ($maxCommands -gt 0 -and -not $isDryRun) {
    if ($execUsed -ge ($maxCommands - $reserveCmd) -and $execUsed -lt $maxCommands) {
        Write-Host "WRAP-UP: engagement has $($maxCommands - $execUsed) command(s) left - wrap up now."
    }
}

# State-changing commands require a recorded precondition. Reversible actions carry a rollback
# plan; irreversible actions carry a client disposition authorization reference (policy 5.1.4 --
# no restore path exists, so the recovery evidence is the authority).
$destructiveRx = '(--dump\b|--file-write|--os-shell|--os-cmd|--sql-shell|(^|\s)rm\s+-|(^|\s)dd\s|mkfs|shred|truncate|DROP\s+TABLE|DELETE\s+FROM|UPDATE\s+\S+\s+SET|wmiexec|smbexec|atexec|psexec|evil-winrm|secretsdump|ntdsutil|vssadmin|crontab\s+-|schtasks|reg\s+add|systemctl\s+enable|(-X|--request)\s+(PUT|DELETE|PATCH))'
$irreversibleRx = '(mkfs|mke2fs|wipefs|sgdisk|blkdiscard|(^|\s)shred\s|dd\s+.*of=/dev/|format-volume|Clear-Disk|vssadmin\s+delete\s+shadows|DROP\s+DATABASE|terraform\s+destroy|Remove-ADOrganizationalUnit|--destroy)'
$blastRadius = [string]$env:KRATOS_BLAST_RADIUS
$rollback = [string]$env:KRATOS_ROLLBACK
$authRef = [string]$env:KRATOS_AUTH_REF
$requireAuthRef = $true
if ($config.destructive -and $null -ne $config.destructive.irreversible_requires_auth_ref) {
    $requireAuthRef = [bool]$config.destructive.irreversible_requires_auth_ref
}
# argv-aware classifier first (scripts/cmdclass.py); the regexes are only the fallback when python
# is missing. Same rules as kx.sh: the two wrappers must classify identically.
$script:pyExe = $null
foreach ($n in @("python", "python3", "py")) {
    $pc = Get-Command $n -ErrorAction SilentlyContinue
    if (-not $pc) { continue }
    try { $v = & $pc.Source --version 2>&1; if ($LASTEXITCODE -eq 0 -and "$v" -match "Python 3") { $script:pyExe = $pc.Source; break } } catch { }
}
function Get-CmdClass([string]$Text) {
    if ($script:pyExe) {
        $scriptPath = Join-Path $Root "scripts\cmdclass.py"
        if (Test-Path $scriptPath) {
            try {
                $out = & $script:pyExe $scriptPath $Text 2>$null
                if ($LASTEXITCODE -eq 0 -and "$out".Trim() -match '^(exploit|destructive|irreversible)$') { return "$out".Trim() }
            } catch { }
        }
    }
    if ($Text -match $irreversibleRx) { return 'irreversible' }
    elseif ($Text -match $destructiveRx) { return 'destructive' }
    return 'exploit'
}
$cmdClass = Get-CmdClass $cmd

# Engagement interception policy (guard.json, operator-owned, not writable by the agent): deny
# refuses (exit 9), allow fills the blast-radius note / auth_ref the rule records, ask requires a
# per-call blast-radius note.
$policyRule = ""
$policyDecision = ""
$policyExpires = ""
$decidedBy = "policy-default"
$guardJson = Join-Path $guardDir "guard.json"
if (Test-Path $guardJson) {
    if (-not $script:pyExe) {
        Write-Host "REFUSED: guard.json present but python is missing - policy cannot be evaluated."
        exit 1
    }
    $polOut = (& $script:pyExe (Join-Path $Root "scripts\guard.py") eval --engagement $slug --command $cmd 2>$null | Out-String).Trim()
    $parts = $polOut -split '\|', 6
    $policyDecision = if ($parts.Length -gt 0) { $parts[0] } else { "none" }
    $policyRule = if ($parts.Length -gt 1) { $parts[1] } else { "" }
    $policyClass = if ($parts.Length -gt 2) { $parts[2] } else { "" }
    $policyAuthRef = if ($parts.Length -gt 3) { $parts[3] } else { "" }
    $policyNote = if ($parts.Length -gt 4) { $parts[4] } else { "" }
    $policyExpires = if ($parts.Length -gt 5) { $parts[5] } else { "" }
    if ($policyDecision -eq "deny") {
        Write-Host "REFUSED by engagement policy (rule $policyRule): $policyNote"
        exit 9
    }
    if ($policyClass) { $cmdClass = $policyClass }
    if ($policyDecision -eq "allow") {
        $decidedBy = "rule"
        if (-not $blastRadius) { $blastRadius = "policy rule ${policyRule}: " + $(if ($policyNote) { $policyNote } else { "allowed by engagement policy" }) }
        if (-not $authRef -and $policyAuthRef) { $authRef = $policyAuthRef }
    }
    if ($policyDecision -eq "ask" -and -not $blastRadius) {
        Write-Host "REFUSED: engagement policy rule $policyRule requires an explicit per-call approval."
        Write-Host "  $policyNote"
        exit 4
    }
}
# Turbo: auto-accept destructive-but-reversible approvals only. Irreversible never auto-accepts and
# a deny rule has already exited above, so deny still outranks turbo.
if ($cmdClass -eq 'destructive' -and -not $blastRadius -and $decidedBy -ne 'rule' -and (Test-Path (Join-Path $guardDir "turbo"))) {
    $blastRadius = "turbo: auto-accepted (destructive-but-reversible)"
    $decidedBy = "turbo"
}
if ($cmdClass -ne 'exploit' -and -not $blastRadius) {
    Write-Host "REFUSED: state-changing command requires a blast-radius note."
    Write-Host "  re-run with KRATOS_BLAST_RADIUS='what changes, what it affects'"
    Write-Host "  and KRATOS_ROLLBACK='how to restore it' or KRATOS_AUTH_REF='disposition authority'"
    exit 4
}
if ($cmdClass -eq 'irreversible' -and $requireAuthRef -and -not $authRef) {
    Write-Host "REFUSED: irreversible action requires a client disposition authorization reference."
    Write-Host "  re-run with KRATOS_AUTH_REF='engagement authorization reference'"
    Write-Host "  or set destructive.irreversible_requires_auth_ref=false in pentest.json (lab only)"
    exit 7
}
# Provenance: an approval the operator typed beats the bare default; a rule/turbo decided above wins.
if ($decidedBy -eq 'policy-default' -and ($blastRadius -or $authRef)) { $decidedBy = 'operator' }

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
    param([string[]]$CommandArgs, $Scope, [string]$Slug, $Exclusions)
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
            if (Test-Excluded -HostName $t -Exclusions $Exclusions) { return @("target '$t' from file '$f' is excluded by scope.txt") }
            if (Test-InScope -HostName $t -Scope $Scope) { continue }
            if ($t -match '^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|0\.)') { continue }
            if (Test-AllowedService -HostName $t -Scope $Scope) { continue }
            return @("target '$t' from file '$f' is out of scope")
        }
    }
    return @()
}

$scopeBypass = $false
# Target gate (0.7): the wrapper's declared-target pre-check, on by default. Flipping it off is an
# operator action recorded in the ledger; the nftables allowlist still governs routing.
$targetGateOn = -not (Test-Path (Join-Path $guardDir "target_gate_off"))
if ([string]$config.scope_enforcement -eq 'strict' -and $targetGateOn) {
    $scope = @(Get-Scope -Slug $slug)
    $exclusions = @(Get-Scope -Slug $slug -Exclusions)
    if ($scope.Count -eq 0) {
        Write-Host "REFUSED: the approved scope is missing or empty for engagement '$slug'."
        Write-Host "  approve .pentest\engagement\$slug\scope.txt: .\kratos.ps1 scope approve"
        exit 2
    }
    $violations = @(Assert-Scope -Text $cmd -Scope $scope -Exclusions $exclusions)
    $violations += @(Assert-FileTargets -CommandArgs (($Command -join ' ') -split '\s+') -Scope $scope -Slug $slug -Exclusions $exclusions)
    if ($violations.Count -gt 0) {
        Write-Host "BLOCKED by scope enforcement (engagement: $slug):"
        $violations | ForEach-Object { Write-Host "  - $_" }
        exit 2
    }
} elseif ([string]$config.scope_enforcement -eq 'strict' -and -not $targetGateOn) {
    $scopeBypass = $true
    Write-Warning "target gate flipped off - declared-target pre-check skipped; the network allowlist still applies."
} elseif ([string]$config.scope_enforcement -eq 'off') {
    if ($env:KRATOS_LAB_MODE -ne '1') {
        Write-Host "REFUSED: scope_enforcement 'off' requires KRATOS_LAB_MODE=1 (lab use only)."
        exit 1
    }
    $scopeBypass = $true
    Write-Warning "scope pre-check bypassed (KRATOS_LAB_MODE=1); the network allowlist still applies."
}

$cmd = Add-RateGuard -Command $cmd -Config $config

# ------ auth profile (KRATOS_AUTH) ---------------------------------------------------------------
# Headers are written to a 600 env file inside the engagement and sourced by the sandbox shell, so
# no cookie or token appears on a command line, in the ledger, or in this process's arguments.
$authProfile = [string]$env:KRATOS_AUTH
$authEnvRel = ""
if ($authProfile) {
    $pyAuth = $null
    foreach ($c in @('python', 'python3', 'py')) {
        $found = Get-Command $c -ErrorAction SilentlyContinue
        if ($found) {
            try {
                $v = & $found.Source --version 2>&1
                if ($LASTEXITCODE -eq 0 -and "$v" -match 'Python 3') { $pyAuth = $found.Source; break }
            } catch { }
        }
    }
    if (-not $pyAuth) {
        Write-Host "REFUSED: KRATOS_AUTH=$authProfile needs python 3 to load the profile."
        exit 1
    }
    $authEnvRel = (& $pyAuth (Join-Path $Root "scripts\kratos-auth.py") env $authProfile --quiet 2>$null | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or -not $authEnvRel) {
        Write-Host "REFUSED: auth profile '$authProfile' could not be loaded."
        Write-Host "  create it: python scripts\kratos-auth.py set $authProfile --cookie '<value>'"
        exit 1
    }
    Write-Host "auth: profile '$authProfile' loaded inside the sandbox (headers as `$KRATOS_H_* variables)"
}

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

try {
    docker exec kratos-vpn-gateway /usr/local/bin/scope-sync.sh "/guard/$slug/scope.approved.txt" 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-Warning "gateway scope sync failed - the nftables allowlist (exclusions included) may be stale" }
} catch { Write-Warning "gateway scope sync failed - the nftables allowlist (exclusions included) may be stale" }
# /workspace is container-local; pointing it straight at the engagement keeps the shared host
# mount clean (a symlink there is a reparse point Windows cannot follow).
try { docker exec kratos-tools ln -sfn "/engagements/$slug" /workspace 2>$null | Out-Null } catch { }
# Transport the command via base64: PowerShell 5.1 mangles embedded double quotes
# when forwarding an interpolated string to a native command, which truncates
# scripts containing quotes. Base64 makes the exec argument quote-proof.
if ($authEnvRel) { $wrapped = ". /engagements/$slug/$authEnvRel && cd /workspace && $cmd" }
else { $wrapped = "cd /workspace && $cmd" }
$b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($wrapped))
# per-host governor (token bucket + in-flight + jitter + backoff, state in the guard store)
$paceHost = ''
if ($script:pyExe) {
    $pt = Get-Targets -Text $cmd
    $paceHost = (@($pt.UrlHosts) + @($pt.Ips) | Select-Object -First 1)
}
$paceProfile = if ($script:ImpactProfile) { $script:ImpactProfile } else {
    $it = if ($env:KRATOS_INTENSITY) { $env:KRATOS_INTENSITY } else { [string]$config.intensity }
    if ($it) { $it } else { 'balanced' }
}
# 3.6 identical-GET cache: curl/wget with no state-changing flag, keyed by the exact command, TTL by
# profile (60/30/10 s). A fresh hit skips the network and the pacing slot; duplicates_avoided++.
$cacheTtl = if ($script:CacheTtlS) { [int]$script:CacheTtlS } else { 30 }
$paceCachable = $false
$cacheHit = $false
$cacheFile = ''
if ($paceHost -and ($cmd -match '^(curl|wget)\s') -and
    ($cmd -notmatch '(^|\s)(-X|--request|-d|--data|--data-[a-z-]+|-F|--form|-T|--upload-file|--post-data|--post-file)(\s|=|$)')) {
    $paceCachable = $true
}
if ($paceCachable) {
    $sha2 = [System.Security.Cryptography.SHA256]::Create()
    $ckey = ([BitConverter]::ToString($sha2.ComputeHash([Text.Encoding]::UTF8.GetBytes($cmd))) -replace '-', '').ToLower().Substring(0, 24)
    $cacheDir = Join-Path $guardDir "cache"
    $cacheFile = Join-Path $cacheDir $ckey
    if (Test-Path $cacheFile) {
        $age = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - [DateTimeOffset]::new((Get-Item $cacheFile).LastWriteTimeUtc).ToUnixTimeSeconds()
        if ($age -ge 0 -and $age -le $cacheTtl) { $cacheHit = $true }
    }
}
$paceAcquired = $false
if ($paceHost -and $script:pyExe -and (-not $cacheHit)) {
    $paceScript = Join-Path $Root "scripts\kratos-pace.py"
    if (Test-Path $paceScript) {
        # pace writes progress to stderr; with ErrorActionPreference=Stop PowerShell 5.1 would turn
        # that into a terminating NativeCommandError, so run it under Continue and read the code.
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            & $script:pyExe $paceScript wait --engagement $slug --host $paceHost --profile $paceProfile 2>&1 | Out-Null
            $paceCode = $LASTEXITCODE
        } finally { $ErrorActionPreference = $prevEap }
        if ($paceCode -ne 0) {
            Write-Host "REFUSED: per-host pacing timeout for '$paceHost' (busy or backed off)."
            exit 1
        }
        $paceAcquired = $true
    }
}
if ($cacheHit -and $script:pyExe) {
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $script:pyExe (Join-Path $Root "scripts\kratos-pace.py") dupe --engagement $slug --host $paceHost --profile $paceProfile 2>&1 | Out-Null
    } finally { $ErrorActionPreference = $prevEap }
}
# Untrusted-output boundary (0.5): frame command output with a per-call nonce so target-controlled
# text cannot forge the boundary. KRATOS_RAW=1 opts out; the opt-out is recorded in the ledger.
$framed = $true
$nonce = ""
if ($env:KRATOS_RAW -eq "1") { $framed = $false }
else {
    $seed = "$([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds())-$PID-$([guid]::NewGuid().ToString('N'))"
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $nonce = ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($seed))) -replace '-', '').ToLower().Substring(0, 16)
    [Console]::Out.WriteLine("<<UNTRUSTED nonce=$nonce>>")
}
$startEpoch = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
if ($cacheHit) {
    [Console]::Out.Write([IO.File]::ReadAllText($cacheFile))
    $rc = 0
} elseif ($paceCachable -and $cacheFile) {
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $outText = (& docker exec kratos-tools bash -lc "echo $b64 | base64 -d | bash" 2>&1 | Out-String)
        $rc = $LASTEXITCODE
    } finally { $ErrorActionPreference = $prevEap }
    [Console]::Out.Write($outText)
    if ($rc -eq 0) {
        try {
            New-Item -ItemType Directory -Force -Path (Split-Path $cacheFile) | Out-Null
            [IO.File]::WriteAllText($cacheFile, $outText)
        } catch { }
    }
} else {
    docker exec kratos-tools bash -lc "echo $b64 | base64 -d | bash"
    $rc = $LASTEXITCODE
}
if ($framed) { [Console]::Out.WriteLine(""); [Console]::Out.WriteLine("<<END nonce=$nonce>>") }
$endEpoch = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
if ($paceAcquired -and $script:pyExe) {
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $script:pyExe (Join-Path $Root "scripts\kratos-pace.py") release --engagement $slug --host $paceHost 2>&1 | Out-Null
    } finally { $ErrorActionPreference = $prevEap }
}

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
        ',"auth":' + (ConvertTo-Json -InputObject $authProfile -Compress) +
        ',"blast_radius":' + (ConvertTo-Json -InputObject $blastRadius -Compress) +
        ',"rollback":' + (ConvertTo-Json -InputObject $rollback -Compress) +
        ',"auth_ref":' + (ConvertTo-Json -InputObject $authRef -Compress) +
        ',"impact":"' + $script:ImpactProfile + '"' +
        ',"impact_ref":' + (ConvertTo-Json -InputObject ([string]$script:ImpactRef) -Compress) +
        ',"task":' + (ConvertTo-Json -InputObject ([string]$env:KRATOS_TASK) -Compress) +
        ',"decided_by":' + (ConvertTo-Json -InputObject ([string]$decidedBy) -Compress) +
        ',"policy_rule":' + (ConvertTo-Json -InputObject ([string]$policyRule) -Compress) +
        ',"policy_expires":' + (ConvertTo-Json -InputObject ([string]$policyExpires) -Compress) +
        ',"framed":' + $(if ($framed) { 'true' } else { 'false' }) +
        ',"exit":' + $rc + ',"duration_s":' + ($endEpoch - $startEpoch) + '}'
Write-Ledger -Slug $slug -Json $line

exit $rc
