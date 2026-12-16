#requires -Version 5.1
<#
Kratos control CLI - one command to go from zero to a working sandbox.

  .\kratos.ps1                 same as "up": setup + build (first run) + start + health check
  .\kratos.ps1 up              start everything (idempotent)
  .\kratos.ps1 down            stop the sandbox stack
  .\kratos.ps1 status          compact status: docker, images, stack, egress, plugin, playbooks
  .\kratos.ps1 doctor          full environment check
  .\kratos.ps1 build [-Profile full]   build images (core by default)
  .\kratos.ps1 install         register the OpenCode plugin + agents
  .\kratos.ps1 engagement <host-or-cidr>   scaffold an engagement
  .\kratos.ps1 shell           interactive shell inside kratos-tools
  .\kratos.ps1 pause [reason] / unpause     stop / resume target traffic (kx exit 8)
  .\kratos.ps1 oob <init|ingest|list|status>  out-of-band callback harness
  .\kratos.ps1 auth <set|list|show|env|rm>    per-engagement auth profiles
  .\kratos.ps1 plan [eng]      per-asset probe order from the asset graph + intel
  .\kratos.ps1 duplicates [eng] findings that look like the same bug on several hosts
  .\kratos.ps1 intel           intel freshness
  .\kratos.ps1 hooks           install the pre-commit secret guard
  .\kratos.ps1 logs [gateway|tools]
  .\kratos.ps1 help

Flags: -SkipBuild (never build on up), -NoInstall (skip plugin registration),
       -RequireEgress (fail if the tunnel is not healthy).
#>
param(
    [Parameter(Position = 0)][string]$Command = "up",
    [Parameter(Position = 1)][string]$Argument,
    [Parameter(Position = 2, ValueFromRemainingArguments = $true)][string[]]$Extra,
    [ValidateSet("core", "full")][string]$Profile = "core",
    [switch]$SkipBuild,
    [switch]$NoInstall,
    [switch]$RequireEgress
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Compose = Join-Path $Root "docker\compose.egress.yml"

function OK($m) { Write-Host "  ok    $m" -ForegroundColor Green }
function Info($m) { Write-Host "  ..    $m" -ForegroundColor Cyan }
function Warn($m) { Write-Host "  warn  $m" -ForegroundColor Yellow }
function Fail($m) { Write-Host "  fail  $m" -ForegroundColor Red }

# Run a sibling script in a child process: exit codes propagate cleanly and a
# child `exit 1` cannot terminate this CLI mid-flow.
function Run-Script([string]$name, [string[]]$scriptArgs = @()) {
    $script = Join-Path $PSScriptRoot $name
    $cmd = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $script) + $scriptArgs
    & powershell @cmd | Out-Host
    return $LASTEXITCODE
}

function Test-Docker {
    try { docker info --format "{{.ServerVersion}}" *> $null; return ($LASTEXITCODE -eq 0) } catch { return $false }
}

function Test-Image([string]$img) {
    try {
        $id = (& docker image inspect $img --format "{{.Id}}" 2>$null)
        return ($LASTEXITCODE -eq 0 -and $id)
    } catch { return $false }
}

function Test-Container([string]$name) {
    try {
        $r = (& docker inspect -f "{{.State.Running}}" $name 2>$null)
        return ("$r".Trim() -eq "true")
    } catch { return $false }
}

function Ensure-Docker {
    if (Test-Docker) { OK "docker daemon running"; return $true }
    $dd = "C:\Program Files\Docker\Docker\Docker Desktop.exe"
    if (Test-Path $dd) {
        Info "starting Docker Desktop..."
        Start-Process $dd
        $deadline = (Get-Date).AddMinutes(3)
        while ((Get-Date) -lt $deadline) {
            if (Test-Docker) { OK "docker daemon ready"; return $true }
            Start-Sleep -Seconds 5
        }
    }
    Fail "docker daemon not available - start Docker Desktop and retry"
    return $false
}

function Wait-Container([string]$name, [int]$timeoutSec) {
    $deadline = (Get-Date).AddSeconds($timeoutSec)
    while ((Get-Date) -lt $deadline) {
        if (Test-Container $name) { OK "$name running"; return $true }
        Start-Sleep -Seconds 2
    }
    Warn "$name not running after ${timeoutSec}s - check: docker logs $name"
    return $false
}

function Get-ConfiguredProfile {
    $cfgPath = Join-Path $Root "pentest.json"
    if (Test-Path $cfgPath) {
        try {
            $c = Get-Content $cfgPath -Raw | ConvertFrom-Json
            if ($c.image_profile -in @("core", "full")) { return [string]$c.image_profile }
        } catch { }
    }
    return "core"
}

function Set-ConfiguredProfile([string]$p) {
    $cfgPath = Join-Path $Root "pentest.json"
    if (-not (Test-Path $cfgPath)) { Copy-Item (Join-Path $Root "pentest.example.json") $cfgPath }
    try { $c = Get-Content $cfgPath -Raw | ConvertFrom-Json } catch { $c = [pscustomobject]@{} }
    $c | Add-Member -NotePropertyName image_profile -NotePropertyValue $p -Force
    [IO.File]::WriteAllText($cfgPath, ($c | ConvertTo-Json -Depth 20), (New-Object System.Text.UTF8Encoding($false)))
}

function Invoke-Up([string]$UseProfile) {
    if (-not $UseProfile) { $UseProfile = Get-ConfiguredProfile }
    $toolsImage = "kratos-tools:$UseProfile-v1"
    $env:KRATOS_TOOLS_IMAGE = $toolsImage

    Write-Host ""
    Write-Host "Kratos up ($UseProfile profile)" -ForegroundColor White
    if (-not (Ensure-Docker)) { return 1 }

    $cfg = Join-Path $Root "pentest.json"
    if (-not (Test-Path $cfg)) {
        Copy-Item (Join-Path $Root "pentest.example.json") $cfg
        OK "pentest.json created from example"
    } else { OK "pentest.json present" }

    if (-not (Test-Path (Join-Path $Root "docker\wordlists\common.txt"))) {
        Info "fetching curated wordlists..."
        $wlCode = Run-Script "fetch-wordlists.ps1"
        if ($wlCode -ne 0) { Warn "wordlists incomplete - some playbooks need /opt/wordlists/common.txt" }
    } else { OK "wordlists present" }

    $needBuild = (-not (Test-Image $toolsImage)) -or (-not (Test-Image "kratos-vpn-gateway:v1"))
    if ($needBuild) {
        if ($SkipBuild) {
            Fail "image missing: $toolsImage - run without -SkipBuild to build it: .\kratos.ps1 $UseProfile"
            return 1
        }
        Warn "images missing - building now ($UseProfile profile; first run can take 30-60+ min)"
        $buildCode = Run-Script "build-image.ps1" @("-Profile", $UseProfile)
        if ($buildCode -ne 0) { Fail "image build failed"; return 1 }
    } else { OK "images present ($toolsImage)" }

    if (-not (Test-Path (Join-Path $Root "docker\secrets\wg0.conf"))) {
        Warn "no WireGuard config - the gateway will fail CLOSED (no egress)"
        Warn "add docker\secrets\wg0.conf (see the .example) before testing"
    } else { OK "WireGuard config present" }

    Info "starting the sandbox stack..."
    docker compose -f $Compose up -d
    if ($LASTEXITCODE -ne 0) { Fail "docker compose failed"; return 1 }
    [void](Wait-Container "kratos-vpn-gateway" 60)
    [void](Wait-Container "kratos-tools" 60)

    if (-not $NoInstall) {
        Info "installing the OpenCode plugin..."
        $installCode = Run-Script "install.ps1"
        if ($installCode -ne 0) { Warn "plugin install needs a manual step (see above)" }
    }

    Write-Host ""
    Write-Host "Health check" -ForegroundColor White
    $egressCode = Run-Script "egress-check.ps1"
    $egressOk = ($egressCode -eq 0)
    if (-not $egressOk) {
        if ($RequireEgress) { Fail "egress unhealthy (required) - fix before testing"; return 1 }
        Warn "egress not healthy - testing is blocked by kx until the tunnel is up"
    }

    Write-Host ""
    if ($egressOk) {
        Write-Host "READY. Open OpenCode in any project and run /pentest-scan" -ForegroundColor Green
        Write-Host "       or scaffold directly:  .\kratos.ps1 engagement <target>" -ForegroundColor DarkGray
    } else {
        Write-Host "STARTED (fail-closed). Add docker\secrets\wg0.conf, then:" -ForegroundColor Yellow
        Write-Host "       docker compose -f docker/compose.egress.yml up -d --force-recreate" -ForegroundColor DarkGray
        Write-Host "       .\scripts\egress-check.ps1" -ForegroundColor DarkGray
    }
    return 0
}

function Invoke-Profile([string]$p) {
    Write-Host ""
    Write-Host "Kratos $p profile" -ForegroundColor White
    $code = Invoke-Up -UseProfile $p
    if ($code -ne 0) { return $code }
    Set-ConfiguredProfile $p
    OK "image_profile saved as '$p'"
    Info "switch back anytime: .\kratos.ps1 core"
    return 0
}

function Invoke-Down {
    Write-Host ""
    Write-Host "Kratos down" -ForegroundColor White
    docker compose -f $Compose down
    if ($LASTEXITCODE -eq 0) { OK "stack stopped" } else { Warn "compose down reported an error" }
    return 0
}

function Invoke-Status {
    Write-Host ""
    Write-Host "Kratos status" -ForegroundColor White
    if (Test-Docker) { OK "docker daemon running" } else { Fail "docker daemon not running" }
    $prof = Get-ConfiguredProfile
    Info "profile: $prof (expected image: kratos-tools:$prof-v1)"

    $toolImage = $null
    foreach ($cand in @("kratos-tools:core-v1", "kratos-tools:full-v1")) {
        if (Test-Image $cand) { $toolImage = $cand; break }
    }
    if ($toolImage) { OK "image $toolImage" } else { Warn "image missing: kratos-tools:core-v1 (or full-v1)" }
    if (Test-Image "kratos-vpn-gateway:v1") { OK "image kratos-vpn-gateway:v1" } else { Warn "image missing: kratos-vpn-gateway:v1" }

    foreach ($c in @("kratos-vpn-gateway", "kratos-tools")) {
        if (Test-Container $c) { OK "container $c" } else { Warn "container not running: $c" }
    }

    if (Test-Path (Join-Path $Root "docker\secrets\wg0.conf")) { OK "WireGuard config present" }
    else { Warn "no WireGuard config (fail-closed)" }

    $pbs = @(Get-ChildItem (Join-Path $Root "playbooks") -Recurse -Filter SKILL.md -ErrorAction SilentlyContinue)
    OK "playbooks: $($pbs.Count)"

    # Freshness (1.3): skills sync hashes, MCP config path/pin, playbook index, intel ages.
    $freshScript = Join-Path $Root "scripts\check-freshness.py"
    $pyCmd = Get-Command python -ErrorAction SilentlyContinue
    if ($pyCmd -and (Test-Path $freshScript)) {
        $prevEapF = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try { $freshOut = & $pyCmd.Source $freshScript 2>&1; $freshRc = $LASTEXITCODE }
        finally { $ErrorActionPreference = $prevEapF }
        foreach ($l in @($freshOut)) {
            $s = ([string]$l).Trim()
            if ($s -match '^STALE') { Warn $s }
            elseif ($s -match '^OK\s+(.+)') { OK $Matches[1] }
        }
        if ($freshRc -ne 0) { Warn "freshness: stale generated artifacts - see STALE line(s) above" }
    } else { Info "freshness: python missing" }

    $registered = $false
    foreach ($p in @((Join-Path $env:USERPROFILE ".config\opencode\opencode.json"), (Join-Path $env:USERPROFILE ".config\opencode\opencode.jsonc"), (Join-Path $Root "opencode.json"), (Join-Path $Root ".opencode\opencode.json"))) {
        if (Test-Path $p) {
            try { if ((Get-Content $p -Raw) -match [regex]::Escape("adapters/opencode")) { $registered = $true } } catch { }
        }
    }
    if ($registered) { OK "OpenCode plugin registered" } else { Warn "plugin not registered - run: .\kratos.ps1 install" }

    if (Test-Path (Join-Path $Root ".pentest\pause.json")) { Warn "PAUSED - kx refuses commands (unpause: .\kratos.ps1 unpause)" }
    $intelScript = Join-Path $PSScriptRoot "check-intel.py"
    $pyStatus = Get-PythonExe
    if ($pyStatus -and (Test-Path $intelScript)) {
        & $pyStatus $intelScript --quiet *> $null
        if ($LASTEXITCODE -eq 0) { OK "intel current" } else { Warn "intel needs refresh - run: .\kratos.ps1 intel" }
    }
    $eng = Join-Path $Root ".pentest\engagement"
    if (Test-Path $eng) {
        $slugs = @(Get-ChildItem $eng -Directory -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name)
        if ($slugs.Count -gt 0) { OK "engagements: $($slugs -join ', ')" } else { Info "no engagements yet" }
    } else { Info "no engagements yet" }
    return 0
}

function Invoke-Engagement([string]$target) {
    if (-not $target) { Fail "usage: .\kratos.ps1 engagement <host-or-cidr>"; return 1 }
    $hostPart = ($target -replace '^https?://', '' -replace '/.*$', '' -replace ':\d+$', '')
    $slug = ($hostPart.ToLower() -replace '[^a-z0-9.-]', '-') -replace '\.', '-'
    $dir = Join-Path $Root ".pentest\engagement\$slug"
    New-Item -ItemType Directory -Force -Path $dir, (Join-Path $dir "evidence"), (Join-Path $dir "logs"), (Join-Path $dir "report") | Out-Null

    $norm = if ($target -match '^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$') { "cidr:$target" }
            elseif ($target -match '^\d{1,3}(\.\d{1,3}){3}$') { "ip:$target" }
            else { "host:$hostPart" }

    $scopeFile = Join-Path $dir "scope.txt"
    if (-not (Test-Path $scopeFile)) { Set-Content $scopeFile $norm; OK "scope: $norm" }

    # Exclusions live in scope.txt (!host: / !ip: / !cidr:). Mirror them into the record so metadata
    # matches what the wrappers and the gateway actually enforce.
    $excl = @()
    if (Test-Path $scopeFile) {
        foreach ($raw in Get-Content $scopeFile) {
            $l = ($raw -replace '#.*$', '').Trim()
            if (-not $l.StartsWith('!')) { continue }
            $p = $l.Substring(1).Split(':', 2)
            if ($p.Count -eq 2 -and $p[0].Trim() -and $p[1].Trim()) {
                $excl += @{ type = $p[0].Trim().ToLower(); value = $p[1].Trim() }
            }
        }
    }

    $metaFile = Join-Path $dir "metadata.json"
    if (-not (Test-Path $metaFile)) {
        $eid = "ENG-$((Get-Date).ToString('yyyyMMdd'))-" + (-join ((48..57) + (65..90) | Get-Random -Count 4 | ForEach-Object { [char]$_ }))
        $parts = $norm.Split(':', 2)
        @{
            engagement_id = $eid
            target        = $target
            slug          = $slug
            intensity     = "balanced"
            scope         = @(@{ type = $parts[0]; value = $parts[1]; notes = "" })
            exclusions    = @($excl)
            egress        = @{ profile = "pending"; verified_ip = $null }
            created       = (Get-Date).ToString("o")
        } | ConvertTo-Json -Depth 6 | Set-Content $metaFile
        OK "metadata: $eid"
    }
    $findings = Join-Path $dir "findings.md"
    if (-not (Test-Path $findings)) { Set-Content $findings "# Findings - $target" }

    # Approve the allowlist into the guard directory. It is the copy the wrappers and the gateway
    # enforce, and it lives outside the tree the sandbox can write, so a later edit to scope.txt is
    # drift that kx refuses until an operator re-approves.
    $scopePy = Join-Path $Root "scripts\scope.py"
    if (Test-Path $scopePy) {
        Invoke-Py "scope.py" @("approve", "--engagement", $slug, "--note", "created by engagement") | Out-Null
        if ($LASTEXITCODE -eq 0) { OK "scope approved (guard: .pentest\guard\$slug\)" }
        else { Warn "scope approval failed - run .\kratos.ps1 scope approve before using kx" }
    } else { Warn "scripts\scope.py missing - kx will refuse until the scope is approved" }

    Write-Host ""
    OK "engagement ready: $slug"
    Write-Host "  dir:   $dir" -ForegroundColor DarkGray
    Write-Host "  next:  open your harness (Freebuff, OpenCode or Cline) and say: continue the engagement for $slug" -ForegroundColor DarkGray
    return 0
}

# ------------------------------------------------------------------ main

function Get-PythonExe {
    $candidates = @()
    foreach ($c in @('python', 'python3', 'py')) {
        $p = Get-Command $c -ErrorAction SilentlyContinue
        if ($p) { $candidates += $p.Source }
    }
    foreach ($g in @(
        (Join-Path $env:LOCALAPPDATA 'Programs\Python\Python*\python.exe'),
        'C:\Python3*\python.exe',
        'C:\Program Files\Python3*\python.exe'
    )) {
        $candidates += @(Get-Item $g -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    }
    foreach ($exe in $candidates) {
        try {
            $v = & $exe --version 2>&1
            if ($LASTEXITCODE -eq 0 -and "$v" -match 'Python 3') { return $exe }
        } catch { }
    }
    return $null
}

function Invoke-State {
    param([string]$Mode, [string]$Engagement)
    $py = Get-PythonExe
    if (-not $py) { Write-Host "python 3 is required for 'state', 'coverage', 'accounting' and 'resume'"; return 1 }
    $stateArgs = @((Join-Path $PSScriptRoot "kratos-state.py"), $Mode)
    if ($Engagement) { $stateArgs += @("--engagement", $Engagement) }
    & $py @stateArgs | Out-Host
    return $LASTEXITCODE
}

function Invoke-Report {
    param([string]$Engagement)
    $py = Get-PythonExe
    if (-not $py) { Write-Host "python 3 is required for 'report'"; return 1 }
    $reportArgs = @((Join-Path $PSScriptRoot "kratos-report.py"))
    if ($Engagement) { $reportArgs += @("--engagement", $Engagement) }
    & $py @reportArgs | Out-Host
    return $LASTEXITCODE
}

function Invoke-Py([string]$script, [string[]]$scriptArgs = @()) {
    $py = Get-PythonExe
    if (-not $py) { Write-Host "python 3 is required for '$script'"; return 1 }
    $path = Join-Path $PSScriptRoot $script
    if (-not (Test-Path $path)) { Write-Host "missing: $path"; return 1 }
    $clean = @($scriptArgs | Where-Object { $_ -ne $null -and $_ -ne "" })
    & $py $path @clean | Out-Host
    return $LASTEXITCODE
}

function Get-CommandArgs {
    $a = @()
    if ($Argument) { $a += $Argument }
    if ($Extra) { $a += @($Extra | Where-Object { $_ }) }
    return $a
}

function Invoke-Pause([string]$reason) {
    $dir = Join-Path $Root ".pentest"
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $obj = [ordered]@{
        paused = $true
        reason = $reason
        by     = $env:USERNAME
        ts     = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    }
    [IO.File]::WriteAllText((Join-Path $dir "pause.json"), ($obj | ConvertTo-Json -Compress),
        (New-Object System.Text.UTF8Encoding($false)))
    OK "engagement paused - kx refuses every command now (exit 8)"
    if ($reason) { Write-Host "  reason: $reason" -ForegroundColor DarkGray }
    Info "resume: .\kratos.ps1 unpause"
    return 0
}

function Invoke-Unpause {
    $path = Join-Path $Root ".pentest\pause.json"
    if (Test-Path $path) { Remove-Item $path -Force; OK "pause lifted - kx accepts commands again" }
    else { Info "not paused" }
    return 0
}

function Invoke-Hooks {
    if (-not (Test-Path (Join-Path $Root ".git"))) { Fail "not a git repository"; return 1 }
    $src = Join-Path $PSScriptRoot "git-hooks\pre-commit"
    if (-not (Test-Path $src)) { Fail "missing $src"; return 1 }
    New-Item -ItemType Directory -Force -Path (Join-Path $Root ".git\hooks") | Out-Null
    $dst = Join-Path $Root ".git\hooks\pre-commit"
    # LF only: a CRLF first line makes the shebang unrunnable.
    $text = ([IO.File]::ReadAllText($src)) -replace "`r`n", "`n"
    [IO.File]::WriteAllText($dst, $text, (New-Object System.Text.UTF8Encoding($false)))
    OK "pre-commit secret guard installed"
    Info "test it: python scripts\check-secrets.py --staged"
    return 0
}

switch ($Command.ToLower()) {
    "up"         { exit (Invoke-Up) }
    "full"       { exit (Invoke-Profile "full") }
    "core"       { exit (Invoke-Profile "core") }
    "down"       { exit (Invoke-Down) }
    "status"     { exit (Invoke-Status) }
    "doctor"     { exit (Run-Script "doctor.ps1") }
    "build"      { exit (Run-Script "build-image.ps1" @("-Profile", $Profile)) }
    "install"    { exit (Run-Script "install.ps1") }
    "engagement" { exit (Invoke-Engagement $Argument) }
    "state"      { exit (Invoke-State "build" $Argument) }
    "coverage"   { exit (Invoke-State "coverage" $Argument) }
    "accounting" { exit (Invoke-State "accounting" $Argument) }
    "resume"     { exit (Invoke-State "resume" $Argument) }
    "note"       { exit (Invoke-Py "kratos-state.py" (@("note") + @(Get-CommandArgs))) }
    "export"     { exit (Invoke-Py "kratos-state.py" (@("export") + @(Get-CommandArgs))) }
    "report"     { exit (Invoke-Report $Argument) }
    "pause"      { exit (Invoke-Pause $Argument) }
    "unpause"    { exit (Invoke-Unpause) }
    "oob"        { exit (Invoke-Py "kratos-oob.py" (Get-CommandArgs)) }
    "auth"       { exit (Invoke-Py "kratos-auth.py" (Get-CommandArgs)) }
    "plan"       { exit (Invoke-Py "kratos-plan.py" (Get-CommandArgs)) }
    "duplicates" { exit (Invoke-Py "kratos-merge.py" (Get-CommandArgs)) }
    "intel"      { exit (Invoke-Py "check-intel.py" @()) }
    "scope"      { exit (Invoke-Py "scope.py" (Get-CommandArgs)) }
    "impact"     { exit (Invoke-Py "impact.py" (Get-CommandArgs)) }
    "operator"   { exit (Invoke-Py "kratos-operator.py" (Get-CommandArgs)) }
    "guard"      { exit (Invoke-Py "guard.py" (Get-CommandArgs)) }
    "findings"   { exit (Invoke-Py "findings.py" (Get-CommandArgs)) }
    "archive"    { exit (Invoke-Py "kratos-archive.py" (@("archive") + @(Get-CommandArgs))) }
    "handover"   { exit (Invoke-Py "kratos-archive.py" (@("handover") + @(Get-CommandArgs))) }
    "hooks"      { exit (Invoke-Hooks) }
    "shell"      { docker exec -it kratos-tools bash; exit $LASTEXITCODE }
    "logs" {
        $which = if ($Argument -eq "tools") { "kratos-tools" } else { "kratos-vpn-gateway" }
        docker logs --tail 80 $which; exit $LASTEXITCODE
    }
    "help" {
        Write-Host @"
Kratos CLI

  .\kratos.ps1                     setup + build (first run) + start + health check
  .\kratos.ps1 up                  start everything (idempotent)
  .\kratos.ps1 full                build (if needed) + switch to full profile (C2/phishing tools)
  .\kratos.ps1 core                switch back to the core profile
  .\kratos.ps1 down                stop the stack
  .\kratos.ps1 status              compact status
  .\kratos.ps1 doctor              full environment check
  .\kratos.ps1 build [-Profile full]
  .\kratos.ps1 install             register the OpenCode plugin
  .\kratos.ps1 engagement <target> scaffold an engagement (host or CIDR)
  .\kratos.ps1 state [eng]         rebuild findings.json + graph.db from the ledger and logs
  .\kratos.ps1 coverage [eng]      per scope entry: linked intents, facts, findings (--write saves coverage.md)
  .\kratos.ps1 note intent|fact --asset <a> --text <t> [--rung E1] [--closes <id>] [--engagement eng]
  .\kratos.ps1 export [--format json|graphml|cypher] [--out <file>] [--engagement eng]
  .\kratos.ps1 operator ask|status|complete|cancel ...   CAPTCHA/2FA handoff (expiring, exit 10 lock)
  .\kratos.ps1 accounting [eng]    command counts, failures, bypass events
  .\kratos.ps1 resume [eng]        everything a fresh session needs to continue
  .\kratos.ps1 report [eng]        assemble the engagement report from artifacts on disk
  .\kratos.ps1 pause [reason]      stop target traffic (kx exit 8 until unpause)
  .\kratos.ps1 unpause             resume target traffic
  .\kratos.ps1 oob <init|ingest|list|status>   out-of-band callback harness
  .\kratos.ps1 auth <set|list|show|env|rm>     per-engagement auth profiles
  .\kratos.ps1 plan [eng]          per-asset probe order from the asset graph + intel
  .\kratos.ps1 archive <slug> [--encrypt]   encrypted engagement archive (operator key / age / gpg)
  .\kratos.ps1 handover <slug>     client handover bundle (report/findings/manifest)
  .\kratos.ps1 duplicates [eng]    findings that look like the same bug on several hosts
  .\kratos.ps1 intel               intel freshness
  .\kratos.ps1 hooks               install the pre-commit secret guard
  .\kratos.ps1 shell               shell inside kratos-tools
  .\kratos.ps1 logs [gateway|tools]

  C2 sessions:  python scripts/c2-session.py open --label ... | close <id> --killed --removed --verified | list
  Retest:       python scripts/kratos-retest.py list | replay --finding F-01 | record --finding F-01 --verdict reproduced|fixed|inconclusive

Flags: -SkipBuild  -NoInstall  -RequireEgress  -Profile core|full
"@
        exit 0
    }
    default {
        Fail "unknown command: $Command (try: .\kratos.ps1 help)"
        exit 1
    }
}
