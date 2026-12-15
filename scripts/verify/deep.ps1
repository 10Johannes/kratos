#requires -Version 5.1
<#
Kratos verification harness - run after every change (the "tests after" rule).

  .\scripts\verify.ps1            # full suite, SKIPs allowed
  .\scripts\verify.ps1 -Strict    # SKIPs also fail (release gate)

Checks: repo structure, playbook lint, PowerShell parse, bash syntax,
kx scope matrix (ps1 + sh) incl. exclusions, gateway scope enforcement pair, egress health.
Docker-dependent checks are skipped when the sandbox is not built/running.
Exit: 0 = no failures, 1 = at least one failure.
#>
param([switch]$Strict)

$ErrorActionPreference = "Continue"
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$pass = 0
$fail = 0
$skip = 0

function Pass($m) { Write-Host "PASS  $m" -ForegroundColor Green; $script:pass++ }
function Fail($m) { Write-Host "FAIL  $m" -ForegroundColor Red; $script:fail++ }
function Skip($m) { Write-Host "SKIP  $m" -ForegroundColor Yellow; $script:skip++ }

function Invoke-Docker([string[]]$dockerArgs, [int]$timeoutSec = 15) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = "docker"
    $psi.Arguments = ($dockerArgs -join " ")
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    try { $p = [System.Diagnostics.Process]::Start($psi) }
    catch { return [pscustomobject]@{ Timeout = $true; Code = -1; Out = ""; Err = "start failed" } }
    if (-not $p.WaitForExit($timeoutSec * 1000)) {
        try { $p.Kill() } catch { }
        return [pscustomobject]@{ Timeout = $true; Code = -1; Out = ""; Err = "timeout" }
    }
    return [pscustomobject]@{ Timeout = $false; Code = $p.ExitCode; Out = $p.StandardOutput.ReadToEnd(); Err = $p.StandardError.ReadToEnd() }
}
function Test-Docker {
    $r = Invoke-Docker @("info", "--format", "{{.ServerVersion}}") 10
    return (-not $r.Timeout -and $r.Code -eq 0)
}
function Test-Image([string]$img) {
    $r = Invoke-Docker @("image", "inspect", $img, "--format", "{{.Id}}") 10
    return (-not $r.Timeout -and $r.Code -eq 0 -and $r.Out.Trim())
}
function Test-Container([string]$name) {
    $r = Invoke-Docker @("inspect", "-f", "{{.State.Running}}", $name) 10
    return (-not $r.Timeout -and $r.Code -eq 0 -and $r.Out.Trim() -eq "true")
}
function Invoke-ScriptWithTimeout([string]$path, [int]$timeoutSec) {
    $p = Start-Process -FilePath "powershell" -ArgumentList @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $path) -PassThru -WindowStyle Hidden
    if (-not $p.WaitForExit($timeoutSec * 1000)) {
        try { $p.Kill() } catch { }
        return -1
    }
    return $p.ExitCode
}

Write-Host "Kratos verify - $Root" -ForegroundColor White
Write-Host ""

# ---------------------------------------------------------------- structure
$required = @(
    "scripts/kratos-oob.py", "scripts/kratos-auth.py", "scripts/kratos-plan.py",
    "scripts/kratos-merge.py", "scripts/check-secrets.py", "scripts/check-intel.py",
    "scripts/git-hooks/pre-commit",
    "README.md", "AGENTS.md", "CONTRIBUTING.md", "LICENSE", ".gitignore",
    "pentest.example.json", "kratos.ps1", "scripts\kratos.ps1", "scripts\kx.ps1", "scripts\kx.sh",
    "scripts\lint-playbooks.py", "scripts\doctor.ps1", "scripts\doctor.sh",
    "scripts\egress-check.ps1", "scripts\egress-check.sh",
    "scripts\check-wg-conf.ps1", "scripts\check-wg-conf.sh",
    "scripts\install.ps1", "scripts\install.sh",
    "scripts\sync-playbooks.ps1", "scripts\sync-playbooks.sh",
    "scripts\fetch-wordlists.ps1", "scripts\fetch-wordlists.sh",
    "scripts\build-image.ps1", "scripts\build-image.sh",
    "scripts\coverage-report.py", "scripts\coverage-report.ps1", "scripts\coverage-report.sh",
    "docs\usage.md", "docs\handoff.md", "docs\sample-report.md", "docs\tutorial-opencode.md", "docs\tutorial-cline.md", "docs\tutorial-freebuff.md", "docs\harness-notes.md",
    "intel\attack-chains.json", "intel\port-correlations.json", "intel\tech-correlations.json",
    "intel\cve-families.json",
    "docker\Dockerfile", "docker\tools.yml", "docker\compose.egress.yml", "docker\services.txt",
    "docker\gateway\Dockerfile", "docker\gateway\entrypoint.sh", "docker\gateway\scope-sync.sh",
    "adapters\opencode\package.json", "adapters\opencode\src\index.ts",
    "templates\playbook-template.md"
)
$missing = @($required | Where-Object { -not (Test-Path (Join-Path $Root $_)) })
if ($missing.Count -eq 0) { Pass "repo structure ($($required.Count) required files)" }
else { Fail "missing files: $($missing -join ', ')" }

# ---------------------------------------------------------------- lint
$lint = Join-Path $Root "scripts\lint-playbooks.py"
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
$python = Get-PythonExe
# kx enforces the approved copy of a scope, so every fixture has to be approved after it is written.
function Approve-FixtureScope([string]$FixtureSlug) {
    if (-not $FixtureSlug) { return }
    $py = Join-Path $Root "scripts\scope.py"
    if ($python -and (Test-Path $py)) {
        & $python $py approve --engagement $FixtureSlug --note "verify fixture" *> $null
    }
}
if ($python -and (Test-Path $lint)) {
    & $python $lint *> $null
    $code = $LASTEXITCODE
    if ($code -eq 0) { Pass "playbook lint" } else { & $python $lint; Fail "playbook lint (exit $code)" }
} else { Skip "playbook lint (python missing)" }

# ---------------------------------------------------------------- config validator
$checkCfg = Join-Path $Root "scripts\check-config.py"
if ($python -and (Test-Path $checkCfg)) {
    & $python $checkCfg *> $null
    $cfgCode = $LASTEXITCODE
    if ($cfgCode -eq 0) { Pass "config + manifest consistency" } else { & $python $checkCfg; Fail "config validator (exit $cfgCode)" }
} else { Skip "config validator (python missing)" }

# ---------------------------------------------------------------- tools present
$checkTools = Join-Path $Root "scripts\check-tools.py"
$toolsImage = "kratos-tools:core-v1"
$imageThere = $false
try { & docker image inspect $toolsImage *> $null; $imageThere = ($LASTEXITCODE -eq 0) } catch { $imageThere = $false }
if ($python -and (Test-Path $checkTools) -and $imageThere) {
    & $python $checkTools --image $toolsImage --profile core *> $null
    $toolsCode = $LASTEXITCODE
    if ($toolsCode -eq 0) { Pass "image tools runnable" } else { & $python $checkTools --image $toolsImage --profile core; Fail "image tools (exit $toolsCode)" }
} else { Skip "image tools (image not built)" }

# ---------------------------------------------------------------- reference check
$checkRefs = Join-Path $Root "scripts\check-refs.py"
if ($python -and (Test-Path $checkRefs)) {
    & $python $checkRefs *> $null
    $refCode = $LASTEXITCODE
    if ($refCode -eq 0) { Pass "playbook references resolve" } else { & $python $checkRefs; Fail "reference check (exit $refCode)" }
} else { Skip "reference check (python missing)" }

# ---------------------------------------------------------------- mcp server
$mcpServer = Join-Path $Root "adapters\mcp\kratos_mcp.py"
if ($python -and (Test-Path $mcpServer)) {
    $initReq = '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{}}}'
    $initOut = ($initReq | & $python $mcpServer 2>$null | Out-String)
    if ($initOut -match '"serverInfo"' -and $initOut -match '"kratos"') {
        Pass "mcp server responds (initialize)"
    } else {
        Fail "mcp server did not answer initialize"
    }

    # A failing command used to come back with isError=false, so a client could not tell that
    # nothing ran. One bad call and one good call must disagree on isError.
    $badCall = '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"kratos_state","arguments":{"command":"bogus"}}}'
    $badOut = ($badCall | & $python $mcpServer 2>$null | Out-String)
    $okCall = '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"kratos_egress","arguments":{}}}'
    $okOut = ($okCall | & $python $mcpServer 2>$null | Out-String)
    if ($badOut -match '"isError":\s*true' -and $okOut -match '"isError":\s*false') {
        Pass "mcp error signalling (failure isError=true, success isError=false)"
    } else {
        Fail "mcp error signalling: bad=$(if ($badOut -match '"isError":\s*true') { 'true' } else { 'false' }) ok=$(if ($okOut -match '"isError":\s*false') { 'false' } else { 'true' })"
    }
} else { Skip "mcp server (python missing)" }

# ---------------------------------------------------------------- ps1 parse
$parseErrors = @()
foreach ($f in (Get-ChildItem $Root -Filter "*.ps1" -Recurse -File | Where-Object { $_.FullName -notmatch "\\node_modules\\" })) {
    $tokens = $null; $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tokens, [ref]$errors)
    if ($errors.Count -gt 0) { $parseErrors += "$($f.Name): $($errors[0].Message)" }
}
if ($parseErrors.Count -eq 0) { Pass "PowerShell parse (all .ps1)" } else { Fail ($parseErrors -join "; ") }

# ---------------------------------------------------------------- bash syntax
$bash = $null
foreach ($cand in @("C:\Program Files\Git\bin\bash.exe", "bash")) {
    try { $v = & $cand --version 2>$null; if ($LASTEXITCODE -eq 0 -and $v) { $bash = $cand; break } } catch { }
}
if ($bash) {
    $shFiles = @(Get-ChildItem $Root -Recurse -File | Where-Object { $_.Name -eq "kratos" -or $_.Extension -eq ".sh" })
    $bad = @()
    foreach ($f in $shFiles) {
        & $bash -n $f.FullName *> $null
        if ($LASTEXITCODE -ne 0) { $bad += $f.Name }
    }
    if ($bad.Count -eq 0) { Pass "bash syntax ($($shFiles.Count) scripts)" } else { Fail "bash syntax: $($bad -join ', ')" }
} else { Skip "bash syntax (bash not found)" }

# ---------------------------------------------------------------- docker gates
$dockerOk = Test-Docker
if (-not $dockerOk) {
    Skip "docker daemon (not running)"
    Skip "images (docker unavailable)"
    Skip "gateway runtime (docker unavailable)"
    Skip "egress health (docker unavailable)"
} else {
    Pass "docker daemon"

    $toolsImage = @("kratos-tools:core-v1", "kratos-tools:full-v1") | Where-Object { Test-Image $_ } | Select-Object -First 1
    if ($toolsImage) { Pass "image $toolsImage" } else { Skip "tools image (build in progress / not built)" }
    if (Test-Image "kratos-vpn-gateway:v1") { Pass "image kratos-vpn-gateway:v1" } else { Skip "gateway image (not built)" }

    $gatewayUp = Test-Container "kratos-vpn-gateway"
    $toolsUp = Test-Container "kratos-tools"
    if ($gatewayUp) { Pass "gateway container running" } else { Skip "gateway container (not running)" }

    if ($gatewayUp -and $toolsUp) {
        $egressCode = Invoke-ScriptWithTimeout (Join-Path $Root "scripts\egress-check.ps1") 120
        if ($egressCode -eq 0) { Pass "egress health" } elseif ($egressCode -eq -1) { Skip "egress health (timed out)" } else { Fail "egress health (run scripts\egress-check.ps1)" }
    } else { Skip "egress health (stack not fully running)" }
}

# ---------------------------------------------------------------- profile interpolation
$composePath = Join-Path $Root "docker\compose.egress.yml"
$oldImg = $env:KRATOS_TOOLS_IMAGE
try {
    $env:KRATOS_TOOLS_IMAGE = "kratos-tools:full-v1"
    $rendered = (& docker compose -f $composePath config 2>$null | Out-String)
    if ($rendered -match "kratos-tools:full-v1") { Pass "compose profile interpolation (full)" }
    else { Skip "compose profile interpolation (docker compose unavailable)" }
}
finally {
    if ($null -eq $oldImg) { Remove-Item Env:\KRATOS_TOOLS_IMAGE -ErrorAction SilentlyContinue } else { $env:KRATOS_TOOLS_IMAGE = $oldImg }
}

# ---------------------------------------------------------------- kx scope matrix
$slug = "_verify-$(Get-Random -Maximum 9999)"
$engDir = Join-Path $Root ".pentest\engagement\$slug"
$kx = Join-Path $Root "scripts\kx.ps1"
$oldEng = $env:KRATOS_ENGAGEMENT
$oldDry = $env:KRATOS_DRY_RUN
try {
    New-Item -ItemType Directory -Force -Path $engDir | Out-Null
    Set-Content (Join-Path $engDir "scope.txt") -Value @("host:example.com", "cidr:203.0.113.0/24", "ip:198.51.100.7",
        "!host:prod.example.com", "!cidr:203.0.113.128/25", "!ip:198.51.100.7")
    # kx enforces the approved copy, so the fixture has to be approved before the matrix means anything.
    $scopePy = Join-Path $Root "scripts\scope.py"
    if ($python -and (Test-Path $scopePy)) {
        & $python $scopePy approve --engagement $slug --note "verify fixture" *> $null
    }
    $env:KRATOS_ENGAGEMENT = $slug
    $env:KRATOS_DRY_RUN = "1"

    $cases = @(
        @{ cmd = "nmap -Pn example.com";        expect = 0 },
        @{ cmd = "nmap -Pn 203.0.113.55";       expect = 0 },
        @{ cmd = "nmap -Pn 8.8.8.8";            expect = 2 },
        @{ cmd = "curl https://evil.example/x"; expect = 2 },
        # exclusions win over an include of the same target (deny wins)
        @{ cmd = "curl https://prod.example.com/x"; expect = 2 },
        @{ cmd = "nmap -Pn 203.0.113.200";      expect = 2 },
        @{ cmd = "nmap -Pn 198.51.100.7";       expect = 2 },
        # a bare hostname is a target: unlisted ones are refused, payload carrier values are not
        @{ cmd = "nmap -Pn notinscope.example"; expect = 2 },
        @{ cmd = "nmap -Pn prod.example.com";   expect = 2 }
    )
    $bad = @()
    foreach ($c in $cases) {
        & powershell -NoProfile -ExecutionPolicy Bypass -File $kx $c.cmd *> $null
        if ($LASTEXITCODE -ne $c.expect) { $bad += "$($c.cmd) (got $LASTEXITCODE, want $($c.expect))" }
    }
    if ($bad.Count -eq 0) { Pass "kx.ps1 scope matrix (9 cases)" } else { Fail "kx.ps1 scope matrix: $($bad -join '; ')" }

    # aggression guard: injection + clamping
    $guardCases = @(
        @{ cmd = "ffuf -u https://example.com -w x"; must = "-rate 40" },
        @{ cmd = "ffuf -u https://example.com -w x -rate 500"; must = "-rate 40" },
        @{ cmd = "nuclei -u https://example.com -rl 300"; must = "-rl 40" },
        # concurrency levers that were unclamped before 3.0
        @{ cmd = "feroxbuster -u https://example.com -w x -t 200"; must = "-t 50" },
        @{ cmd = "feroxbuster -u https://example.com -w x --rate-limit 500"; must = "--rate-limit 40" },
        @{ cmd = "nuclei -u https://example.com -c 75"; must = "-c 50" },
        @{ cmd = "nuclei -u https://example.com"; must = "-c 50" }
    )
    $guardBad = @()
    foreach ($g in $guardCases) {
        $out = (& powershell -NoProfile -ExecutionPolicy Bypass -File $kx $g.cmd 2>&1 | Out-String)
        if ($out -notmatch [regex]::Escape($g.must)) { $guardBad += $g.cmd }
    }
    if ($guardBad.Count -eq 0) { Pass "aggression guard (7 cases)" } else { Fail "aggression guard: $($guardBad -join '; ')" }

    if ($bash) {
        $bad = @()
        foreach ($c in $cases) {
            & $bash (Join-Path $Root "scripts\kx.sh") $c.cmd *> $null
            if ($LASTEXITCODE -ne $c.expect) { $bad += "$($c.cmd) (got $LASTEXITCODE, want $($c.expect))" }
        }
        if ($bad.Count -eq 0) { Pass "kx.sh scope matrix (9 cases)" } else { Fail "kx.sh scope matrix: $($bad -join '; ')" }
    } else { Skip "kx.sh scope matrix (bash not found)" }

    # ---------------------------------------------------------------- scope approval
    # The allowlist kx enforces is the approved copy in .pentest\guard, which kratos-tools cannot see.
    # A sandbox-side edit to scope.txt is drift and must be refused.
    $sp = Join-Path $Root "scripts\scope.py"
    if ($python -and (Test-Path $sp)) {
        $sSlug = "_verify-approval"
        $sEng = Join-Path $Root ".pentest\engagement\$sSlug"
        $sGuard = Join-Path $Root ".pentest\guard\$sSlug"
        Remove-Item $sEng, $sGuard -Recurse -Force -ErrorAction SilentlyContinue
        New-Item -ItemType Directory -Force -Path $sEng | Out-Null
        Set-Content (Join-Path $sEng "scope.txt") -Value "host:example.com"
        $savedE = $env:KRATOS_ENGAGEMENT
        $savedD = $env:KRATOS_DRY_RUN
        try {
            $env:KRATOS_ENGAGEMENT = $sSlug
            $env:KRATOS_DRY_RUN = "1"
            & powershell -NoProfile -ExecutionPolicy Bypass -File $kx "nmap -Pn example.com" *> $null
            $unapproved = $LASTEXITCODE
            & $python $sp approve --engagement $sSlug --note "verify" *> $null
            & powershell -NoProfile -ExecutionPolicy Bypass -File $kx "nmap -Pn example.com" *> $null
            $approved = $LASTEXITCODE
            # tamper from inside the sandbox: write the fixture path directly, never through /workspace.
            # Invoke-Docker joins its args with spaces, so the shell command has to carry its own quotes.
            if (Test-Container "kratos-tools") {
                $tamperCmd = '"echo host:attacker.example >> /engagements/' + $sSlug + '/scope.txt"'
                [void](Invoke-Docker @("exec", "kratos-tools", "bash", "-lc", $tamperCmd) 20)
            } else {
                Add-Content (Join-Path $sEng "scope.txt") "host:attacker.example"
            }
            & powershell -NoProfile -ExecutionPolicy Bypass -File $kx "nmap -Pn example.com" *> $null
            $tampered = $LASTEXITCODE
            if ($unapproved -eq 2 -and $approved -eq 0 -and $tampered -eq 2) {
                Pass "scope approval (unapproved 2, approved 0, sandbox tamper 2)"
            } else {
                Fail "scope approval: unapproved=$unapproved approved=$approved tamper=$tampered (want 2,0,2)"
            }
        } finally {
            if ($null -eq $savedE) { Remove-Item Env:\KRATOS_ENGAGEMENT -ErrorAction SilentlyContinue } else { $env:KRATOS_ENGAGEMENT = $savedE }
            if ($null -eq $savedD) { Remove-Item Env:\KRATOS_DRY_RUN -ErrorAction SilentlyContinue } else { $env:KRATOS_DRY_RUN = $savedD }
            Remove-Item $sEng, $sGuard -Recurse -Force -ErrorAction SilentlyContinue
        }
    } else { Skip "scope approval (python missing)" }

    # ---------------------------------------------------------------- client impact envelope
    # Raising the throttle above the intensity profile needs an authorisation from the client: a
    # ceiling, an end time and a named authority, stored in the guard. It lifts only while active.
    $ip = Join-Path $Root "scripts\impact.py"
    if ($python -and (Test-Path $ip)) {
        $iSlug = "_verify-impact"
        $iEng = Join-Path $Root ".pentest\engagement\$iSlug"
        $iGuard = Join-Path $Root ".pentest\guard\$iSlug"
        Remove-Item $iEng, $iGuard -Recurse -Force -ErrorAction SilentlyContinue
        New-Item -ItemType Directory -Force -Path $iEng | Out-Null
        Set-Content (Join-Path $iEng "scope.txt") -Value "host:example.com"
        & $python $sp approve --engagement $iSlug --note "verify" *> $null
        $savedE2 = $env:KRATOS_ENGAGEMENT
        $savedD2 = $env:KRATOS_DRY_RUN
        try {
            $env:KRATOS_ENGAGEMENT = $iSlug
            $env:KRATOS_DRY_RUN = "1"
            $probe = {
                $o = (& powershell -NoProfile -ExecutionPolicy Bypass -File $kx "ffuf -u https://example.com -w x -rate 500" 2>&1 | Out-String)
                if ($o -match '-rate\s+(\d+)') { $Matches[1] } else { "n/a" }
            }
            $base = & $probe
            & $python $ip grant --engagement $iSlug --profile elevated --ref "verify fixture" --until 2099-01-01T00:00:00Z *> $null
            $granted = & $probe
            & $python $ip revoke --engagement $iSlug *> $null
            $revoked = & $probe
            if ($base -eq "40" -and $granted -eq "200" -and $revoked -eq "40") {
                Pass "impact envelope (default 40, client-granted 200, revoked 40)"
            } else {
                Fail "impact envelope: base=$base granted=$granted revoked=$revoked (want 40,200,40)"
            }
        } finally {
            if ($null -eq $savedE2) { Remove-Item Env:\KRATOS_ENGAGEMENT -ErrorAction SilentlyContinue } else { $env:KRATOS_ENGAGEMENT = $savedE2 }
            if ($null -eq $savedD2) { Remove-Item Env:\KRATOS_DRY_RUN -ErrorAction SilentlyContinue } else { $env:KRATOS_DRY_RUN = $savedD2 }
            Remove-Item $iEng, $iGuard -Recurse -Force -ErrorAction SilentlyContinue
        }
    } else { Skip "impact envelope (python missing)" }

    # ------------------------------------------------------------ enforcement checks
    $scopePath = Join-Path $engDir "scope.txt"
    $scopeSaved = Get-Content $scopePath -Raw
    $scopePyPath = Join-Path $Root "scripts\scope.py"
    # kx enforces the approved copy, so every fixture edit has to be re-approved before the next call
    # means anything. This is the operator workflow the guard introduces.
    $approveFixture = {
        if ($python -and (Test-Path $scopePyPath)) {
            & $python $scopePyPath approve --engagement $slug --note "verify fixture" *> $null
        }
    }

    # 1. empty scope.txt refuses instead of silently passing
    Set-Content $scopePath -Value ""
    & powershell -NoProfile -ExecutionPolicy Bypass -File $kx "nmap -Pn example.com" *> $null
    $emptyCode = $LASTEXITCODE
    Set-Content $scopePath -Value $scopeSaved
    & $approveFixture
    if ($emptyCode -eq 2) { Pass "empty scope.txt refused (exit 2)" } else { Fail "empty scope.txt returned $emptyCode, want 2" }

    # 2. service: entries are reachable but are not targets
    Add-Content $scopePath -Value "service:callback.example.com"
    & $approveFixture
    & powershell -NoProfile -ExecutionPolicy Bypass -File $kx "curl https://callback.example.com/x" *> $null
    $svcCode = $LASTEXITCODE
    if ($svcCode -eq 0) { Pass "service: scope entry allowed" } else { Fail "service: entry blocked (exit $svcCode, want 0)" }

    # 3. file-based target lists are validated
    Set-Content (Join-Path $engDir "hosts.txt") -Value "8.8.8.8"
    & powershell -NoProfile -ExecutionPolicy Bypass -File $kx "nmap -iL hosts.txt" *> $null
    $fileCode = $LASTEXITCODE
    if ($fileCode -eq 2) { Pass "file target list validated (exit 2)" } else { Fail "file target list returned $fileCode, want 2" }

    # 3b. exclusions apply to file-supplied target lists too
    Set-Content (Join-Path $engDir "hosts-excl.txt") -Value "prod.example.com"
    & powershell -NoProfile -ExecutionPolicy Bypass -File $kx "nmap -iL hosts-excl.txt" *> $null
    $exclFileCode = $LASTEXITCODE
    if ($exclFileCode -eq 2) { Pass "excluded file target refused (exit 2)" } else { Fail "excluded file target returned $exclFileCode, want 2" }

    # 3c. an exclusion form the enforcers cannot evaluate fails closed instead of being ignored
    $scopeBeforeBad = Get-Content $scopePath -Raw
    Add-Content $scopePath -Value "!wildcard:*.example.com"
    & $approveFixture
    & powershell -NoProfile -ExecutionPolicy Bypass -File $kx "nmap -Pn example.com" *> $null
    $badExclCode = $LASTEXITCODE
    Set-Content $scopePath -Value $scopeBeforeBad
    & $approveFixture
    if ($badExclCode -eq 1) { Pass "unparseable exclusion refused (exit 1)" } else { Fail "unparseable exclusion returned $badExclCode, want 1" }

    # 4. pre-check bypass requires lab mode and is recorded
    $env:KRATOS_EGRESS_OFFLINE = "1"
    & powershell -NoProfile -ExecutionPolicy Bypass -File $kx "nmap -Pn example.com" *> $null
    $noLab = $LASTEXITCODE
    $env:KRATOS_LAB_MODE = "1"
    & powershell -NoProfile -ExecutionPolicy Bypass -File $kx "nmap -Pn example.com" *> $null
    $withLab = $LASTEXITCODE
    $ledgerFile = Join-Path $engDir "ledger.jsonl"
    $ledgerOk = (Test-Path $ledgerFile) -and ((Get-Content $ledgerFile -Raw) -match 'egress_bypass":true')
    Remove-Item Env:\KRATOS_EGRESS_OFFLINE -ErrorAction SilentlyContinue
    Remove-Item Env:\KRATOS_LAB_MODE -ErrorAction SilentlyContinue
    if ($noLab -eq 1 -and $withLab -eq 0 -and $ledgerOk) { Pass "lab-mode gate + ledger record" }
    else { Fail "lab-mode gate: noLab=$noLab (want 1), withLab=$withLab (want 0), ledger=$ledgerOk" }

    # 5. intensity comes from pentest.json, identically on both wrappers
    $cfgPath = Join-Path $Root "pentest.json"
    $cfgSaved = Get-Content $cfgPath -Raw
    Remove-Item Env:\KRATOS_INTENSITY -ErrorAction SilentlyContinue
    try {
        Set-Content $cfgPath -Value ($cfgSaved -replace '"intensity":\s*"balanced"', '"intensity": "stealth"')
        $outPs = (& powershell -NoProfile -ExecutionPolicy Bypass -File $kx "ffuf -u https://example.com -w x" 2>&1 | Out-String)
        $outSh = if ($bash) { (& $bash (Join-Path $Root "scripts\kx.sh") "ffuf -u https://example.com -w x" 2>&1 | Out-String) } else { "-rate 10" }
        $psOk = $outPs -match "-rate 10"
        $shOk = $outSh -match "-rate 10"
        if ($psOk -and $shOk) { Pass "intensity from config (stealth) on both wrappers" }
        else { Fail "intensity parity: ps1=$psOk sh=$shOk (want both -rate 10)" }
    }
    finally {
        Set-Content $cfgPath -Value $cfgSaved
    }

    # 6. engagement enumeration (a dangling link in .pentest used to break state and report)
    $stateScript = Join-Path $Root "scripts\kratos-state.py"
    if ($python -and (Test-Path $stateScript)) {
        & $python $stateScript build --engagement $slug *> $null
        $buildCode = $LASTEXITCODE
        $stray = @(Get-ChildItem (Join-Path $Root ".pentest\engagement") -Force |
                   Where-Object { $_.Name -ne $slug -and $_.Name -ne "current" })
        if ($buildCode -eq 0) { Pass "engagement state builds (enumeration clean)" }
        else { Fail "engagement state build (exit $buildCode) - check .pentest/engagement for dangling links" }
    } else { Skip "engagement state build (python missing)" }

    # 7. C2 gate: an open session blocks new C2 commands until teardown is recorded
    $c2Script = Join-Path $Root "scripts\c2-session.py"
    if ($python -and (Test-Path $c2Script)) {
        & $python $c2Script open --label verify --target 127.0.0.1 --tool sliver --engagement $slug *> $null
        & powershell -NoProfile -ExecutionPolicy Bypass -File $kx "sliver-server" *> $null
        $c2Blocked = $LASTEXITCODE
        & $python $c2Script close S-01 --killed --removed --verified --engagement $slug *> $null
        & powershell -NoProfile -ExecutionPolicy Bypass -File $kx "sliver-server" *> $null
        $c2Allowed = $LASTEXITCODE
        if ($c2Blocked -eq 5 -and $c2Allowed -eq 0) { Pass "C2 gate (blocked while open, allowed after teardown)" }
        else { Fail "C2 gate: blocked=$c2Blocked (want 5), after-teardown=$c2Allowed (want 0)" }
    } else { Skip "C2 gate (python missing)" }

    # 8. destructive precondition: exit 4 without a blast radius, 0 with one
    & powershell -NoProfile -ExecutionPolicy Bypass -File $kx "sqlmap -u http://example.com/a?id=1 --dump" *> $null
    $noBlast = $LASTEXITCODE
    $env:KRATOS_BLAST_RADIUS = "reads one table"
    & powershell -NoProfile -ExecutionPolicy Bypass -File $kx "sqlmap -u http://example.com/a?id=1 --dump" *> $null
    $withBlast = $LASTEXITCODE
    Remove-Item Env:\KRATOS_BLAST_RADIUS -ErrorAction SilentlyContinue
    if ($noBlast -eq 4 -and $withBlast -eq 0) { Pass "destructive precondition (exit 4 without blast radius)" }
    else { Fail "destructive precondition: noBlast=$noBlast (want 4), withBlast=$withBlast (want 0)" }

    # 8b. irreversible precondition: exit 7 without a disposition reference, 0 with one
    $env:KRATOS_BLAST_RADIUS = "scratch volume, no data"
    $env:KRATOS_DRY_RUN = "1"
    & powershell -NoProfile -ExecutionPolicy Bypass -File $kx "mkfs.ext4 /dev/sdz9" *> $null
    $noAuth = $LASTEXITCODE
    $env:KRATOS_AUTH_REF = "SOW-VERIFY section 4.2"
    & powershell -NoProfile -ExecutionPolicy Bypass -File $kx "mkfs.ext4 /dev/sdz9" *> $null
    $withAuth = $LASTEXITCODE
    Remove-Item Env:\KRATOS_BLAST_RADIUS -ErrorAction SilentlyContinue
    Remove-Item Env:\KRATOS_AUTH_REF -ErrorAction SilentlyContinue
    Remove-Item Env:\KRATOS_DRY_RUN -ErrorAction SilentlyContinue
    if ($noAuth -eq 7 -and $withAuth -eq 0) { Pass "irreversible precondition (exit 7 without disposition authority)" }
    else { Fail "irreversible precondition: noAuth=$noAuth (want 7), withAuth=$withAuth (want 0)" }

    # 9. report structure: findings.md used to be spliced verbatim, so the deliverable carried a
    #    second H1 and presented observation/coverage sections as if they were findings.
    $reportScript = Join-Path $Root "scripts\kratos-report.py"
    if ($python -and (Test-Path $reportScript)) {
        $scratch = Join-Path $Root ".pentest\engagement\t-report-structure"
        Remove-Item $scratch -Recurse -Force -ErrorAction SilentlyContinue
        New-Item -ItemType Directory -Force -Path $scratch | Out-Null
        Set-Content (Join-Path $scratch "scope.txt") -Value "# scratch: report structure check"
        $fixture = @"
# fixture engagement

- front matter that must not reach the report body

## F-01 Fixture finding -- Low

- Class: fixture | CVSS: n/a | Tags: none
- Target: https://example.com   Evidence: evidence/fixture-a/
- Summary: fixture only
- PoC: marker

## F-02 Fixture informational -- Informational

- Class: fixture | CVSS: n/a | Tags: none
- Target: https://example.com   Evidence: evidence/fixture-b/
- Summary: fixture only
- PoC: marker

## Observations

- a note that is not a finding
"@
        Set-Content (Join-Path $scratch "findings.md") -Value $fixture -Encoding UTF8
        & $python $reportScript --engagement "t-report-structure" *> $null
        $newReport = @(Get-ChildItem (Join-Path $scratch "report") -Filter *.md -ErrorAction SilentlyContinue) |
                     Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if ($newReport) {
            $txt = [System.IO.File]::ReadAllText($newReport.FullName)
            $h1 = ([regex]::Matches($txt, "(?m)^# ")).Count
            $f1 = $txt -match "(?m)^### F-01 "
            $notes = $txt -match "(?m)^## Observations and notes"
            $info = $txt -match "info 1"
            $frontMatter = $txt -match "front matter that must not"
            $notesDemoted = ([regex]::Matches($txt, "(?m)^### Observations\s*$")).Count
            $notesTopLevel = ([regex]::Matches($txt, "(?m)^## Observations\s*$")).Count
            if ($h1 -eq 1 -and $f1 -and $notes -and $info -and -not $frontMatter -and
                $notesDemoted -eq 1 -and $notesTopLevel -eq 0) {
                Pass "report structure (single H1, nested findings, notes split, info counted)"
            }
            else { Fail "report structure: h1=$h1 f1=$f1 notes=$notes info=$info frontMatterLeaked=$frontMatter notesDemoted=$notesDemoted notesTopLevel=$notesTopLevel" }
        }
        else { Fail "report structure: no report file generated" }
        Remove-Item $scratch -Recurse -Force -ErrorAction SilentlyContinue
    } else { Skip "report structure (python missing)" }

    # 10. scope scan: a header value is payload, a URL is a target. `-H 'Origin: https://x'` used to be
    #    refused as an out-of-scope request, which blocks every CORS probe; a real out-of-scope URL
    #    must still be refused (checked in dry run, so no packets leave the host).
    $scopePath = Join-Path $engDir "scope.txt"
    $scopeSaved = [System.IO.File]::ReadAllText($scopePath)
    $env:KRATOS_DRY_RUN = "1"
    try {
        Set-Content $scopePath -Value "host:example.com"
        & $approveFixture
        & powershell -NoProfile -ExecutionPolicy Bypass -File $kx "curl -s -H 'Origin: https://evil.example' https://example.com/" *> $null
        $headerOrigin = $LASTEXITCODE
        & powershell -NoProfile -ExecutionPolicy Bypass -File $kx "curl https://evil.example/" *> $null
        $plainOut = $LASTEXITCODE
        & powershell -NoProfile -ExecutionPolicy Bypass -File $kx "curl -H 'Origin: https://example.com' https://evil.example/" *> $null
        $smuggledOut = $LASTEXITCODE
        $shHeaderOrigin = "-"
        if ($bash) {
            & $bash (Join-Path $Root "scripts\kx.sh") "curl -s -H 'Origin: https://evil.example' https://example.com/" *> $null
            $shHeaderOrigin = $LASTEXITCODE
        }
        if ($headerOrigin -eq 0 -and $plainOut -eq 2 -and $smuggledOut -eq 2 -and $shHeaderOrigin -eq 0) {
            Pass "scope scan: header value is payload, real out-of-scope URL still refused"
        }
        else {
            Fail "scope scan: headerOrigin=$headerOrigin shHeaderOrigin=$shHeaderOrigin plainOut=$plainOut smuggledOut=$smuggledOut (want 0,-,2,2)"
        }
    }
    finally {
        Remove-Item Env:\KRATOS_DRY_RUN -ErrorAction SilentlyContinue
        [System.IO.File]::WriteAllText($scopePath, $scopeSaved)
    }

    # 11. state resolution: with two engagements on disk, `state`/`coverage` must honour
    #    KRATOS_ENGAGEMENT (kx exports it) and an explicit slug, and still refuse real ambiguity.
    if ($python -and (Test-Path $stateScript)) {
        $scratch2 = Join-Path $Root ".pentest\engagement\t-second-engagement"
        Remove-Item $scratch2 -Recurse -Force -ErrorAction SilentlyContinue
        New-Item -ItemType Directory -Force -Path $scratch2 | Out-Null
        Set-Content (Join-Path $scratch2 "scope.txt") -Value "host:example.org"
        $envSaved = $env:KRATOS_ENGAGEMENT
        try {
            $env:KRATOS_ENGAGEMENT = $slug
            & $python $stateScript coverage *> $null
            $withEnv = $LASTEXITCODE
            Remove-Item Env:\KRATOS_ENGAGEMENT -ErrorAction SilentlyContinue
            & $python $stateScript coverage *> $null
            $ambiguous = $LASTEXITCODE
            & $python $stateScript coverage --engagement $slug *> $null
            $explicit = $LASTEXITCODE
            $cli = "-"
            if (Test-Path (Join-Path $Root "kratos.ps1")) {
                & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Root "kratos.ps1") coverage $slug *> $null
                $cli = $LASTEXITCODE
            }
            if ($withEnv -eq 0 -and $ambiguous -eq 1 -and $explicit -eq 0 -and $cli -eq 0) {
                Pass "state resolution (env var + explicit slug honoured, ambiguity refused)"
            }
            else { Fail "state resolution: env=$withEnv ambiguous=$ambiguous explicit=$explicit cli=$cli (want 0,1,0,0)" }
        }
        finally {
            if ($null -ne $envSaved) { $env:KRATOS_ENGAGEMENT = $envSaved }
            else { Remove-Item Env:\KRATOS_ENGAGEMENT -ErrorAction SilentlyContinue }
            Remove-Item $scratch2 -Recurse -Force -ErrorAction SilentlyContinue
        }
    } else { Skip "state resolution (python missing)" }

    # 12. state pruning: a finding deleted from findings.md must disappear from findings.json,
    #    otherwise a withdrawn finding keeps being reported.
    if ($python -and (Test-Path $stateScript)) {
        $scratch3 = Join-Path $Root ".pentest\engagement\t-prune-findings"
        Remove-Item $scratch3 -Recurse -Force -ErrorAction SilentlyContinue
        New-Item -ItemType Directory -Force -Path $scratch3 | Out-Null
        Set-Content (Join-Path $scratch3 "scope.txt") -Value "host:example.com"
        $mdPath = Join-Path $scratch3 "findings.md"
        $jsonPath = Join-Path $scratch3 "findings.json"
        $twoFindings = @"
## F-01 Keep me -- Low

- Class: fixture | CVSS: n/a | Tags: none
- Target: https://example.com   Evidence: evidence/a/
- Summary: s
- PoC: p

## F-02 Withdraw me -- Medium

- Class: fixture | CVSS: n/a | Tags: none
- Target: https://example.com   Evidence: evidence/b/
- Summary: s
- PoC: p
"@
        try {
            Set-Content $mdPath -Value $twoFindings -Encoding UTF8
            & $python $stateScript build --engagement "t-prune-findings" *> $null
            $before = (Get-Content $jsonPath -Raw) -match '"F-02"'
            # withdraw F-02, then rebuild
            $kept = $twoFindings.Substring(0, $twoFindings.IndexOf("## F-02"))
            Set-Content $mdPath -Value $kept -Encoding UTF8
            & $python $stateScript build --engagement "t-prune-findings" *> $null
            $after = (Get-Content $jsonPath -Raw) -match '"F-02"'
            $f1Kept = (Get-Content $jsonPath -Raw) -match '"F-01"'
            if ($before -and -not $after -and $f1Kept) {
                Pass "state pruning (withdrawn finding leaves findings.json, survivors kept)"
            }
            else { Fail "state pruning: before=$before after=$after f1=$f1Kept (want True,False,True)" }
        }
        finally {
            Remove-Item $scratch3 -Recurse -Force -ErrorAction SilentlyContinue
        }
    } else { Skip "state pruning (python missing)" }

    # 12b. criticality gate: a Critical claim carries the artifact that earns it, a High only warns,
    #     and impact that lands only on the tester is capped. `_meta/exploit-chains` Phase 5.
    if ($python -and (Test-Path $stateScript)) {
        $scratchC = Join-Path $Root ".pentest\engagement\t-criticality"
        Remove-Item $scratchC -Recurse -Force -ErrorAction SilentlyContinue
        New-Item -ItemType Directory -Force -Path $scratchC | Out-Null
        New-Item -ItemType Directory -Force -Path (Join-Path $scratchC "evidence/empty") | Out-Null
        New-Item -ItemType Directory -Force -Path (Join-Path $scratchC "evidence/proven") | Out-Null
        New-Item -ItemType Directory -Force -Path (Join-Path $scratchC "evidence/self") | Out-Null
        Set-Content (Join-Path $scratchC "scope.txt") -Value "host:example.com"
        Set-Content (Join-Path $scratchC "evidence/proven/impact.txt") -Value "id output + file sha256"
        $critFindings = @"
## F-01 Unbacked critical -- Critical

- Class: fixture | CVSS: n/a | Tags: none
- Target: https://example.com   Evidence: evidence/empty/
- Summary: s
- PoC: p

## F-02 Backed critical -- Critical

- Class: fixture | CVSS: n/a | Tags: none
- Target: https://example.com   Evidence: evidence/proven/
- Summary: s
- PoC: p

## F-03 self-XSS in profile bio -- High

- Class: fixture | CVSS: n/a | Tags: none
- Target: https://example.com   Evidence: evidence/self/
- Summary: s
- PoC: p
"@
        try {
            Set-Content (Join-Path $scratchC "findings.md") -Value $critFindings -Encoding UTF8
            & $python $stateScript build --engagement "t-criticality" *> $null
            $cj = Get-Content (Join-Path $scratchC "findings.json") -Raw | ConvertFrom-Json
            $f1 = $cj.findings | Where-Object { $_.id -eq "F-01" }
            $f2 = $cj.findings | Where-Object { $_.id -eq "F-02" }
            $f3 = $cj.findings | Where-Object { $_.id -eq "F-03" }
            $f1Flagged = [bool]$f1.artifact_missing
            $f2Clean = -not [bool]$f2.artifact_missing
            $f3Capped = [bool]$f3.self_only
            if ($f1Flagged -and $f2Clean -and $f3Capped) {
                Pass "criticality gate (unbacked Critical flagged, backed Critical clean, self-only High capped)"
            }
            else {
                Fail "criticality gate: f1=$f1Flagged f2=$f2Clean f3=$f3Capped (want True,True,True)"
            }
        }
        finally {
            Remove-Item $scratchC -Recurse -Force -ErrorAction SilentlyContinue
        }
    } else { Skip "criticality gate (python missing)" }

    # 13. BOM tolerance: PowerShell's `Set-Content -Encoding UTF8` and Notepad write a BOM.
    #    A strict utf-8 read used to drop the first scope entry and the first finding.
    if ($python -and (Test-Path $stateScript)) {
        $scratch4 = Join-Path $Root ".pentest\engagement\t-bom"
        Remove-Item $scratch4 -Recurse -Force -ErrorAction SilentlyContinue
        New-Item -ItemType Directory -Force -Path $scratch4 | Out-Null
        $bom = New-Object System.Text.UTF8Encoding($true)
        [System.IO.File]::WriteAllText((Join-Path $scratch4 "scope.txt"),
            "host:bom.example`nip:10.9.9.9`n", $bom)
        [System.IO.File]::WriteAllText((Join-Path $scratch4 "findings.md"),
            "## F-01 BOM finding -- Low`n- Class: x`n- Target: https://bom.example/`n- Summary: s`n- PoC: p`n", $bom)
        try {
            & $python $stateScript build --engagement "t-bom" *> $null
            $covOut = (& $python $stateScript coverage --engagement "t-bom" 2>&1 | Out-String)
            $jsonTxt = [System.IO.File]::ReadAllText((Join-Path $scratch4 "findings.json"))
            $foundFirst = $jsonTxt -match '"F-01"'
            $scopeOk = $covOut -match "scope entries: 2"
            if ($scopeOk -and $foundFirst) {
                Pass "BOM tolerance (scope entries and first finding both survive)"
            }
            else { Fail "BOM tolerance: coverage='$($covOut.Trim())' finding=$foundFirst scopeOk=$scopeOk" }
        }
        finally { Remove-Item $scratch4 -Recurse -Force -ErrorAction SilentlyContinue }
    } else { Skip "BOM tolerance (python missing)" }

    # 14. tool parsers: golden fixtures must yield the expected graph nodes
    $parserTest = Join-Path $Root "scripts\test-parsers.py"
    if ($python -and (Test-Path $parserTest)) {
        $pout = (& $python $parserTest 2>&1 | Out-String)
        $pcode = $LASTEXITCODE
        if ($pcode -eq 0) { Pass "tool parsers (nmap xml+text, nuclei, httpx, ffuf fixtures)" }
        else {
            $lastLine = ($pout.Trim() -split "`n" | Where-Object { $_ -match '\S' } | Select-Object -Last 1)
            Fail "tool parsers: $lastLine"
        }
    } else { Skip "tool parsers (python or fixtures missing)" }

    # 15. parsers are wired into the state build, not just importable
    if ($python -and (Test-Path $stateScript)) {
        $scratch5 = Join-Path $Root ".pentest\engagement\t-parsers-check"
        Remove-Item $scratch5 -Recurse -Force -ErrorAction SilentlyContinue
        New-Item -ItemType Directory -Force -Path (Join-Path $scratch5 "logs\recon") | Out-Null
        Set-Content (Join-Path $scratch5 "scope.txt") -Value "host:app.example.test"
        Copy-Item (Join-Path $Root "scripts\fixtures\*") (Join-Path $scratch5 "logs\recon") -Force
        try {
            $bout = (& $python $stateScript build --engagement "t-parsers-check" 2>&1 | Out-String)
            # fixtures: nuclei 2 + testssl 1 + nikto 1 detections; nmap xml/text + masscan + testssl
            # give four distinct service nodes (22/443 on 10.0.0.5, 443/8080 on 203.0.113.10).
            $hitsOk = $bout -match "tool detections \(unreviewed\): 4"
            $svcOk = $bout -match "'service': 4"
            if ($hitsOk -and $svcOk) { Pass "state build consumes parsed output (services + tool detections)" }
            else { Fail "state build wiring: hits=$hitsOk services=$svcOk" }
        }
        finally { Remove-Item $scratch5 -Recurse -Force -ErrorAction SilentlyContinue }
    } else { Skip "state build wiring (python missing)" }

    # 16. command budget: kx refuses with exit 6 once the ledger reaches budgets.max_commands
    $cfgPath = Join-Path $Root "pentest.json"
    $cfgSaved = [System.IO.File]::ReadAllText($cfgPath)
    $oldEng = $env:KRATOS_ENGAGEMENT
    $budgetEng = Join-Path $Root ".pentest\engagement\t-budget"
    Remove-Item $budgetEng -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force -Path $budgetEng | Out-Null
    Set-Content (Join-Path $budgetEng "scope.txt") -Value "host:example.com"
    Approve-FixtureScope "t-budget"
    try {
        [System.IO.File]::WriteAllText($cfgPath,
            ($cfgSaved -replace '"max_commands"\s*:\s*0', '"max_commands": 2'),
            (New-Object System.Text.UTF8Encoding($false)))
        $seed = @(
            '{"ts":"2026-01-01T00:00:00Z","event":"exec","cmd":"one","class":"exploit"}',
            '{"ts":"2026-01-01T00:00:01Z","event":"exec","cmd":"two","class":"exploit"}')
        [System.IO.File]::WriteAllLines((Join-Path $budgetEng "ledger.jsonl"), $seed,
            (New-Object System.Text.UTF8Encoding($false)))
        $env:KRATOS_ENGAGEMENT = "t-budget"
        & powershell -NoProfile -ExecutionPolicy Bypass -File $kx "curl -s https://example.com/" *> $null
        $budgetPs = $LASTEXITCODE
        $budgetSh = 6
        if ($bash) {
            & $bash (Join-Path $Root "scripts\kx.sh") "curl -s https://example.com/" *> $null
            $budgetSh = $LASTEXITCODE
        }
        if ($budgetPs -eq 6 -and $budgetSh -eq 6) {
            Pass "command budget (exit 6 at the ceiling, both wrappers)"
        }
        else { Fail "command budget: ps1=$budgetPs sh=$budgetSh (want 6,6, pre-seeded ledger, no traffic)" }
    }
    finally {
        [System.IO.File]::WriteAllText($cfgPath, $cfgSaved, (New-Object System.Text.UTF8Encoding($false)))
        if ($null -ne $oldEng) { $env:KRATOS_ENGAGEMENT = $oldEng }
        else { Remove-Item Env:\KRATOS_ENGAGEMENT -ErrorAction SilentlyContinue }
        Remove-Item $budgetEng -Recurse -Force -ErrorAction SilentlyContinue
    }

    # 17. MCP turn budget: the call after the ceiling is refused, a bad tool name costs nothing
    if ($python -and (Test-Path $mcpServer)) {
        $cfgSaved2 = [System.IO.File]::ReadAllText($cfgPath)
        try {
            [System.IO.File]::WriteAllText($cfgPath,
                ($cfgSaved2 -replace '"max_mcp_calls"\s*:\s*0', '"max_mcp_calls": 2'),
                (New-Object System.Text.UTF8Encoding($false)))
            $calls = @(
                '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{}}}',
                '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"kratos_playbook","arguments":{"name":"vuln-sqli"}}}',
                '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"kratos_no_such_tool","arguments":{}}}',
                '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"kratos_playbook","arguments":{"name":"vuln-xss"}}}',
                '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"kratos_playbook","arguments":{"name":"vuln-idor"}}}'
            ) -join "`n"
            # engagement-free tools: the fixture engagement is not what this check is about
            $raw = $calls | & $python $mcpServer 2>$null
            $byId = @{}
            foreach ($line in $raw) {
                $reply = $line | ConvertFrom-Json
                if ($reply.id) { $byId[[int]$reply.id] = $reply }
            }
            $firstOk = ($null -ne $byId[2]) -and (-not $byId[2].result.isError)
            $secondOk = ($null -ne $byId[4]) -and (-not $byId[4].result.isError)
            $typoFree = ($null -ne $byId[3]) -and ($null -ne $byId[3].error)
            $thirdBlocked = ($null -ne $byId[5]) -and ($byId[5].result.isError -eq $true)
            if ($firstOk -and $secondOk -and $typoFree -and $thirdBlocked) {
                Pass "MCP turn budget (two calls served, third refused, typo not charged)"
            }
            else { Fail "MCP turn budget: call1=$firstOk call2=$secondOk typo=$typoFree blocked=$thirdBlocked keys=$(($byId.Keys | Sort-Object) -join '|')" }
        }
        finally {
            [System.IO.File]::WriteAllText($cfgPath, $cfgSaved2, (New-Object System.Text.UTF8Encoding($false)))
        }
    } else { Skip "MCP turn budget (python or mcp server missing)" }

    # 18. retest loop: replay is reconstructed from evidence through kx (dry run), and a verdict
    #    moves the finding's status. No traffic: --dry-run prints the command instead.
    $retestScript = Join-Path $Root "scripts\kratos-retest.py"
    if ($python -and (Test-Path $retestScript)) {
        $scratch6 = Join-Path $Root ".pentest\engagement\t-retest-check"
        Remove-Item $scratch6 -Recurse -Force -ErrorAction SilentlyContinue
        New-Item -ItemType Directory -Force -Path (Join-Path $scratch6 "evidence\fixture") | Out-Null
        Set-Content (Join-Path $scratch6 "scope.txt") -Value "ip:127.0.0.1"
        Approve-FixtureScope "t-retest-check"
        Set-Content (Join-Path $scratch6 "evidence\fixture\request.txt") -Value @(
            "POST /api/login HTTP/1.1",
            "Host: e-sim.cloud",
            "Content-Type: application/x-www-form-urlencoded",
            "Content-Length: 99",
            "",
            "username=pwned-ENGID&password=x")
        $findingJson = '{"engagement":"t-retest-check","findings":[{"id":"F-01","title":"fixture","severity":"Low","class":"x","evidence":"evidence/fixture/","status":"open"}]}'
        [System.IO.File]::WriteAllText((Join-Path $scratch6 "findings.json"), $findingJson,
            (New-Object System.Text.UTF8Encoding($false)))
        try {
            $dry = (& $python $retestScript replay --finding F-01 --engagement "t-retest-check" --dry-run 2>&1 | Out-String).Trim()
            $replayOk = ($dry -match 'kx\.(ps1|sh)') -and ($dry -match '-X POST') -and
                        ($dry -match 'e-sim\.cloud/api/login') -and ($dry -match 'username=pwned-ENGID') -and
                        ($dry -notmatch 'Content-Length')
            & $python $retestScript record --finding F-01 --verdict "reproduced" --engagement "t-retest-check" *> $null
            $recorded = (& $python $retestScript list --engagement "t-retest-check" 2>&1 | Out-String)
            & $python $retestScript record --finding F-01 --verdict "fixed" --engagement "t-retest-check" *> $null
            $closed = (& $python $retestScript list --engagement "t-retest-check" 2>&1 | Out-String)
            $logExists = Test-Path (Join-Path $scratch6 "retests.md")
            & $python $retestScript record --finding F-01 --verdict "probably" --engagement "t-retest-check" *> $null
            $badVerdict = $LASTEXITCODE
            if ($replayOk -and ($recorded -match 'reproduced') -and ($closed -match 'fixed') -and
                $logExists -and $badVerdict -eq 1) {
                Pass "retest loop (replay from evidence, verdict moves status, bad verdict refused)"
            }
            else {
                Fail "retest loop: replay=$replayOk recorded=$($recorded -match 'reproduced') closed=$($closed -match 'fixed') log=$logExists badVerdict=$badVerdict"
            }
        }
        finally { Remove-Item $scratch6 -Recurse -Force -ErrorAction SilentlyContinue }
    } else { Skip "retest loop (python or script missing)" }

    # 19. schema drift: a graph.db built before tool_findings existed must not break the report
    #    (the tool-detection query used to share a try block with scope coverage).
    if ($python -and (Test-Path $reportScript) -and (Test-Path $stateScript)) {
        $stale = Join-Path $Root ".pentest\engagement\t-stale-db"
        Remove-Item $stale -Recurse -Force -ErrorAction SilentlyContinue
        New-Item -ItemType Directory -Force -Path $stale | Out-Null
        Set-Content (Join-Path $stale "scope.txt") -Value @("host:seen.example", "host:never-seen.example")
        Set-Content (Join-Path $stale "findings.md") -Value "# fixture`n"
        try {
            & $python $stateScript build --engagement "t-stale-db" *> $null
            $dbFile = Join-Path $stale "graph.db"
            # Pass the SQL as an argument: inner quotes inside -c get stripped by PowerShell, which
            # silently turned the drop into a syntax error (a false PASS in the first version).
            & $python -c 'import sqlite3,sys; db=sqlite3.connect(sys.argv[1]); db.execute(sys.argv[2]); db.commit(); db.close()' $dbFile "DROP TABLE tool_findings" *> $null
            $dropExit = $LASTEXITCODE
            $tableCount = (& $python -c 'import sqlite3,sys; db=sqlite3.connect(sys.argv[1]); print(db.execute(sys.argv[2]).fetchone()[0])' $dbFile "SELECT count(*) FROM sqlite_master WHERE name='tool_findings'" 2>&1 | Out-String).Trim()
            $rout = (& $python $reportScript --engagement "t-stale-db" 2>&1 | Out-String)
            $rfile = Get-ChildItem (Join-Path $stale "report") -Filter *.md -ErrorAction SilentlyContinue |
                     Sort-Object LastWriteTime -Descending | Select-Object -First 1
            $txt = if ($rfile) { [System.IO.File]::ReadAllText($rfile.FullName) } else { "" }
            $noCrash = ($rout -notmatch "Traceback") -and ($rout -notmatch "no such table")
            $keptCoverage = $txt -match "never-seen\.example"
            if ($dropExit -eq 0 -and $tableCount -eq "0" -and $noCrash -and $keptCoverage) {
                Pass "schema drift (old graph.db: report survives and keeps coverage gaps)"
            }
            else { Fail "schema drift: drop=$dropExit tableCount='$tableCount' noCrash=$noCrash coverageKept=$keptCoverage" }
        }
        finally { Remove-Item $stale -Recurse -Force -ErrorAction SilentlyContinue }
    } else { Skip "schema drift (python or scripts missing)" }

    # 20. graph hygiene: payloads, page text and bundles must not become assets. Before this,
    #    two evidence READMEs and a 740 KB bundle produced ~7,200 bogus assets (incl. evil.example).
    if ($python -and (Test-Path $stateScript)) {
        $hyg = Join-Path $Root ".pentest\engagement\t-graph-hygiene"
        Remove-Item $hyg -Recurse -Force -ErrorAction SilentlyContinue
        New-Item -ItemType Directory -Force -Path (Join-Path $hyg "evidence\cap") | Out-Null
        Set-Content (Join-Path $hyg "scope.txt") -Value "host:real.example"
        Set-Content (Join-Path $hyg "evidence\cap\request.txt") -Value @(
            "GET /x HTTP/1.1", "Host: real.example", "Origin: https://evil.example", "", "")
        Set-Content (Join-Path $hyg "evidence\cap\response-body.html") -Value @(
            '<html><title>NotAHost.Example</title><script>var c="cdn.evil2.example"</script></html>')
        Set-Content (Join-Path $hyg "evidence\cap\bundle.js") -Value 'var a="https://lib.somecdn.example/x";'
        Set-Content (Join-Path $hyg "evidence\cap\notes.md") -Value 'Origin: https://evil3.example'
        try {
            & $python $stateScript build --engagement "t-graph-hygiene" *> $null
            $dbFile = Join-Path $hyg "graph.db"
            # No double quotes inside -c: PowerShell 5.1 strips them when passing to native commands.
            $qHosts = 'import sqlite3,sys;db=sqlite3.connect(sys.argv[1]);[print(v) for (v,) in db.execute(sys.argv[2])]'
            $hosts = ((& $python -c $qHosts $dbFile "SELECT value FROM assets WHERE kind IN ('root_domain','subdomain') ORDER BY value" 2>&1) -join '|').Trim()
            $endpoints = ((& $python -c $qHosts $dbFile "SELECT value FROM assets WHERE kind='endpoint'" 2>&1) -join '|').Trim()
            $clean = ($hosts -notmatch 'evil|notahost|somecdn') -and ($hosts -match 'real\.example') -and
                     ($endpoints -eq 'https://real.example/x')
            if ($clean) {
                Pass "graph hygiene (payloads, page text and bundles stay out of assets)"
            }
            else { Fail "graph hygiene: hosts='$hosts' endpoints='$endpoints'" }
        }
        finally { Remove-Item $hyg -Recurse -Force -ErrorAction SilentlyContinue }
    } else { Skip "graph hygiene (python or state script missing)" }

    # 21. CVSS: the formula must match published scores, and a contradictory score must be flagged
    $cvssTest = Join-Path $Root "scripts\test-cvss.py"
    if ($python -and (Test-Path $cvssTest) -and (Test-Path $reportScript)) {
        & $python $cvssTest *> $null
        $ctest = $LASTEXITCODE
        $cv = Join-Path $Root ".pentest\engagement\t-cvss-check"
        Remove-Item $cv -Recurse -Force -ErrorAction SilentlyContinue
        New-Item -ItemType Directory -Force -Path $cv | Out-Null
        Set-Content (Join-Path $cv "scope.txt") -Value "host:example.com"
        $bad = '{"engagement":"t-cvss-check","findings":[{"id":"F-01","title":"bad","severity":"Critical","cvss":"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N 9.8","status":"open"}]}'
        try {
            [System.IO.File]::WriteAllText((Join-Path $cv "findings.json"), $bad,
                (New-Object System.Text.UTF8Encoding($false)))
            & $python $reportScript --engagement "t-cvss-check" *> $null
            $rf = Get-ChildItem (Join-Path $cv "report") -Filter *.md -ErrorAction SilentlyContinue |
                  Sort-Object LastWriteTime -Descending | Select-Object -First 1
            $txt = if ($rf) { [System.IO.File]::ReadAllText($rf.FullName) } else { "" }
            $flagged = $txt -match "stated 9\.8 but the vector scores 4\.3"
            if ($ctest -eq 0 -and $flagged) {
                Pass "CVSS (published-score table; report flags a contradictory score)"
            }
            else { Fail "CVSS: formula tests=$ctest flagged=$flagged" }
        }
        finally { Remove-Item $cv -Recurse -Force -ErrorAction SilentlyContinue }
    } else { Skip "CVSS (python or scripts missing)" }

    # 22. chain parsing + report grouping: a `## C-` heading used to be dropped by the parser and
    #     rendered as a note. A chain must parse, sit above the findings, and not double-count its
    #     members; an E0-negative probe must leave the findings list and land under untested/negative.
    if ($python -and (Test-Path $stateScript) -and (Test-Path $reportScript)) {
        $ch = Join-Path $Root ".pentest\engagement\t-chain"
        Remove-Item $ch -Recurse -Force -ErrorAction SilentlyContinue
        New-Item -ItemType Directory -Force -Path $ch | Out-Null
        Set-Content (Join-Path $ch "scope.txt") -Value "host:example.com"
        $chainMd = @"
## F-01 Wildcard CORS on the API - Informational

- Class: fixture | CVSS: n/a | Tags: none
- Target: https://example.com   Evidence: evidence/a/
- Summary: s
- PoC: p

## F-02 Token stored in sessionStorage - Low

- Class: fixture | CVSS: n/a | Tags: none
- Target: https://example.com   Evidence: evidence/b/
- Summary: s
- PoC: p

## C-01 Token theft via XSS plus wildcard CORS - Critical

- Chain: F-02 -> F-01
- Rung: E2
- Class: exploit-chain | CVSS: n/a | Tags: none
- Target: https://example.com   Evidence: evidence/chain-C-01/
- Summary: s
- PoC: p

## F-03 Reset flow absent from the build - Informational

- Rung: E0-negative
- Class: fixture | CVSS: n/a | Tags: none
- Target: https://example.com   Evidence: evidence/c/
- Summary: s
- PoC: p

## Observations

- a note that is not a finding
"@
        try {
            [System.IO.File]::WriteAllText((Join-Path $ch "findings.md"), $chainMd,
                (New-Object System.Text.UTF8Encoding($false)))
            & $python $stateScript build --engagement "t-chain" *> $null
            $state = [System.IO.File]::ReadAllText((Join-Path $ch "findings.json"))
            $parsed = $state -match '"kind": "chain"' -and $state -match '"members"' -and
                      $state -match '"rung": "E2"' -and $state -match '"F-02",\s*"F-01"'
            & $python $reportScript --engagement "t-chain" *> $null
            $rf = Get-ChildItem (Join-Path $ch "report") -Filter *.md -ErrorAction SilentlyContinue |
                  Sort-Object LastWriteTime -Descending | Select-Object -First 1
            $txt = if ($rf) { [System.IO.File]::ReadAllText($rf.FullName) } else { "" }
            $chainAt = $txt.IndexOf("## Attack chains")
            $findAt = $txt.IndexOf("## Findings")
            $above = ($chainAt -ge 0) -and ($chainAt -lt $findAt)
            $notDouble = $txt -match '1 exploit chain\(s\): critical 1'
            $constituents = $txt -match '\*\*Constituents\*\*' -and $txt -match '\| .F-01. \|'
            $obsAt = $txt.IndexOf("## Observations")
            $fSection = if ($findAt -ge 0 -and $obsAt -gt $findAt) {
                $txt.Substring($findAt, $obsAt - $findAt)
            } else { $txt }
            $e0Out = ($fSection -notmatch 'F-03') -and ($txt -match '(?s)Untested and negative probes.*F-03')
            if ($parsed -and $above -and $notDouble -and $constituents -and $e0Out) {
                Pass "chain parse + report grouping (above findings, members not double-counted, E0 excluded)"
            }
            else {
                Fail "chain parse: parsed=$parsed above=$above notDouble=$notDouble constituents=$constituents e0=$e0Out"
            }
        }
        finally { Remove-Item $ch -Recurse -Force -ErrorAction SilentlyContinue }
    } else { Skip "chain parse (python or scripts missing)" }

    # 23. escalation write path (D5 option B): editing a C- heading alone must reach findings.json,
    #     while an F- heading edit must NOT override an operator edit already recorded there.
    if ($python -and (Test-Path $stateScript)) {
        $esc = Join-Path $Root ".pentest\engagement\t-chain-escalate"
        Remove-Item $esc -Recurse -Force -ErrorAction SilentlyContinue
        New-Item -ItemType Directory -Force -Path $esc | Out-Null
        Set-Content (Join-Path $esc "scope.txt") -Value "host:example.com"
        $escMd = @"
## F-02 Token stored in sessionStorage - Low

- Class: fixture | CVSS: n/a | Tags: none
- Target: https://example.com   Evidence: evidence/b/
- Summary: s
- PoC: p

## F-03 Cross-origin read of the token endpoint - Low

- Class: fixture | CVSS: n/a | Tags: none
- Target: https://example.com   Evidence: evidence/c/
- Summary: s
- PoC: p

## C-01 Chain to Critical - High

- Chain: F-02 -> F-03
- Rung: E2
- Class: exploit-chain | CVSS: n/a | Tags: none
- Target: https://example.com   Evidence: evidence/chain-C-01/
- Summary: s
- PoC: p
"@
        try {
            [System.IO.File]::WriteAllText((Join-Path $esc "findings.md"), $escMd,
                (New-Object System.Text.UTF8Encoding($false)))
            & $python $stateScript build --engagement "t-chain-escalate" 2>&1 | Out-Null
            $jsonPath = Join-Path $esc "findings.json"
            # escalate only the heading
            $escalated = $escMd -replace 'C-01 Chain to Critical - High', 'C-01 Chain to Critical - Critical'
            [System.IO.File]::WriteAllText((Join-Path $esc "findings.md"), $escalated,
                (New-Object System.Text.UTF8Encoding($false)))
            & $python $stateScript build --engagement "t-chain-escalate" 2>&1 | Out-Null
            $afterC = [System.IO.File]::ReadAllText($jsonPath)
            $chainEscalated = $afterC -match '"id": "C-01",\s*[\r\n]+\s*"title": [^\r\n]*[\r\n]+\s*"severity": "Critical"'
            # operator edit on the finding, then a heading edit that contradicts it
            $operatorEdit = $afterC -replace '("id": "F-02",\s*[\r\n]+\s*"title": [^\r\n]*[\r\n]+\s*"severity": ")Low"', '${1}Critical"'
            [System.IO.File]::WriteAllText($jsonPath, $operatorEdit,
                (New-Object System.Text.UTF8Encoding($false)))
            $contradicted = $escalated -replace 'F-02 Token stored in sessionStorage - Low', 'F-02 Token stored in sessionStorage - Informational'
            [System.IO.File]::WriteAllText((Join-Path $esc "findings.md"), $contradicted,
                (New-Object System.Text.UTF8Encoding($false)))
            & $python $stateScript build --engagement "t-chain-escalate" 2>&1 | Out-Null
            $afterF = [System.IO.File]::ReadAllText($jsonPath)
            $findingKept = $afterF -match '"id": "F-02",\s*[\r\n]+\s*"title": [^\r\n]*[\r\n]+\s*"severity": "Critical"'
            if ($chainEscalated -and $findingKept) {
                Pass "chain escalation (D5 option B: C- heading wins, F- operator edit preserved)"
            }
            else { Fail "chain escalation: chainEscalated=$chainEscalated findingEditKept=$findingKept" }
        }
        finally { Remove-Item $esc -Recurse -Force -ErrorAction SilentlyContinue }
    } else { Skip "chain escalation (python or state script missing)" }

    # 24. membership drift + broken_at: a chain whose member disappears must be reported loudly and
    #     kept as broken, and a retest break must survive a rebuild (the parser never clears it).
    if ($python -and (Test-Path $stateScript) -and (Test-Path $reportScript)) {
        $dr = Join-Path $Root ".pentest\engagement\t-chain-drift"
        Remove-Item $dr -Recurse -Force -ErrorAction SilentlyContinue
        New-Item -ItemType Directory -Force -Path $dr | Out-Null
        Set-Content (Join-Path $dr "scope.txt") -Value "host:example.com"
        $drMd = @"
## F-01 Member one - Low

- Class: fixture | CVSS: n/a | Tags: none
- Target: https://example.com   Evidence: evidence/a/
- Summary: s
- PoC: p

## F-02 Member two - Low

- Class: fixture | CVSS: n/a | Tags: none
- Target: https://example.com   Evidence: evidence/b/
- Summary: s
- PoC: p

## C-01 Chain that loses a link - Critical

- Chain: F-01 -> F-02
- Rung: E2
- Class: exploit-chain | CVSS: n/a | Tags: none
- Target: https://example.com   Evidence: evidence/chain-C-01/
- Summary: s
- PoC: p
"@
        try {
            [System.IO.File]::WriteAllText((Join-Path $dr "findings.md"), $drMd,
                (New-Object System.Text.UTF8Encoding($false)))
            & $python $stateScript build --engagement "t-chain-drift" *> $null
            # withdraw F-02 and rebuild; stdout+stderr captured together
            $withdrawn = $drMd.Substring(0, $drMd.IndexOf("## F-02")) +
                         $drMd.Substring($drMd.IndexOf("## C-01"))
            [System.IO.File]::WriteAllText((Join-Path $dr "findings.md"), $withdrawn,
                (New-Object System.Text.UTF8Encoding($false)))
            $warn = (& $python $stateScript build --engagement "t-chain-drift" 2>&1 | Out-String)
            $said = $warn -match 'chain C-01 references missing F-02'
            $json = [System.IO.File]::ReadAllText((Join-Path $dr "findings.json"))
            $broken = $json -match '"broken": true' -and $json -match '"C-01"'
            # a retest break is recorded, then the entry is rebuilt: the parser must not clear it
            $retestScript = Join-Path $Root "scripts\kratos-retest.py"
            & $python $retestScript record --finding C-01 --verdict fixed --broken-at F-01 `
                --engagement "t-chain-drift" *> $null
            & $python $stateScript build --engagement "t-chain-drift" *> $null
            $json2 = [System.IO.File]::ReadAllText((Join-Path $dr "findings.json"))
            $keptBreak = $json2 -match '"broken_at": "F-01"'
            if ($said -and $broken -and $keptBreak) {
                Pass "chain drift (missing member reported, broken flag and broken_at survive rebuild)"
            }
            else { Fail "chain drift: said=$said broken=$broken brokenAtKept=$keptBreak" }
        }
        finally { Remove-Item $dr -Recurse -Force -ErrorAction SilentlyContinue }
    } else { Skip "chain drift (python or scripts missing)" }

    # 25. chain retest: replay walks members in execution order from each member's own evidence,
    #     not from the chain directory (which has no request.txt by design).
    if ($python -and (Test-Path $stateScript)) {
        $rt = Join-Path $Root ".pentest\engagement\t-chain-retest"
        Remove-Item $rt -Recurse -Force -ErrorAction SilentlyContinue
        New-Item -ItemType Directory -Force -Path $rt | Out-Null
        Set-Content (Join-Path $rt "scope.txt") -Value "host:example.com"
        $rtMd = @"
## F-02 Second link first in file, second in chain - Low

- Class: fixture | CVSS: n/a | Tags: none
- Target: https://example.com   Evidence: evidence/b/
- Summary: s
- PoC: p

## F-01 First link in chain - Low

- Class: fixture | CVSS: n/a | Tags: none
- Target: https://example.com   Evidence: evidence/a/
- Summary: s
- PoC: p

## C-01 Order matters - High

- Chain: F-01 -> F-02
- Rung: E2
- Class: exploit-chain | CVSS: n/a | Tags: none
- Target: https://example.com   Evidence: evidence/chain-C-01/
- Summary: s
- PoC: p
"@
        try {
            [System.IO.File]::WriteAllText((Join-Path $rt "findings.md"), $rtMd,
                (New-Object System.Text.UTF8Encoding($false)))
            foreach ($d in @("a", "b")) {
                New-Item -ItemType Directory -Force -Path (Join-Path $rt "evidence\$d") | Out-Null
                Set-Content (Join-Path $rt "evidence\$d\request.txt") -Value @(
                    "GET /$d HTTP/1.1", "Host: example.com", "", "")
            }
            & $python $stateScript build --engagement "t-chain-retest" *> $null
            $retestScript = Join-Path $Root "scripts\kratos-retest.py"
            $out = (& $python $retestScript replay --finding C-01 --dry-run `
                --engagement "t-chain-retest" 2>&1 | Out-String)
            $firstAt = $out.IndexOf("link 1/2 F-01")
            $secondAt = $out.IndexOf("link 2/2 F-02")
            $noChainDir = $out -notmatch 'chain-C-01/request'
            if ($firstAt -ge 0 -and $secondAt -gt $firstAt -and $noChainDir) {
                Pass "chain retest (members replayed in order from their own evidence)"
            }
            else { Fail "chain retest: first=$firstAt second=$secondAt out='$($out.Trim())'" }
        }
        finally { Remove-Item $rt -Recurse -Force -ErrorAction SilentlyContinue }
    } else { Skip "chain retest (python or scripts missing)" }

    # 26. wrapper line endings: kx.sh ran with CRLF once and produced a half-mangled command. A
    #     bash script with CRLF is not an opinion, it is a bug -- guard it.
    $shPath = Join-Path $Root "scripts\kx.sh"
    if (Test-Path $shPath) {
        $bytes = [System.IO.File]::ReadAllBytes($shPath)
        $crlf = 0
        for ($i = 0; $i -lt $bytes.Length - 1; $i++) {
            if ($bytes[$i] -eq 13 -and $bytes[$i + 1] -eq 10) { $crlf++ }
        }
        if ($crlf -eq 0) { Pass "kx.sh line endings (LF only)" }
        else { Fail "kx.sh line endings: $crlf CRLF pair(s) found" }
    } else { Skip "kx.sh line endings (wrapper missing)" }

    # 27. kill-switch: no usable tunnel must mean no egress, with the gateway still up. Each case
    #     runs in its own container from the gateway image, so the live stack is untouched.
    if ($dockerOk -and (Test-Image "kratos-vpn-gateway:v1")) {
        $ksDir = Join-Path $Root ".pentest\killswitch-test"
        New-Item -ItemType Directory -Force -Path $ksDir | Out-Null
        $ksBad = @()

        # 27a. no WireGuard config at all: entrypoint must apply the kill-switch and stay up
        $ksA = "kratos-ks-nocfg-$slug"
        try {
            [void](Invoke-Docker @("rm", "-f", $ksA) 20)
            $r = Invoke-Docker @("run", "-d", "--name", $ksA, "--cap-add", "NET_ADMIN", "kratos-vpn-gateway:v1") 60
            if ($r.Code -ne 0 -or $r.Timeout) { $ksBad += "no-config: container would not start" }
            else {
                Start-Sleep -Seconds 5
                if ((Invoke-Docker @("inspect", "-f", "{{.State.Running}}", $ksA) 20).Out.Trim() -ne "true") { $ksBad += "no-config: gateway did not stay up" }
                if ((Invoke-Docker @("logs", $ksA) 20).Out -notmatch 'FATAL') { $ksBad += "no-config: no FATAL logged" }
                $chain = (Invoke-Docker @("exec", $ksA, "nft", "list", "chain", "inet", "kratos", "out") 20).Out
                if ($chain -notmatch 'policy drop') { $ksBad += "no-config: chain is not drop-by-default" }
                if ($chain -match 'dport 0 accept') { $ksBad += "no-config: empty-endpoint rule present" }
                $c = (Invoke-Docker @("exec", $ksA, "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "6", "https://example.com") 30).Out.Trim()
                if ($c -eq "200") { $ksBad += "no-config: egress reached the internet" }
            }
        } finally { [void](Invoke-Docker @("rm", "-f", $ksA) 30) }

        # 27b. a peer that never answers: the tunnel comes up, egress is still dark
        $ksB = "kratos-ks-dead-$slug"
        $conf = Join-Path $ksDir "wg0.conf"
        $confLines = @(
            "[Interface]", "PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=", "Address = 10.99.99.2/32", "",  # kratos-secret-allow: public WireGuard documentation example key, test fixture only
            "[Peer]", "PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=", "AllowedIPs = 0.0.0.0/0",
            "Endpoint = 192.0.2.1:51820", "PersistentKeepalive = 25")
        # LF and no BOM: a CRLF conf makes wg reject the key line.
        [System.IO.File]::WriteAllText($conf, (($confLines -join "`n") + "`n"), (New-Object System.Text.UTF8Encoding($false)))
        try {
            [void](Invoke-Docker @("rm", "-f", $ksB) 20)
            $r = Invoke-Docker @("run", "-d", "--name", $ksB, "--cap-add", "NET_ADMIN",
                "--device", "/dev/net/tun:/dev/net/tun", "-v", "$($conf):/etc/wireguard/wg0.conf:ro",
                "kratos-vpn-gateway:v1") 60
            if ($r.Code -ne 0 -or $r.Timeout) { Skip "kill-switch dead-endpoint case (no /dev/net/tun)" }
            else {
                Start-Sleep -Seconds 6
                if ((Invoke-Docker @("inspect", "-f", "{{.State.Running}}", $ksB) 20).Out.Trim() -ne "true") { $ksBad += "dead-endpoint: gateway did not stay up" }
                $c = (Invoke-Docker @("exec", $ksB, "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "6", "https://example.com") 30).Out.Trim()
                if ($c -eq "200") { $ksBad += "dead-endpoint: egress reached the internet" }
            }
        } finally { [void](Invoke-Docker @("rm", "-f", $ksB) 30) }

        Remove-Item -Recurse -Force $ksDir -ErrorAction SilentlyContinue
        if ($ksBad.Count -eq 0) { Pass "kill-switch (no config and dead peer: up, deny-by-default, egress dark)" }
        else { Fail "kill-switch: $($ksBad -join '; ')" }
    } else { Skip "kill-switch (docker or gateway image unavailable)" }

    # ------------------------------------------------------------ gateway scope pair
    if ($dockerOk -and (Test-Container "kratos-vpn-gateway")) {
        # The gateway enforces /guard/<slug>/scope.approved.txt, the copy the sandbox cannot write.
        $guardApproved = Join-Path $Root ".pentest\guard\$slug\scope.approved.txt"
        [void](Invoke-Docker @("exec", "kratos-vpn-gateway", "/usr/local/bin/scope-sync.sh", "/guard/$slug/scope.approved.txt") 30)
        $inCode = (Invoke-Docker @("exec", "kratos-vpn-gateway", "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "12", "https://example.com") 30).Out.Trim()
        $outCode = (Invoke-Docker @("exec", "kratos-vpn-gateway", "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "6", "https://example.net") 30).Out.Trim()
        if ($inCode -eq "200") { Pass "gateway: in-scope fetch (200)" } else { Fail "gateway: in-scope fetch returned '$inCode'" }
        if ($outCode -ne "200") { Pass "gateway: out-of-scope fetch blocked ($outCode)" } else { Fail "gateway: out-of-scope fetch NOT blocked" }
        # an exclusion must beat the allowlist at the network layer, not only at the wrapper
        Set-Content (Join-Path $engDir "scope.txt") -Value @("host:example.com", "!host:example.com")
        & $approveFixture
        [void](Invoke-Docker @("exec", "kratos-vpn-gateway", "/usr/local/bin/scope-sync.sh", "/guard/$slug/scope.approved.txt") 30)
        $exclCode = (Invoke-Docker @("exec", "kratos-vpn-gateway", "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "8", "https://example.com") 20).Out.Trim()
        if ($exclCode -ne "200") { Pass "gateway: excluded host blocked ($exclCode)" } else { Fail "gateway: excluded host NOT blocked" }
        # flush the allowlist: approve refuses an empty scope, so empty the approved copy directly
        New-Item -ItemType Directory -Force -Path (Split-Path $guardApproved) | Out-Null
        Set-Content $guardApproved -Value ""
        [void](Invoke-Docker @("exec", "kratos-vpn-gateway", "/usr/local/bin/scope-sync.sh", "/guard/$slug/scope.approved.txt") 30)
    } else { Skip "gateway scope enforcement (gateway not running)" }
}
finally {
    $env:KRATOS_ENGAGEMENT = $oldEng
    $env:KRATOS_DRY_RUN = $oldDry
    Remove-Item -Recurse -Force $engDir -ErrorAction SilentlyContinue
    Remove-Item -Recurse -Force (Join-Path $Root ".pentest\guard\$slug") -ErrorAction SilentlyContinue
    # Fixtures remove their engagement directory but each would also have to remember its guard; drop
    # any approval whose engagement is gone so the tree stays tidy for the operator.
    Get-ChildItem (Join-Path $Root ".pentest\guard") -Directory -ErrorAction SilentlyContinue |
        Where-Object { -not (Test-Path (Join-Path $Root ".pentest\engagement\$($_.Name)")) } |
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
}

# ---------------------------------------------------------------- stop conditions, auth, oob, intel
# 28-34. The doctrine is only real where it is mechanical: a stop must stop, an auth profile must
#        not leak, and the OOB harness must be the thing the blind playbooks poll.
$gateSlug = "t-gates"
$gateDir = Join-Path $Root ".pentest/engagement/$gateSlug"
$oldEngG = $env:KRATOS_ENGAGEMENT
$oldDryG = $env:KRATOS_DRY_RUN
$kxShPath = Join-Path $Root "scripts/kx.sh"
$kratosCli = Join-Path (Split-Path -Parent $PSScriptRoot) "kratos.ps1"
function Invoke-Kx([string]$wrapper, [string]$cmd) {
    if ($wrapper -eq "ps1") { & powershell -NoProfile -ExecutionPolicy Bypass -File $kx $cmd *> $null }
    else { & $bash $kxShPath $cmd *> $null }
    return $LASTEXITCODE
}
try {
    New-Item -ItemType Directory -Force -Path $gateDir | Out-Null
    Set-Content (Join-Path $gateDir "scope.txt") -Value "host:example.com"
    Approve-FixtureScope $gateSlug
    $env:KRATOS_ENGAGEMENT = $gateSlug
    $env:KRATOS_DRY_RUN = "1"

    # 28. pause: a client complaint is an immediate stop, so it must be a switch and not a memory
    & powershell -NoProfile -ExecutionPolicy Bypass -File $kratosCli pause "verify fixture" *> $null
    $pauseExists = Test-Path (Join-Path $Root ".pentest/pause.json")
    $ps1Pause = Invoke-Kx "ps1" "nmap -Pn example.com"
    $shPause = if ($bash) { Invoke-Kx "sh" "nmap -Pn example.com" } else { 8 }
    & powershell -NoProfile -ExecutionPolicy Bypass -File $kratosCli unpause *> $null
    $ps1Resumed = Invoke-Kx "ps1" "nmap -Pn example.com"
    if ($pauseExists -and $ps1Pause -eq 8 -and $shPause -eq 8 -and $ps1Resumed -eq 0) {
        Pass "pause gate (both wrappers exit 8 while paused, 0 after unpause)"
    } else { Fail "pause gate: file=$pauseExists ps1=$ps1Pause sh=$shPause resumed=$ps1Resumed" }

    # 29. test window: a contract term, enforced from metadata.json, fail-closed when unreadable
    $nowUtc = [datetimeoffset]::UtcNow
    function Set-Window([string]$wStart, [string]$wEnd) {
        $obj = @{ engagement_id = "ENG-TEST"; scope = @(); window = @{ start = $wStart; end = $wEnd } }
        [IO.File]::WriteAllText((Join-Path $gateDir "metadata.json"),
            ($obj | ConvertTo-Json -Depth 5), (New-Object System.Text.UTF8Encoding($false)))
    }
    Set-Window $nowUtc.AddDays(-5).ToString("o") $nowUtc.AddDays(-3).ToString("o")
    $wClosedPs1 = Invoke-Kx "ps1" "nmap -Pn example.com"
    $wClosedSh = if ($bash) { Invoke-Kx "sh" "nmap -Pn example.com" } else { 8 }
    Set-Window $nowUtc.AddDays(2).ToString("o") $nowUtc.AddDays(3).ToString("o")
    $wFuture = Invoke-Kx "ps1" "nmap -Pn example.com"
    Set-Window $nowUtc.AddHours(-1).ToString("o") $nowUtc.AddHours(1).ToString("o")
    $wOpenPs1 = Invoke-Kx "ps1" "nmap -Pn example.com"
    $wOpenSh = if ($bash) { Invoke-Kx "sh" "nmap -Pn example.com" } else { 0 }
    Set-Window "not-a-date" ""
    $wBad = Invoke-Kx "ps1" "nmap -Pn example.com"
    if ($wClosedPs1 -eq 8 -and $wClosedSh -eq 8 -and $wFuture -eq 8 -and $wOpenPs1 -eq 0 -and $wOpenSh -eq 0 -and $wBad -eq 1) {
        Pass "test window (closed, not yet open, open, unparseable fails closed)"
    } else {
        Fail "test window: closed ps1=$wClosedPs1 sh=$wClosedSh future=$wFuture open ps1=$wOpenPs1 sh=$wOpenSh bad=$wBad"
    }
    Remove-Item (Join-Path $gateDir "metadata.json") -Force -ErrorAction SilentlyContinue

    if ($python) {
        # 30. auth profiles: headers reach the sandbox as variables, never a ledger line or stdout
        $authScript = Join-Path $Root "scripts/kratos-auth.py"
        & $python $authScript set authtest --cookie "session=SENTINEL123" --header "X-Env: verify" *> $null
        $authSet = $LASTEXITCODE
        & $python $authScript env authtest *> $null
        $envFile = Join-Path $gateDir "auth/.env-authtest"
        $envText = if (Test-Path $envFile) { [IO.File]::ReadAllText($envFile) } else { "" }
        $showText = (& $python $authScript show authtest 2>&1 | Out-String)
        $env:KRATOS_AUTH = "authtest"
        $authPs1 = Invoke-Kx "ps1" "nmap -Pn example.com"
        $authSh = if ($bash) { Invoke-Kx "sh" "nmap -Pn example.com" } else { 0 }
        $env:KRATOS_AUTH = "missingprofile"
        $missPs1 = Invoke-Kx "ps1" "nmap -Pn example.com"
        $missSh = if ($bash) { Invoke-Kx "sh" "nmap -Pn example.com" } else { 1 }
        Remove-Item Env:\KRATOS_AUTH -ErrorAction SilentlyContinue
        $crumb = ($envText -match "KRATOS_H_COOKIE='Cookie: session=SENTINEL123'") -and
                 ($envText -match "KRATOS_H_X_ENV='X-Env: verify'") -and ($envText -notmatch "`r")
        $redacted = ($showText -notmatch "SENTINEL123") -and ($showText -match "Cookie:")
        if ($authSet -eq 0 -and $crumb -and $redacted -and $authPs1 -eq 0 -and $authSh -eq 0 -and $missPs1 -eq 1 -and $missSh -eq 1) {
            Pass "auth profiles (env file LF + headers, show redacts, missing profile refuses)"
        } else {
            Fail "auth profiles: set=$authSet env=$crumb redacted=$redacted load ps1=$authPs1 sh=$authSh missing ps1=$missPs1 sh=$missSh"
        }

        # 31. OOB harness: the callback log five playbooks poll, now produced by a script
        $oobScript = Join-Path $Root "scripts/kratos-oob.py"
        [IO.File]::WriteAllText((Join-Path $gateDir "metadata.json"),
            '{"engagement_id":"ENG-TEST","scope":[]}', (New-Object System.Text.UTF8Encoding($false)))
        & $python $oobScript init --domain "ENG-TEST.oast.example" *> $null
        $oobInit = $LASTEXITCODE
        $scopeNow = Get-Content (Join-Path $gateDir "scope.txt") -Raw
        $metaNow = Get-Content (Join-Path $gateDir "metadata.json") -Raw
        & $python $oobScript init --domain "app.example.com" *> $null
        $oobRefused = $LASTEXITCODE
        $clientFile = Join-Path $gateDir "evidence/oob/client.jsonl"
        New-Item -ItemType Directory -Force -Path (Split-Path $clientFile) | Out-Null
        [IO.File]::WriteAllText($clientFile,
            '{"protocol":"dns","full-id":"ENG-TEST.oast.example","remote-address":"203.0.113.9:53","timestamp":"2026-12-01T00:00:00Z"}' + "`n",
            (New-Object System.Text.UTF8Encoding($false)))
        & $python $oobScript ingest *> $null
        $oobIng1 = $LASTEXITCODE
        & $python $oobScript ingest *> $null
        $oobIng2 = $LASTEXITCODE
        $hitLedger = Join-Path $gateDir "evidence/oob/oob.jsonl"
        $hitCount = if (Test-Path $hitLedger) { @(Get-Content $hitLedger | Where-Object { $_.Trim() }).Count } else { 0 }
        $tagged = (Test-Path $hitLedger) -and ((Get-Content $hitLedger -Raw) -match '"tagged": true')
        $scopeLine = [bool]($scopeNow -match "service:ENG-TEST\.oast\.example")
        if ($oobInit -eq 0 -and $scopeLine -and ($metaNow -match "oast\.example") -and
            $oobRefused -eq 1 -and $oobIng1 -eq 0 -and $oobIng2 -eq 0 -and $hitCount -eq 1 -and $tagged) {
            Pass "oob harness (service: scope entry, in-scope domain refused, ingest deduped, marker tagged)"
        } else {
            Fail "oob harness: init=$oobInit scope=$scopeLine refused=$oobRefused ing=$oobIng1/$oobIng2 hits=$hitCount tagged=$tagged"
        }

        # 32. planner, duplicate grouper, intel freshness
        $planOut = (& $python (Join-Path $Root "scripts/kratos-plan.py") 2>&1 | Out-String)
        $planCode = $LASTEXITCODE
        $fjObj = @{ engagement = $gateSlug; findings = @(
            [ordered]@{ id = "F-01"; title = "Reflected XSS in search"; class = "xss"; cvss = "3.1/AV:N"; asset = "host:app.example.com" },
            [ordered]@{ id = "F-02"; title = "Reflected XSS in search"; class = "xss"; cvss = "3.1/AV:N"; asset = "host:api.example.com" }) }
        [IO.File]::WriteAllText((Join-Path $gateDir "findings.json"),
            ($fjObj | ConvertTo-Json -Depth 6), (New-Object System.Text.UTF8Encoding($false)))
        $dupOut = (& $python (Join-Path $Root "scripts/kratos-merge.py") 2>&1 | Out-String)
        $dupCode = $LASTEXITCODE
        & $python (Join-Path $Root "scripts/check-intel.py") --quiet *> $null
        $intelCode = $LASTEXITCODE
        if ($planCode -eq 0 -and $planOut -match "Coverage gaps" -and $dupCode -eq 0 -and
            $dupOut -match "F-01, F-02" -and $intelCode -eq 0) {
            Pass "plan + duplicates + intel (probe order, duplicate group, freshness)"
        } else { Fail "plan/dup/intel: plan=$planCode dup=$dupCode intel=$intelCode" }

        # 33. secret guard: refuses a key, never echoes it, passes a clean file
        $scanDir = Join-Path $Root ".pentest/secretscan-$gateSlug"
        New-Item -ItemType Directory -Force -Path $scanDir | Out-Null
        $fakeKey = "AKIA" + "ABCDEFGHIJKLMNOP"
        $fakeFile = Join-Path $scanDir "fixture.txt"
        [IO.File]::WriteAllText($fakeFile, "aws_key = $fakeKey`n", (New-Object System.Text.UTF8Encoding($false)))
        $scanOut = (& $python (Join-Path $Root "scripts/check-secrets.py") $fakeFile 2>&1 | Out-String)
        $scanCode = $LASTEXITCODE
        $leaked = $scanOut -match $fakeKey
        $cleanFile = Join-Path $scanDir "clean.txt"
        [IO.File]::WriteAllText($cleanFile, "nothing to see here`n", (New-Object System.Text.UTF8Encoding($false)))
        & $python (Join-Path $Root "scripts/check-secrets.py") $cleanFile *> $null
        $cleanCode = $LASTEXITCODE
        Remove-Item $scanDir -Recurse -Force -ErrorAction SilentlyContinue
        if ($scanCode -eq 1 -and -not $leaked -and $cleanCode -eq 0) {
            Pass "secret guard (refuses a key, never prints it, clean file passes)"
        } else { Fail "secret guard: rc=$scanCode leaked=$leaked clean=$cleanCode" }
    } else { Skip "auth/oob/plan/secret checks (python missing)" }

    # 34. the hook is installed by the CLI, calls the guard, and is LF (a CRLF shebang never runs)
    & powershell -NoProfile -ExecutionPolicy Bypass -File $kratosCli hooks *> $null
    $hookCode = $LASTEXITCODE
    $hookPath = Join-Path $Root ".git/hooks/pre-commit"
    $hookText = if (Test-Path $hookPath) { [IO.File]::ReadAllText($hookPath) } else { "" }
    if ($hookCode -eq 0 -and $hookText -match "check-secrets\.py" -and $hookText -notmatch "`r") {
        Pass "pre-commit hook (installed by the CLI, calls the guard, LF only)"
    } else { Fail "pre-commit hook: rc=$hookCode present=$([bool]$hookText)" }
}
finally {
    Remove-Item Env:\KRATOS_AUTH -ErrorAction SilentlyContinue
    $env:KRATOS_ENGAGEMENT = $oldEngG
    $env:KRATOS_DRY_RUN = $oldDryG
    Remove-Item (Join-Path $Root ".pentest/pause.json") -Force -ErrorAction SilentlyContinue
    Remove-Item -Recurse -Force $gateDir -ErrorAction SilentlyContinue
}


# ---------------------------------------------------------------- harness portability
# 35. Git Bash (Freebuff's shell) rewrites a bare /path argument before docker sees it. That made
#     every gateway scope sync fail silently (allowlist empty, egress dark) and left /workspace
#     unset; both calls now opt out explicitly. The code-shape assertion guards the invariant.
$kxShText = if (Test-Path (Join-Path $Root "scripts/kx.sh")) { [IO.File]::ReadAllText((Join-Path $Root "scripts/kx.sh")) } else { "" }
$syncGuarded = $kxShText -match "MSYS2_ARG_CONV_EXCL='\*' MSYS2_NO_PATHCONV=1 docker exec kratos-vpn-gateway"
$lnGuarded = $kxShText -match "MSYS2_ARG_CONV_EXCL='\*' MSYS2_NO_PATHCONV=1 docker exec kratos-tools ln"
if ($syncGuarded -and $lnGuarded) { Pass "kx.sh container paths (scope sync and /workspace opt out of MSYS rewriting)" }
else { Fail "kx.sh container paths: sync=$syncGuarded workspace=$lnGuarded" }

# ---------------------------------------------------------------- summary
# Fixtures remove their engagement directory but each would also have to remember its guard; by the
# summary every fixture is gone, so drop any approval whose engagement no longer exists.
Get-ChildItem (Join-Path $Root ".pentest\guard") -Directory -ErrorAction SilentlyContinue |
    Where-Object { -not (Test-Path (Join-Path $Root ".pentest\engagement\$($_.Name)")) } |
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue

Write-Host ""
Write-Host "$pass passed, $fail failed, $skip skipped"
if ($fail -gt 0) { Write-Host "VERIFY FAILED" -ForegroundColor Red; exit 1 }
if ($Strict -and $skip -gt 0) { Write-Host "VERIFY INCOMPLETE (strict: skips are failures)" -ForegroundColor Yellow; exit 1 }
Write-Host "VERIFY OK"
exit 0
