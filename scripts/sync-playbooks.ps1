#requires -Version 5.1
<#
Sync the Kratos playbook library into a Cline and/or Freebuff workspace.

  .\scripts\sync-playbooks.ps1 -Target C:\path\to\engagement-workspace
  .\scripts\sync-playbooks.ps1 -Target . -Harness cline
  .\scripts\sync-playbooks.ps1 -Target . -Harness freebuff -Force

What it writes (idempotent):
  <target>/.cline/skills/<name>/SKILL.md      (Cline; also reads .clinerules/skills)
  <target>/.agents/skills/<name>/SKILL.md     (Freebuff)
  <target>/.clinerules/pentest.md             (Cline always-on rules)
  <target>/AGENTS.md                          (managed kratos block for Freebuff)
  <target>/.agents/mcp.json                   (Freebuff stdio MCP config, generated)

OpenCode does not need this: its plugin registers playbooks as skills at load.
#>
param(
    [string]$Target = ".",
    [ValidateSet("all", "cline", "freebuff")]
    [string]$Harness = "all",
    [switch]$Force,
    # Opt-in only: pin an engagement in the generated MCP config. Off by default because a config
    # that outlives the engagement it names silently writes evidence into the wrong directory.
    [switch]$PinEngagement
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$utf8 = New-Object System.Text.UTF8Encoding($false)

if (-not (Test-Path $Target)) { New-Item -ItemType Directory -Force -Path $Target | Out-Null }
$targetRoot = (Resolve-Path $Target).Path

$dests = @()
if ($Harness -eq "all" -or $Harness -eq "cline") { $dests += (Join-Path $targetRoot ".cline\skills") }
if ($Harness -eq "all" -or $Harness -eq "freebuff") { $dests += (Join-Path $targetRoot ".agents\skills") }
foreach ($d in $dests) { New-Item -ItemType Directory -Force -Path $d | Out-Null }

# ---- playbooks -> skills -------------------------------------------------
$count = 0
foreach ($domain in (Get-ChildItem (Join-Path $Root "playbooks") -Directory | Sort-Object Name)) {
    foreach ($pb in (Get-ChildItem $domain.FullName -Directory | Sort-Object Name)) {
        $skill = Join-Path $pb.FullName "SKILL.md"
        if (-not (Test-Path $skill)) { continue }
        foreach ($destRoot in $dests) {
            $dest = Join-Path $destRoot $pb.Name
            New-Item -ItemType Directory -Force -Path $dest | Out-Null
            Copy-Item $skill (Join-Path $dest "SKILL.md") -Force
            $templates = Join-Path $pb.FullName "templates.md"
            if (Test-Path $templates) { Copy-Item $templates (Join-Path $dest "templates.md") -Force }
            $docs = Join-Path $pb.FullName "docs"
            if (Test-Path $docs) { Copy-Item $docs (Join-Path $dest "docs") -Recurse -Force }
        }
        $count++
    }
}
Write-Host "PASS  synced $count playbooks to $($dests.Count) skills director$(if ($dests.Count -eq 1) { 'y' } else { 'ies' })"

# ---- Cline rules ---------------------------------------------------------
if ($Harness -eq "all" -or $Harness -eq "cline") {
    $rulesDir = Join-Path $targetRoot ".clinerules"
    New-Item -ItemType Directory -Force -Path $rulesDir | Out-Null
    $rulesFile = Join-Path $rulesDir "pentest.md"
    if ($Force -or -not (Test-Path $rulesFile)) {
        $toolkit = $Root
        $rules = @"
# Kratos pentest rules (always on)

Playbooks: $toolkit\playbooks ($count SKILL.md files; skills are synced into .cline/skills/).

1. Read `playbooks/_meta/engagement-start/SKILL.md` and `playbooks/_meta/engagement-conventions/SKILL.md` before any phase.
2. Follow the matching `playbooks/<domain>/<name>/SKILL.md` phases in order. Do not improvise commands the playbook does not contain.
3. EVERY target-touching command must go through the kx wrapper:
   `"$toolkit\scripts\kx.ps1" "<command>"`
   That enforces scope + egress and runs the command inside kratos-tools. Never run nmap/ffuf/sqlmap/etc. on the host.
4. Scope: only targets in the engagement `scope.txt` (managed by the toolkit). If a path leaves scope, stop and report it.
5. Proof first: default to benign markers (`pwned-<engagement_id>`, `whoami`, `--banner`/`--dbs`, marker `.txt` uploads) - cheapest proof, not a ceiling. Continue beyond the marker when the finding requires it and the target is in scope; record blast radius and rollback.
6. Evidence: save request/response + tool logs under `.pentest/engagement/<slug>/evidence/`, append findings to `findings.md`.
7. Egress: run `"$toolkit\scripts\egress-check.ps1"` before active phases; if unhealthy, stop and do not test.
8. Authorized engagements only. Do not touch out-of-scope assets, other users' data, or shared infrastructure for exploitation.

Note: Cline Skills is experimental - enable Settings -> Features -> Enable Skills.
"@
        [IO.File]::WriteAllText($rulesFile, $rules, $utf8)
        Write-Host "PASS  Cline rules -> $rulesFile"
    } else {
        Write-Host "SKIP  Cline rules already exist (use -Force to overwrite)"
    }
}

# ---- Freebuff AGENTS.md managed block -----------------------------------
if ($Harness -eq "all" -or $Harness -eq "freebuff") {
    $agentsFile = Join-Path $targetRoot "AGENTS.md"
    $toolkit = $Root
    $block = @"
<!-- kratos:begin -->
# Kratos engagement instructions

Toolkit: $toolkit` - playbook library synced to `.agents/skills/`.

1. Read $toolkit\playbooks\_meta\engagement-start\SKILL.md` and `engagement-conventions\SKILL.md` first.
2. Follow $toolkit\playbooks\<domain>\<name>\SKILL.md` phases in order.
3. Run every target-touching command through the kx wrapper: "$toolkit\scripts\kx.ps1" "<command>" (PowerShell); powershell.exe -NoProfile -File "$toolkit\scripts\kx.ps1" "<command>" (Git Bash on Windows); "$($toolkit -replace '\\','/')/scripts/kx.sh" "<command>" (bash). It enforces scope + egress and runs the command inside kratos-tools. Never run tools on the host.
4. Only touch targets in the engagement scope; default to proof-first markers and continue as the finding and scope require; record blast radius and rollback before destructive actions. DoS/availability attacks are excluded by design.
5. Artifacts under `.pentest/engagement/<slug>/`; evidence in `evidence/`.
6. Check egress before active phases: $toolkit\scripts\egress-check.ps1`. If unhealthy, stop.
7. Authorized engagements only.
<!-- kratos:end -->
"@
    if (Test-Path $agentsFile) {
        $existing = [IO.File]::ReadAllText($agentsFile, [Text.Encoding]::UTF8)
        $pattern = '(?s)<!-- kratos:begin -->.*?<!-- kratos:end -->'
        if ($existing -match $pattern) {
            $updated = [regex]::Replace($existing, $pattern, $block.TrimEnd())
            [IO.File]::WriteAllText($agentsFile, $updated, $utf8)
            Write-Host "PASS  AGENTS.md kratos block updated"
        } else {
            [IO.File]::AppendAllText($agentsFile, "`r`n`r`n" + $block, $utf8)
            Write-Host "PASS  AGENTS.md kratos block appended"
        }
    } else {
        [IO.File]::WriteAllText($agentsFile, $block, $utf8)
        Write-Host "PASS  AGENTS.md created"
    }
}

# ---- Freebuff MCP config (generated; gitignored) --------------------------
# Freebuff's CLI reads .agents/mcp.json (Desktop uses Settings -> MCP / Connectors instead).
# The file holds an absolute path, so it is generated per workspace and never committed.
if ($Harness -eq "all" -or $Harness -eq "freebuff") {
    $mcpFile = Join-Path $targetRoot ".agents\mcp.json"
    $mcpPath = (Join-Path $Root "adapters\mcp\kratos_mcp.py") -replace '\\', '/'
    # No engagement pin by default (1.4): an env KRATOS_ENGAGEMENT baked into a long-lived config
    # keeps writing evidence into that engagement after the operator has moved on. The pin is
    # explicit only (-PinEngagement), and the freshness check reports a mismatch when one exists.
    $mcpSlug = ""
    if ($PinEngagement) { $mcpSlug = $env:KRATOS_ENGAGEMENT }
    if ($mcpSlug) {
        $mcpJson = @"
{
  "mcpServers": {
    "kratos": {
      "command": "python",
      "args": ["$mcpPath"],
      "env": { "KRATOS_ENGAGEMENT": "$mcpSlug" }
    }
  }
}
"@
        [IO.File]::WriteAllText($mcpFile, $mcpJson + "`n", $utf8)
        Write-Host "PASS  MCP config -> $mcpFile (pinned to engagement: $mcpSlug)"
    } else {
        $mcpJson = @"
{
  "mcpServers": {
    "kratos": {
      "command": "python",
      "args": ["$mcpPath"]
    }
  }
}
"@
        [IO.File]::WriteAllText($mcpFile, $mcpJson + "`n", $utf8)
        Write-Host "PASS  MCP config -> $mcpFile (no engagement pin)"
    }
}

Write-Host ""
Write-Host "Next:"
Write-Host "  Cline:    open the workspace, enable Settings -> Features -> Enable Skills, then type / and pick a skill"
Write-Host "  Freebuff: run 'freebuff' in the workspace (reads AGENTS.md + .agents/skills)"
