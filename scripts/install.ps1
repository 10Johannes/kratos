#requires -Version 5.1
<#
Install the Kratos OpenCode plugin.

  .\scripts\install.ps1            # global: %USERPROFILE%\.config\opencode
  .\scripts\install.ps1 -Project   # project: <toolkit>\.opencode

What it does:
  - copies the pentest agents (with the toolkit path substituted)
  - registers <toolkit>/adapters/opencode in opencode.json plugins (with backup)
  - creates pentest.json from the example if missing
#>
param([switch]$Project)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot

if ($Project) {
    $target = Join-Path $Root ".opencode"
} else {
    $target = Join-Path $env:USERPROFILE ".config\opencode"
}

$agentTarget = Join-Path $target "agent"
New-Item -ItemType Directory -Force -Path $agentTarget | Out-Null

# plugin dependencies: a fresh copy/clone has no node_modules, and the local
# plugin cannot load @opencode/plugin without it
$pluginDir = Join-Path $Root "adapters\opencode"
if (-not (Test-Path (Join-Path $pluginDir "node_modules\@opencode\plugin"))) {
    if (Get-Command npm -ErrorAction SilentlyContinue) {
        Write-Host "  ..    installing plugin dependencies (npm install)"
        Push-Location $pluginDir
        try { npm install --no-audit --no-fund | Out-Host } finally { Pop-Location }
        if (-not (Test-Path (Join-Path $pluginDir "node_modules\@opencode\plugin"))) {
            Write-Host "FAIL  plugin dependencies missing - run: cd adapters\opencode; npm install" -ForegroundColor Red
            exit 1
        }
        Write-Host "PASS  plugin dependencies installed"
    } else {
        Write-Host "WARN  npm not found - run 'npm install' in adapters\opencode before starting OpenCode" -ForegroundColor Yellow
    }
} else {
    Write-Host "PASS  plugin dependencies present"
}

# agents: substitute the toolkit root placeholder
Get-ChildItem (Join-Path $Root "adapters\opencode\agent\*.md") | ForEach-Object {
    $text = Get-Content $_.FullName -Raw
    $text = $text.Replace('__KRATOS_ROOT__', $Root)
    [IO.File]::WriteAllText((Join-Path $agentTarget $_.Name), $text, (New-Object System.Text.UTF8Encoding($false)))
}
Write-Host "PASS  agents -> $agentTarget"

# config registration - prefer an existing opencode.jsonc over creating a second file
$jsonPath = Join-Path $target "opencode.json"
$jsoncPath = Join-Path $target "opencode.jsonc"
if (Test-Path $jsoncPath) { $cfgPath = $jsoncPath }
elseif (Test-Path $jsonPath) { $cfgPath = $jsonPath }
else { $cfgPath = $jsonPath }
$pluginPath = (Join-Path $Root "adapters\opencode") -replace '\\', '/'

if (Test-Path $cfgPath) {
    $backup = "$cfgPath.bak.$(Get-Date -Format yyyyMMddHHmmss)"
    Copy-Item $cfgPath $backup
    Write-Host "PASS  backup -> $backup"
    $raw = Get-Content $cfgPath -Raw
    $stripped = ($raw -replace '(?m)^\s*//.*$', '') -replace '/\*[\s\S]*?\*/', ''
    if ($stripped.Trim() -ne $raw.Trim()) {
        Write-Host "WARN  $cfgPath contains comments - they are not preserved on rewrite (backup kept)" -ForegroundColor Yellow
    }
    try {
        $cfg = $stripped | ConvertFrom-Json
        if ($null -eq $cfg) { $cfg = [pscustomobject]@{} }
    } catch {
        Write-Host "FAIL  existing $cfgPath is not parseable - add this manually:" -ForegroundColor Red
        Write-Host "        \"plugins\": [\"$pluginPath\"]" -ForegroundColor Yellow
        exit 1
    }
} else {
    $cfg = [pscustomobject]@{}
}

$plugins = @()
if ($cfg.PSObject.Properties.Name -contains "plugins") { $plugins = @($cfg.plugins) }
if ($plugins -notcontains $pluginPath) { $plugins += $pluginPath }
$cfg | Add-Member -NotePropertyName plugins -NotePropertyValue $plugins -Force
$json = $cfg | ConvertTo-Json -Depth 20
[IO.File]::WriteAllText($cfgPath, $json, (New-Object System.Text.UTF8Encoding($false)))
Write-Host "PASS  plugin registered -> $cfgPath"

# engagement config
$cfgEng = Join-Path $Root "pentest.json"
if (-not (Test-Path $cfgEng)) {
    Copy-Item (Join-Path $Root "pentest.example.json") $cfgEng
    Write-Host "PASS  pentest.json created from example (edit egress.conf if needed)"
} else {
    Write-Host "SKIP  pentest.json already exists"
}

Write-Host ""
Write-Host "Next steps:"
Write-Host "  1. docker compose -f docker/compose.egress.yml up -d   (after images are built)"
Write-Host "  2. .\scripts\egress-check.ps1                           (expect EGRESS HEALTHY)"
Write-Host "  3. Start OpenCode and run /pentest-scan"
