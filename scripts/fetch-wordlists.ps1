#requires -Version 5.1
<#
Fetch the curated wordlists into docker/wordlists/ (mounted at /opt/wordlists).
Run automatically by `kratos up` when common.txt is missing.

  .\scripts\fetch-wordlists.ps1          # required + recommended lists
  .\scripts\fetch-wordlists.ps1 -Core    # only the two required by playbooks

URLs verified 2026-11-08. Each file is independent: one 404 does not stop the rest.
#>
param([switch]$Core)

$ErrorActionPreference = "Continue"
$Root = Split-Path -Parent $PSScriptRoot
$dest = Join-Path $Root "docker\wordlists"
New-Item -ItemType Directory -Force -Path $dest | Out-Null

$base = "https://raw.githubusercontent.com/danielmiessler/SecLists/master"
$files = @(
    @{ name = "common.txt";                  url = "$base/Discovery/Web-Content/common.txt";                                   required = $true },
    @{ name = "passwords-500.txt";           url = "$base/Passwords/Common-Credentials/500-worst-passwords.txt";             required = $true },
    @{ name = "raft-medium-directories.txt"; url = "$base/Discovery/Web-Content/raft-medium-directories.txt";                 required = $false },
    @{ name = "raft-large-directories.txt";  url = "$base/Discovery/Web-Content/raft-large-directories.txt";                  required = $false },
    @{ name = "subdomains-5000.txt";         url = "$base/Discovery/DNS/subdomains-top1million-5000.txt";                     required = $false },
    @{ name = "usernames-shortlist.txt";     url = "$base/Usernames/top-usernames-shortlist.txt";                             required = $false }
)
if ($Core) { $files = @($files | Where-Object { $_.required }) }

$curl = (Get-Command curl.exe -ErrorAction SilentlyContinue)
if (-not $curl) { $curl = (Get-Command curl -ErrorAction SilentlyContinue) }
if (-not $curl) { Write-Host "FAIL  curl not found"; exit 1 }

$missingRequired = 0
foreach ($f in $files) {
    $out = Join-Path $dest $f.name
    if ((Test-Path $out) -and ((Get-Item $out).Length -gt 100)) {
        Write-Host ("SKIP  {0} (already present, {1:N0} bytes)" -f $f.name, (Get-Item $out).Length)
        continue
    }
    & $curl.Source -fsSL --max-time 180 -o $out $f.url
    $ok = ($LASTEXITCODE -eq 0) -and (Test-Path $out) -and ((Get-Item $out).Length -gt 100)
    if ($ok) {
        Write-Host ("PASS  {0} ({1:N0} bytes)" -f $f.name, (Get-Item $out).Length)
    } else {
        Remove-Item $out -ErrorAction SilentlyContinue
        if ($f.required) { Write-Host "FAIL  $($f.name) (required)"; $missingRequired++ }
        else { Write-Host "WARN  $($f.name) (optional)" }
    }
}

Write-Host ""
if ($missingRequired -gt 0) { Write-Host "WORDLISTS INCOMPLETE"; exit 1 }
Write-Host "WORDLISTS OK -> $dest"
exit 0
