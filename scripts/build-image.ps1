param(
    [ValidateSet("core", "full")]
    [string]$Profile = "core"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Push-Location $Root
try {
    Write-Host "[build] kratos-tools:$Profile-v1 (this can take 30-60+ min on first run)"
    docker build -t "kratos-tools:$Profile-v1" --build-arg "PROFILE=$Profile" docker
    if ($LASTEXITCODE -ne 0) { throw "tools image build failed" }

    Write-Host "[build] kratos-vpn-gateway:v1"
    docker build -t "kratos-vpn-gateway:v1" docker/gateway
    if ($LASTEXITCODE -ne 0) { throw "gateway image build failed" }

    Write-Host "[build] OK: kratos-tools:$Profile-v1 + kratos-vpn-gateway:v1"
}
finally {
    Pop-Location
}
