#requires -Version 5.1
# One-liner entry point: .\kratos.ps1 [command] [args]
& (Join-Path $PSScriptRoot "scripts\kratos.ps1") @args
exit $LASTEXITCODE
