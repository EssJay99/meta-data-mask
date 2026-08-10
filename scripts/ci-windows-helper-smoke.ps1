#Requires -Version 5.1
<#
.SYNOPSIS
  Windows CI / lab smoke for the named-pipe OOP helper.

.DESCRIPTION
  Builds the helper crate tests and binary. Runs named-pipe hello smoke via
  cargo test. Never enables live WFP/WG/service flags. Never claims signed.
#>
$ErrorActionPreference = "Stop"

if ($env:OS -ne "Windows_NT") {
  Write-Error "ci-windows-helper-smoke.ps1 must run on Windows."
}

$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

# Explicitly keep host networking untouched.
$env:MDM_HELPER_ALLOW_LIVE_WFP = "0"
$env:MDM_HELPER_ALLOW_LIVE_WG = "0"
$env:MDM_HELPER_ALLOW_LIVE_NFT = "0"
$env:MDM_HELPER_ALLOW_LIVE_SERVICE = "0"
Remove-Item Env:MDM_HELPER_ELEVATED -ErrorAction SilentlyContinue

Write-Host "=== Windows helper named-pipe smoke (non-destructive) ==="
Write-Host "claims_signed=false (no signing in this smoke)"
Write-Host "live network flags forced off"

cargo test -p metadata-mask-system-helper --lib -- --nocapture
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

cargo build -p metadata-mask-system-helper-service
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "Windows helper smoke passed (pipe tests + build; no host network mutation)."
