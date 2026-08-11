#Requires -Version 5.1
<#
.SYNOPSIS
  Conditional Windows Authenticode signing hook for CI.

.DESCRIPTION
  If required secrets are missing, exits 0 (skip) and never claims signed.
  When secrets are present, signs and verifies Authenticode Status=Valid.
#>
param(
  [Parameter(Mandatory = $true)]
  [string]$Artifact
)

$ErrorActionPreference = "Stop"

$missing = @()
if (-not $env:MDM_WINDOWS_PFX_BASE64) { $missing += "MDM_WINDOWS_PFX_BASE64" }
if (-not $env:MDM_WINDOWS_PFX_PASSWORD) { $missing += "MDM_WINDOWS_PFX_PASSWORD" }

if ($missing.Count -gt 0) {
  Write-Output "ci-sign-windows: SKIP — secrets not configured: $($missing -join ', ')"
  Write-Output "claims_signed=false (no verify performed)."
  Write-Output "See docs/release-signing.md for required GitHub Actions secrets."
  exit 0
}

if (-not (Test-Path -LiteralPath $Artifact)) {
  Write-Error "ci-sign-windows: artifact missing: $Artifact"
}

$pfxPath = Join-Path $env:TEMP "mdm-ci-sign.pfx"
try {
  [IO.File]::WriteAllBytes($pfxPath, [Convert]::FromBase64String($env:MDM_WINDOWS_PFX_BASE64))
  $signtool = Get-Command signtool.exe -ErrorAction SilentlyContinue
  if (-not $signtool) {
    Write-Error "ci-sign-windows: signtool.exe not found on PATH."
  }
  & signtool.exe sign /f $pfxPath /p $env:MDM_WINDOWS_PFX_PASSWORD /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 $Artifact
  if ($LASTEXITCODE -ne 0) {
    Write-Error "ci-sign-windows: signtool failed."
  }
  $status = (Get-AuthenticodeSignature -FilePath $Artifact).Status
  if ($status -ne "Valid") {
    Write-Error "ci-sign-windows: VERIFY FAILED (Status=$status) — refusing to claim signed."
  }
  Write-Host "ci-sign-windows: Authenticode Valid (claims_signed eligible for this artifact)."
}
finally {
  if (Test-Path -LiteralPath $pfxPath) {
    Remove-Item -LiteralPath $pfxPath -Force -ErrorAction SilentlyContinue
  }
}
