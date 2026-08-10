#Requires -Version 5.1
<#
.SYNOPSIS
  Windows Meta Data Mask helper service bootstrap (plan-first).

.DESCRIPTION
  Defaults to -DryRun (plan-only). Live SCM mutation requires:
    - Administrator elevation
    - MDM_HELPER_ALLOW_LIVE_SERVICE=1
    - -Apply

  Never claims signed unless Get-AuthenticodeSignature Status is Valid.
#>
param(
  [switch]$DryRun,
  [switch]$Apply,
  [switch]$SignedReady,
  [string]$Binary = "metadata-mask-system-helper.exe"
)

$ErrorActionPreference = "Stop"
$ServiceName = "MetaDataMaskHelper"
$Pipe = "\\.\pipe\metadata-mask-helper"
$UnitDir = if ($env:MDM_HELPER_RUNTIME_DIR) {
  $env:MDM_HELPER_RUNTIME_DIR
} elseif ($env:ProgramData) {
  Join-Path $env:ProgramData "MetaDataMask"
} else {
  "C:\ProgramData\MetaDataMask"
}
$UnitPath = Join-Path $UnitDir "MetaDataMaskHelper.service.txt"

if (-not $Apply) {
  $DryRun = $true
}
if ($DryRun -and $Apply) {
  Write-Error "Pass either -DryRun (default) or -Apply, not both."
}

function Test-IsAdmin {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  $principal = New-Object Security.Principal.WindowsPrincipal($id)
  return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

$claimsSigned = $false
if (Test-Path -LiteralPath $Binary) {
  try {
    $sig = Get-AuthenticodeSignature -FilePath $Binary
    if ($sig.Status -eq "Valid") {
      $claimsSigned = $true
    }
  } catch {
    $claimsSigned = $false
  }
}

$mode = if ($SignedReady) { "windows_signed_ready" } else { "windows_unsigned_dev" }
Write-Host "=== Meta Data Mask Windows helper service bootstrap ==="
Write-Host "mode: $mode"
Write-Host "binary: $Binary"
Write-Host "claims_signed: $claimsSigned"
Write-Host "applies_changes: $(-not $DryRun)"
Write-Host "pipe: $Pipe"
Write-Host "unit: $UnitPath"
Write-Host ""
Write-Host "Plan steps:"
Write-Host "  1. Write service unit scaffold to $UnitPath"
Write-Host "  2. sc.exe create $ServiceName binPath= `"$Binary`" start= demand"
Write-Host "  3. Confirm named-pipe IPC endpoint $Pipe"
if ($SignedReady -and -not $claimsSigned) {
  Write-Host "  BLOCKED: Authenticode not Valid — refuse signed install; never claim signed."
}
Write-Host "  Live: admin + MDM_HELPER_ALLOW_LIVE_SERVICE=1 + -Apply"
Write-Host ""

if ($DryRun) {
  Write-Host "DRY-RUN complete. No Service Control Manager changes."
  exit 0
}

if (-not (Test-IsAdmin)) {
  Write-Error "Windows service -Apply requires Administrator elevation. Install unavailable."
}

if ($env:MDM_HELPER_ALLOW_LIVE_SERVICE -ne "1") {
  Write-Error "Live service install gated. Set MDM_HELPER_ALLOW_LIVE_SERVICE=1 then re-run -Apply."
}

if ($SignedReady -and -not $claimsSigned) {
  Write-Error "REFUSING INSTALL: Authenticode not Valid. Never claim signed."
}

if (-not (Test-Path -LiteralPath $Binary)) {
  Write-Error "Helper binary not found: $Binary"
}

New-Item -ItemType Directory -Force -Path $UnitDir | Out-Null
@"
# Meta Data Mask Windows service unit (scaffold)
# ServiceName=$ServiceName
# BinaryPathName=$Binary
# NamedPipe=$Pipe
# Consent: Mask-managed only; BYO untouched
"@ | Set-Content -LiteralPath $UnitPath -Encoding UTF8

& sc.exe create $ServiceName "binPath=$Binary" start= demand DisplayName= "Meta Data Mask Helper"
if ($LASTEXITCODE -ne 0) {
  Write-Error "sc.exe create failed. Unit scaffold at $UnitPath. Not claiming installed."
}

Write-Host "Windows helper service created (-Apply)."
Write-Host "claims_signed=$claimsSigned"
Write-Host "Rollback: sc.exe stop $ServiceName; sc.exe delete $ServiceName"
