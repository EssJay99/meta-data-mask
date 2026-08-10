# Build Windows Meta Data Mask installers on a Windows host.
# Production Authenticode material must come from CI secrets — never the repo.
# Default: package only. Signing runs only when PFX secrets are present AND Status=Valid.
$ErrorActionPreference = "Stop"

if ($env:OS -ne "Windows_NT") {
  Write-Error "package-windows.ps1 must run on Windows."
}

$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

Write-Host "Building frontend…"
npm run build

Write-Host "Building Tauri Windows bundles…"
Set-Location (Join-Path $Root "apps/desktop")
npm run tauri -- build --bundles msi,nsis
Set-Location $Root

$BundleRoot = Join-Path $Root "apps/desktop/src-tauri/target/release/bundle"
$Msi = Get-ChildItem -Path (Join-Path $BundleRoot "msi") -Filter *.msi -ErrorAction SilentlyContinue |
  Select-Object -First 1 -ExpandProperty FullName
$Nsis = Get-ChildItem -Path (Join-Path $BundleRoot "nsis") -Filter *.exe -ErrorAction SilentlyContinue |
  Select-Object -First 1 -ExpandProperty FullName
$Helper = Get-ChildItem -Path (Join-Path $Root "target/release") -Filter "metadata-mask-system-helper.exe" -ErrorAction SilentlyContinue |
  Select-Object -First 1 -ExpandProperty FullName

Write-Host ""
Write-Host "=== Package artifacts (unsigned until verify) ==="
Write-Host "  bundle_root: $BundleRoot"
Write-Host "  msi:         $(if ($Msi) { $Msi } else { '(not found)' })"
Write-Host "  nsis:        $(if ($Nsis) { $Nsis } else { '(not found)' })"
Write-Host "  helper_bin:  $(if ($Helper) { $Helper } else { '(not found — cargo build -p metadata-mask-system-helper-service --release)' })"
Write-Host ""
Write-Host "Sign hook expects one of:"
Write-Host "  pwsh ./scripts/ci-sign-windows.ps1 -Artifact <msi|nsis|helper>"
Write-Host ""

$SignTarget = $env:MDM_SIGN_ARTIFACT
if (-not $SignTarget) { $SignTarget = $Msi }
if (-not $SignTarget) { $SignTarget = $Nsis }

if ($env:MDM_WINDOWS_PFX_BASE64) {
  if (-not $SignTarget -or -not (Test-Path -LiteralPath $SignTarget)) {
    Write-Host "Windows signing secrets present but no artifact at MDM_SIGN_ARTIFACT / default MSI/NSIS path."
    Write-Host "claims_signed=false (package complete; sign skipped)."
    exit 0
  }
  Write-Host "Secrets present — invoking conditional sign hook for: $SignTarget"
  & (Join-Path $Root "scripts/ci-sign-windows.ps1") -Artifact $SignTarget
} else {
  Write-Host "Signing skipped (MDM_WINDOWS_PFX_BASE64 unset). claims_signed=false"
  Write-Host "See docs/release-signing.md for required secrets and artifact paths."
}
