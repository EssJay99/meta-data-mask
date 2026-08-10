use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use metadata_mask_license::{
    verify_license_against_trust, LicenseClaims, LicenseTrustSet, VerifiedLicense,
};
use serde::Serialize;
use tauri::{AppHandle, Manager};

const MAX_LICENSE_BYTES: usize = 16 * 1024;
const LICENSE_PUBLIC_KEY: &[u8; 32] = include_bytes!(env!("MDM_LICENSE_PUBLIC_KEY_FILE"));
const LICENSE_PUBLIC_KEY_FINGERPRINT: &str = env!("MDM_LICENSE_PUBLIC_KEY_FINGERPRINT");
const ROTATION_ENABLED_FLAG: &str = env!("MDM_LICENSE_ROTATION_ENABLED");
const PREVIOUS_PUBLIC_KEY_FINGERPRINT: &str = env!("MDM_LICENSE_PREVIOUS_PUBLIC_KEY_FINGERPRINT");
const PREVIOUS_VALID_UNTIL_UNIX: u64 = parse_u64(env!("MDM_LICENSE_PREVIOUS_VALID_UNTIL_UNIX"));
const PREVIOUS_PUBLIC_KEY: &[u8; 32] = include_bytes!(env!("MDM_LICENSE_PREVIOUS_PUBLIC_KEY_FILE"));

fn rotation_enabled() -> bool {
    ROTATION_ENABLED_FLAG == "1"
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LicenseStatusDto {
    state: &'static str,
    detail: String,
    license_id: Option<String>,
    issued_at_unix: Option<u64>,
    device_limit: Option<u8>,
    local_features_perpetual: bool,
    vpn_entitlement: &'static str,
    public_key_fingerprint: &'static str,
    matched_kid: Option<String>,
    matched_current: Option<bool>,
    rotation_window_open: bool,
    previous_public_key_fingerprint: Option<&'static str>,
    previous_valid_until_unix: Option<u64>,
}

#[tauri::command]
pub(crate) fn license_status(app: AppHandle) -> LicenseStatusDto {
    match read_and_verify(&app) {
        Ok(Some(verified)) => active_status(verified),
        Ok(None) => unlicensed_status(),
        Err(error) => LicenseStatusDto {
            state: "invalid",
            detail: error,
            license_id: None,
            issued_at_unix: None,
            device_limit: None,
            local_features_perpetual: false,
            vpn_entitlement: "separate_optional_subscription",
            public_key_fingerprint: LICENSE_PUBLIC_KEY_FINGERPRINT,
            matched_kid: None,
            matched_current: None,
            rotation_window_open: rotation_window_open(now_unix()),
            previous_public_key_fingerprint: previous_fingerprint(),
            previous_valid_until_unix: previous_valid_until(),
        },
    }
}

#[tauri::command]
pub(crate) fn activate_license(
    app: AppHandle,
    encoded_license: String,
) -> Result<LicenseStatusDto, String> {
    if encoded_license.is_empty() || encoded_license.len() > MAX_LICENSE_BYTES {
        return Err("license text is empty or exceeds the size limit".to_owned());
    }
    let verified = verify_encoded(&encoded_license)?;
    let path = license_file_path(&app)?;
    atomic_private_write(&path, encoded_license.as_bytes())?;
    Ok(active_status(verified))
}

#[tauri::command]
pub(crate) fn deactivate_local_license(app: AppHandle) -> Result<LicenseStatusDto, String> {
    let path = license_file_path(&app)?;
    match fs::remove_file(path) {
        Ok(()) => Ok(license_status(app)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(license_status(app)),
        Err(error) => Err(format!("unable to remove local license: {error}")),
    }
}

fn read_and_verify(app: &AppHandle) -> Result<Option<VerifiedLicense>, String> {
    let path = license_file_path(app)?;
    let encoded = match fs::read_to_string(path) {
        Ok(encoded) => encoded,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("unable to read local license: {error}")),
    };
    if encoded.len() > MAX_LICENSE_BYTES {
        return Err("stored license exceeds the size limit".to_owned());
    }
    verify_encoded(&encoded).map(Some)
}

fn verify_encoded(encoded: &str) -> Result<VerifiedLicense, String> {
    verify_license_against_trust(encoded, &trust_set(), now_unix())
        .map_err(|error| format!("license verification failed: {error}"))
}

fn trust_set() -> LicenseTrustSet {
    if rotation_enabled() {
        LicenseTrustSet::with_previous(
            *LICENSE_PUBLIC_KEY,
            *PREVIOUS_PUBLIC_KEY,
            PREVIOUS_VALID_UNTIL_UNIX,
        )
    } else {
        LicenseTrustSet::current_only(*LICENSE_PUBLIC_KEY)
    }
}

fn unlicensed_status() -> LicenseStatusDto {
    LicenseStatusDto {
        state: "unlicensed",
        detail:
            "No perpetual app license is stored. Local verification works offline after activation."
                .to_owned(),
        license_id: None,
        issued_at_unix: None,
        device_limit: None,
        local_features_perpetual: false,
        vpn_entitlement: "separate_optional_subscription",
        public_key_fingerprint: LICENSE_PUBLIC_KEY_FINGERPRINT,
        matched_kid: None,
        matched_current: None,
        rotation_window_open: rotation_window_open(now_unix()),
        previous_public_key_fingerprint: previous_fingerprint(),
        previous_valid_until_unix: previous_valid_until(),
    }
}

fn active_status(verified: VerifiedLicense) -> LicenseStatusDto {
    let claims: LicenseClaims = verified.claims;
    let issuer = if verified.matched_current {
        format!("current issuer {}", verified.matched_kid)
    } else {
        format!(
            "previous issuer {} (rotation window open until {})",
            verified.matched_kid, PREVIOUS_VALID_UNTIL_UNIX
        )
    };
    LicenseStatusDto {
        state: "active",
        detail: format!(
            "Perpetual app license verified locally against {issuer}. No recurring check is required for local features."
        ),
        license_id: Some(claims.license_id.to_string()),
        issued_at_unix: Some(claims.issued_at_unix),
        device_limit: Some(claims.device_limit),
        local_features_perpetual: true,
        vpn_entitlement: "separate_optional_subscription",
        public_key_fingerprint: LICENSE_PUBLIC_KEY_FINGERPRINT,
        matched_kid: Some(verified.matched_kid),
        matched_current: Some(verified.matched_current),
        rotation_window_open: rotation_window_open(now_unix()),
        previous_public_key_fingerprint: previous_fingerprint(),
        previous_valid_until_unix: previous_valid_until(),
    }
}

fn previous_fingerprint() -> Option<&'static str> {
    if rotation_enabled() && !PREVIOUS_PUBLIC_KEY_FINGERPRINT.is_empty() {
        Some(PREVIOUS_PUBLIC_KEY_FINGERPRINT)
    } else {
        None
    }
}

fn previous_valid_until() -> Option<u64> {
    if rotation_enabled() {
        Some(PREVIOUS_VALID_UNTIL_UNIX)
    } else {
        None
    }
}

fn rotation_window_open(now_unix: u64) -> bool {
    match previous_valid_until() {
        Some(valid_until) => now_unix <= valid_until,
        None => false,
    }
}

fn license_file_path(app: &AppHandle) -> Result<PathBuf, String> {
    app.path()
        .app_data_dir()
        .map(|directory| directory.join("license.json"))
        .map_err(|error| format!("unable to resolve app data directory: {error}"))
}

fn atomic_private_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "license path has no parent".to_owned())?;
    fs::create_dir_all(parent).map_err(|error| format!("unable to create app data: {error}"))?;
    let temporary = path.with_extension("json.tmp");
    fs::write(&temporary, bytes)
        .map_err(|error| format!("unable to write temporary license: {error}"))?;
    set_private_permissions(&temporary)?;
    replace_file(&temporary, path)?;
    set_private_permissions(path)
}

fn replace_file(temporary: &Path, destination: &Path) -> Result<(), String> {
    match fs::rename(temporary, destination) {
        Ok(()) => Ok(()),
        Err(_) if destination.exists() => {
            fs::remove_file(destination)
                .map_err(|error| format!("unable to replace previous license: {error}"))?;
            fs::rename(temporary, destination)
                .map_err(|error| format!("unable to install replacement license: {error}"))
        }
        Err(error) => Err(format!("unable to store license: {error}")),
    }
}

#[cfg(unix)]
fn set_private_permissions(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|error| format!("unable to set private license permissions: {error}"))
}

#[cfg(not(unix))]
fn set_private_permissions(_path: &Path) -> Result<(), String> {
    Ok(())
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

const fn parse_u64(value: &str) -> u64 {
    let bytes = value.as_bytes();
    let mut result = 0_u64;
    let mut index = 0;
    while index < bytes.len() {
        let digit = bytes[index];
        if digit < b'0' || digit > b'9' {
            return 0;
        }
        result = result * 10 + (digit - b'0') as u64;
        index += 1;
    }
    result
}
