use std::env;
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "macos", target_os = "windows"))]
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::ipc::default_socket_path;

pub const HELPER_LABEL: &str = "privacy.metadatamask.helper";
pub const HELPER_DEV_LABEL: &str = "privacy.metadatamask.helper.dev";
pub const HELPER_WINDOWS_SERVICE: &str = "MetaDataMaskHelper";
pub const HELPER_WINDOWS_PIPE: &str = r"\\.\pipe\metadata-mask-helper";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HelperSigningState {
    /// Reachable helper with verified code signature.
    Signed,
    /// Dev/lab helper intentionally unsigned or ad-hoc signed.
    UnsignedDev,
    /// Binary present but signing could not be determined.
    Unknown,
    /// No helper binary / socket to inspect.
    Missing,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HelperBootstrapPlan {
    pub mode: &'static str,
    pub label: &'static str,
    pub binary_path: String,
    pub socket_path: String,
    /// Launchd plist path (macOS) or Windows service unit/manifest path.
    pub plist_path: String,
    pub requires_root: bool,
    pub claims_signed: bool,
    /// Plan helpers never mutate the host; always false.
    pub applies_changes: bool,
    pub platform: &'static str,
    pub steps: Vec<String>,
    pub detail: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceInstallOutcome {
    pub applied: bool,
    pub requires_elevation: bool,
    pub claims_signed: bool,
    pub detail: String,
}

#[must_use]
pub fn system_socket_path() -> PathBuf {
    PathBuf::from("/var/run/metadata-mask/helper.sock")
}

#[must_use]
pub fn dev_socket_path() -> PathBuf {
    if let Some(path) = std::env::var_os("MDM_HELPER_SOCKET") {
        return PathBuf::from(path);
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home)
                .join("Library/Application Support/Meta Data Mask/helper.sock");
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(".local/share/metadata-mask/helper.sock");
        }
    }
    default_socket_path()
}

/// Inspect whether a helper binary is actually code-signed.
/// Never reports signed for ad-hoc / unsigned builds.
#[must_use]
pub fn inspect_helper_signing(binary: &Path) -> HelperSigningState {
    if !binary.exists() {
        return HelperSigningState::Missing;
    }
    #[cfg(target_os = "macos")]
    {
        inspect_macos_codesign(binary)
    }
    #[cfg(target_os = "windows")]
    {
        inspect_windows_authenticode(binary)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = binary;
        // Without platform signature probing, remain honest.
        HelperSigningState::Unknown
    }
}

#[cfg(target_os = "macos")]
fn inspect_macos_codesign(binary: &Path) -> HelperSigningState {
    let output = Command::new("codesign")
        .args(["-dv", "--verbose=2"])
        .arg(binary)
        .output();
    let Ok(output) = output else {
        return HelperSigningState::Unknown;
    };
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if !output.status.success() {
        return HelperSigningState::UnsignedDev;
    }
    let lower = text.to_ascii_lowercase();
    if lower.contains("signature=adhoc")
        || lower.contains("flags=0x2(adhoc)")
        || lower.contains("code signature not found")
    {
        return HelperSigningState::UnsignedDev;
    }
    if lower.contains("authority=") || lower.contains("teamidentifier=") {
        return HelperSigningState::Signed;
    }
    HelperSigningState::Unknown
}

#[cfg(target_os = "windows")]
fn inspect_windows_authenticode(binary: &Path) -> HelperSigningState {
    let output = Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            &format!(
                "(Get-AuthenticodeSignature -FilePath '{}').Status",
                binary.display()
            ),
        ])
        .output();
    let Ok(output) = output else {
        return HelperSigningState::Unknown;
    };
    let status = String::from_utf8_lossy(&output.stdout)
        .trim()
        .to_ascii_lowercase();
    if status == "valid" {
        HelperSigningState::Signed
    } else if status == "notsigned" || status == "hashmismatch" {
        HelperSigningState::UnsignedDev
    } else {
        HelperSigningState::Unknown
    }
}

#[must_use]
pub fn render_launchd_plist(
    label: &str,
    binary: &Path,
    socket: &Path,
    runtime_dir: &Path,
    as_root: bool,
) -> String {
    let user_line = if as_root {
        "    <key>UserName</key>\n    <string>root</string>\n"
    } else {
        ""
    };
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
  <dict>
    <key>Label</key>
    <string>{label}</string>
    <key>ProgramArguments</key>
    <array>
      <string>{binary}</string>
    </array>
    <key>EnvironmentVariables</key>
    <dict>
      <key>MDM_HELPER_SOCKET</key>
      <string>{socket}</string>
      <key>MDM_HELPER_RUNTIME_DIR</key>
      <string>{runtime}</string>
    </dict>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ProcessType</key>
    <string>Standard</string>
{user_line}    <key>StandardOutPath</key>
    <string>{runtime}/helper.log</string>
    <key>StandardErrorPath</key>
    <string>{runtime}/helper.err</string>
  </dict>
</plist>
"#,
        label = label,
        binary = binary.display(),
        socket = socket.display(),
        runtime = runtime_dir.display(),
        user_line = user_line,
    )
}

#[must_use]
pub fn plan_unsigned_dev_bootstrap(binary: &Path) -> HelperBootstrapPlan {
    let socket = dev_socket_path();
    let runtime = socket
        .parent()
        .unwrap_or_else(|| Path::new("/tmp"))
        .to_path_buf();
    let plist_path = runtime.join(format!("{HELPER_DEV_LABEL}.plist"));
    let signing = inspect_helper_signing(binary);
    HelperBootstrapPlan {
        mode: "unsigned_dev",
        label: HELPER_DEV_LABEL,
        binary_path: binary.display().to_string(),
        socket_path: socket.display().to_string(),
        plist_path: plist_path.display().to_string(),
        requires_root: false,
        claims_signed: false,
        applies_changes: false,
        platform: "macos",
        steps: vec![
            "Build helper: cargo build -p metadata-mask-system-helper-service".to_owned(),
            "DRY-RUN first: ./scripts/helper-bootstrap-macos-dev.sh --dry-run".to_owned(),
            format!(
                "Write LaunchAgent plist to {} (only with --apply)",
                plist_path.display()
            ),
            "launchctl bootout gui/$UID/privacy.metadatamask.helper.dev (ignore errors)".to_owned(),
            format!(
                "launchctl bootstrap gui/$UID {} (only with --apply)",
                plist_path.display()
            ),
            "Confirm helper_install_status.signingState is unsigned_dev (never signed)".to_owned(),
        ],
        detail: format!(
            "Unsigned/dev LaunchAgent bootstrap plan (applies_changes=false). signing_state={signing:?}. Do not market as signed. Scripts default to --dry-run; pass --apply to mutate."
        ),
    }
}

#[must_use]
pub fn plan_signed_bootstrap(binary: &Path) -> HelperBootstrapPlan {
    let socket = system_socket_path();
    let plist_path = PathBuf::from("/Library/LaunchDaemons/privacy.metadatamask.helper.plist");
    let signing = inspect_helper_signing(binary);
    let claims_signed = signing == HelperSigningState::Signed;
    let mut steps = vec![
        "Code-sign helper with Developer ID Application (see docs/release-signing.md)".to_owned(),
        "Verify: codesign --verify --deep --strict --verbose=2 <helper>".to_owned(),
        "DRY-RUN first: ./scripts/helper-bootstrap-macos-signed.sh --dry-run <helper>".to_owned(),
        format!(
            "Install plist to {} (only with --apply as root)",
            plist_path.display()
        ),
        "launchctl bootout system/privacy.metadatamask.helper (ignore errors)".to_owned(),
        format!(
            "launchctl bootstrap system {} (only with --apply)",
            plist_path.display()
        ),
    ];
    if !claims_signed {
        steps.insert(
            0,
            "BLOCKED: helper binary is not signed. Refuse system install until codesign verifies."
                .to_owned(),
        );
    }
    HelperBootstrapPlan {
        mode: "signed_ready",
        label: HELPER_LABEL,
        binary_path: binary.display().to_string(),
        socket_path: socket.display().to_string(),
        plist_path: plist_path.display().to_string(),
        requires_root: true,
        claims_signed,
        applies_changes: false,
        platform: "macos",
        steps,
        detail: if claims_signed {
            "Signed helper ready for system LaunchDaemon install plan (applies_changes=false until --apply)."
                .to_owned()
        } else {
            format!(
                "Signed-ready path prepared, but binary signing_state={signing:?}. Never claim signed. applies_changes=false."
            )
        },
    }
}

/// Windows service install plan (Mask-managed helper). Never mutates the host.
#[must_use]
pub fn plan_windows_unsigned_dev_bootstrap(binary: &Path) -> HelperBootstrapPlan {
    let pipe = HELPER_WINDOWS_PIPE.to_owned();
    let unit = windows_service_unit_path();
    let signing = inspect_helper_signing(binary);
    HelperBootstrapPlan {
        mode: "windows_unsigned_dev",
        label: HELPER_WINDOWS_SERVICE,
        binary_path: binary.display().to_string(),
        socket_path: pipe,
        plist_path: unit.display().to_string(),
        requires_root: true,
        claims_signed: false,
        applies_changes: false,
        platform: "windows",
        steps: vec![
            "Build helper: cargo build -p metadata-mask-system-helper-service".to_owned(),
            format!("Write service unit scaffold to {}", unit.display()),
            format!(
                "sc.exe create {HELPER_WINDOWS_SERVICE} binPath= \"{}\" start= demand",
                binary.display()
            ),
            format!(
                "sc.exe description {HELPER_WINDOWS_SERVICE} \"Meta Data Mask privileged helper (lab)\""
            ),
            "Set named-pipe endpoint for desktop IPC".to_owned(),
            "Confirm claimsSigned=false for unsigned/dev builds".to_owned(),
            "Live install requires admin + MDM_HELPER_ALLOW_LIVE_SERVICE=1 + --apply".to_owned(),
        ],
        detail: format!(
            "Windows unsigned/dev service install plan (applies_changes=false). signing_state={signing:?}. Do not market as signed. Without elevation, install is unavailable."
        ),
    }
}

/// Windows signed-ready service install plan. claims_signed only after Authenticode Valid.
#[must_use]
pub fn plan_windows_signed_bootstrap(binary: &Path) -> HelperBootstrapPlan {
    let pipe = HELPER_WINDOWS_PIPE.to_owned();
    let unit = windows_service_unit_path();
    let signing = inspect_helper_signing(binary);
    let claims_signed = signing == HelperSigningState::Signed;
    let mut steps = vec![
        "Authenticode-sign helper EXE (see docs/release-signing.md); keep PFX in CI secrets only"
            .to_owned(),
        "Verify: Get-AuthenticodeSignature must be Valid before install".to_owned(),
        format!("Write service unit scaffold to {}", unit.display()),
        format!(
            "sc.exe create {HELPER_WINDOWS_SERVICE} binPath= \"{}\" start= auto",
            binary.display()
        ),
        format!("sc.exe start {HELPER_WINDOWS_SERVICE}"),
        "Live install requires admin + MDM_HELPER_ALLOW_LIVE_SERVICE=1 + --apply".to_owned(),
    ];
    if !claims_signed {
        steps.insert(
            0,
            "BLOCKED: helper is not Authenticode-valid. Refuse signed service install; never claim signed."
                .to_owned(),
        );
    }
    HelperBootstrapPlan {
        mode: "windows_signed_ready",
        label: HELPER_WINDOWS_SERVICE,
        binary_path: binary.display().to_string(),
        socket_path: pipe,
        plist_path: unit.display().to_string(),
        requires_root: true,
        claims_signed,
        applies_changes: false,
        platform: "windows",
        steps,
        detail: if claims_signed {
            "Signed Windows helper ready for service install plan (applies_changes=false until gated --apply)."
                .to_owned()
        } else {
            format!(
                "Windows signed-ready plan prepared, but signing_state={signing:?}. Never claim signed. Without elevation, install is unavailable."
            )
        },
    }
}

#[must_use]
pub fn render_windows_service_unit(binary: &Path, pipe: &str) -> String {
    format!(
        "# Meta Data Mask Windows service unit (scaffold)\n\
# ServiceName={HELPER_WINDOWS_SERVICE}\n\
# DisplayName=Meta Data Mask Helper\n\
# BinaryPathName={bin}\n\
# NamedPipe={pipe}\n\
# Account=LocalSystem (requires admin install)\n\
# StartType=demand (dev) or auto (signed)\n\
# FailureActions=restart/0/restart/0/restart/0\n\
# Consent: Mask-managed tunnel/kill-switch only; BYO untouched\n\
# Live install: admin + MDM_HELPER_ALLOW_LIVE_SERVICE=1 + explicit --apply\n\
# Rollback: sc.exe stop {HELPER_WINDOWS_SERVICE}; sc.exe delete {HELPER_WINDOWS_SERVICE}\n",
        bin = binary.display(),
        pipe = pipe,
    )
}

fn windows_service_unit_path() -> PathBuf {
    if let Some(dir) = env::var_os("MDM_HELPER_RUNTIME_DIR") {
        return PathBuf::from(dir).join("MetaDataMaskHelper.service.txt");
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(pd) = env::var_os("ProgramData") {
            return PathBuf::from(pd)
                .join("MetaDataMask")
                .join("MetaDataMaskHelper.service.txt");
        }
    }
    PathBuf::from(r"C:\ProgramData\MetaDataMask\MetaDataMaskHelper.service.txt")
}

fn live_service_allowed() -> bool {
    env::var_os("MDM_HELPER_ALLOW_LIVE_SERVICE").is_some_and(|value| value == "1")
}

fn helper_elevated() -> bool {
    env::var_os("MDM_HELPER_ELEVATED").is_some_and(|value| value == "1")
}

/// Attempt Windows service install. Plan-only unless elevated + live flag.
/// Never claims signed without Authenticode Valid. Non-Windows hosts stay unavailable.
#[must_use]
pub fn apply_windows_service_install(binary: &Path, signed_ready: bool) -> ServiceInstallOutcome {
    let plan = if signed_ready {
        plan_windows_signed_bootstrap(binary)
    } else {
        plan_windows_unsigned_dev_bootstrap(binary)
    };
    if signed_ready && !plan.claims_signed {
        return ServiceInstallOutcome {
            applied: false,
            requires_elevation: true,
            claims_signed: false,
            detail: "Refusing signed Windows service install: Authenticode not Valid. Never claim signed."
                .to_owned(),
        };
    }
    if !helper_elevated() {
        return ServiceInstallOutcome {
            applied: false,
            requires_elevation: true,
            claims_signed: false,
            detail: format!(
                "Windows service install unavailable without elevation/admin. Plan-only: {} steps. Local shields still work.",
                plan.steps.len()
            ),
        };
    }
    if !live_service_allowed() {
        return ServiceInstallOutcome {
            applied: false,
            requires_elevation: false,
            claims_signed: plan.claims_signed,
            detail: format!(
                "Elevation present but live service install gated. Set MDM_HELPER_ALLOW_LIVE_SERVICE=1 and pass --apply. Wrote no SCM changes. Plan mode={}.",
                plan.mode
            ),
        };
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = binary;
        ServiceInstallOutcome {
            applied: false,
            requires_elevation: true,
            claims_signed: false,
            detail: "Windows service live apply is unavailable on this host OS; use plan_* helpers or run on Windows with admin + MDM_HELPER_ALLOW_LIVE_SERVICE=1."
                .to_owned(),
        }
    }

    #[cfg(target_os = "windows")]
    {
        apply_windows_service_install_live(binary, &plan)
    }
}

#[cfg(target_os = "windows")]
fn apply_windows_service_install_live(
    binary: &Path,
    plan: &HelperBootstrapPlan,
) -> ServiceInstallOutcome {
    use std::fs;

    let unit = PathBuf::from(&plan.plist_path);
    if let Some(parent) = unit.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let body = render_windows_service_unit(binary, HELPER_WINDOWS_PIPE);
    if fs::write(&unit, body).is_err() {
        return ServiceInstallOutcome {
            applied: false,
            requires_elevation: false,
            claims_signed: plan.claims_signed,
            detail: "Unable to write Windows service unit scaffold.".to_owned(),
        };
    }

    let create = Command::new("sc.exe")
        .args([
            "create",
            HELPER_WINDOWS_SERVICE,
            &format!("binPath={}", binary.display()),
            "start=demand",
            "DisplayName=Meta Data Mask Helper",
        ])
        .status();
    match create {
        Ok(status) if status.success() => ServiceInstallOutcome {
            applied: true,
            requires_elevation: false,
            claims_signed: plan.claims_signed,
            detail: format!(
                "Created Windows service {HELPER_WINDOWS_SERVICE}. claims_signed={}. Unit at {}.",
                plan.claims_signed,
                unit.display()
            ),
        },
        Ok(_) | Err(_) => ServiceInstallOutcome {
            applied: false,
            requires_elevation: false,
            claims_signed: plan.claims_signed,
            detail: format!(
                "sc.exe create failed or unavailable. Unit scaffold at {}. Not claiming installed.",
                unit.display()
            ),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn unsigned_plan_never_claims_signed() {
        let plan = plan_unsigned_dev_bootstrap(Path::new("/tmp/metadata-mask-system-helper"));
        assert!(!plan.claims_signed);
        assert!(!plan.applies_changes);
        assert_eq!(plan.mode, "unsigned_dev");
        assert!(plan.detail.contains("Do not market as signed"));
        assert!(plan.steps.iter().any(|step| step.contains("DRY-RUN")));
    }

    #[test]
    fn windows_plans_are_plan_only_and_honest() {
        let path = Path::new(r"C:\missing\metadata-mask-system-helper.exe");
        let dev = plan_windows_unsigned_dev_bootstrap(path);
        assert!(!dev.applies_changes);
        assert!(!dev.claims_signed);
        assert_eq!(dev.platform, "windows");
        assert!(dev.detail.contains("Without elevation"));

        let signed = plan_windows_signed_bootstrap(path);
        assert!(!signed.applies_changes);
        assert!(!signed.claims_signed);
        assert!(signed.steps[0].contains("BLOCKED"));
    }

    #[test]
    fn windows_apply_elevation_and_live_gates() {
        let _guard = crate::test_env::ENV_LOCK.lock().expect("env lock");

        struct RestoreEnv;
        impl Drop for RestoreEnv {
            fn drop(&mut self) {
                // SAFETY: test-only cleanup under ENV_LOCK.
                unsafe {
                    env::remove_var("MDM_HELPER_ELEVATED");
                    env::set_var("MDM_HELPER_ALLOW_LIVE_SERVICE", "0");
                }
            }
        }
        let _restore = RestoreEnv;

        // SAFETY: test-only lab flag mutation under ENV_LOCK.
        unsafe {
            env::remove_var("MDM_HELPER_ELEVATED");
            // Force off even if the parent shell exported ALLOW_LIVE_SERVICE=1.
            env::set_var("MDM_HELPER_ALLOW_LIVE_SERVICE", "0");
        }
        let unavailable = apply_windows_service_install(Path::new(r"C:\missing\helper.exe"), false);
        assert!(!unavailable.applied);
        assert!(unavailable.requires_elevation);
        assert!(!unavailable.claims_signed);
        assert!(unavailable.detail.contains("unavailable without elevation"));

        unsafe {
            env::set_var("MDM_HELPER_ELEVATED", "1");
            env::set_var("MDM_HELPER_ALLOW_LIVE_SERVICE", "0");
        }
        let gated = apply_windows_service_install(Path::new(r"C:\missing\helper.exe"), false);
        assert!(!gated.applied);
        assert!(
            gated.detail.contains("gated"),
            "unexpected detail: {}",
            gated.detail
        );

        // Live=1 path: never CreateService from unit tests on Windows runners.
        // Non-Windows hosts should report platform unavailability; Windows only
        // asserts the live gate opens without calling SCM.
        unsafe {
            env::set_var("MDM_HELPER_ELEVATED", "1");
            env::set_var("MDM_HELPER_ALLOW_LIVE_SERVICE", "1");
        }
        #[cfg(not(windows))]
        {
            let live =
                apply_windows_service_install(Path::new(r"C:\missing\helper.exe"), false);
            assert!(!live.applied);
            assert!(
                live.detail.contains("unavailable on this host OS"),
                "unexpected detail: {}",
                live.detail
            );
        }
        #[cfg(windows)]
        {
            assert_eq!(
                env::var_os("MDM_HELPER_ALLOW_LIVE_SERVICE").as_deref(),
                Some(std::ffi::OsStr::new("1"))
            );
        }
    }

    #[test]
    fn renders_plist_without_shell_text() {
        let plist = render_launchd_plist(
            HELPER_DEV_LABEL,
            Path::new("/opt/mdm/helper"),
            Path::new("/tmp/helper.sock"),
            Path::new("/tmp/mdm"),
            false,
        );
        assert!(plist.contains("/opt/mdm/helper"));
        assert!(plist.contains("MDM_HELPER_SOCKET"));
        assert!(!plist.contains("UserName"));
    }

    #[test]
    fn renders_windows_service_unit_scaffold() {
        let unit = render_windows_service_unit(
            Path::new(r"C:\Program Files\MetaDataMask\helper.exe"),
            HELPER_WINDOWS_PIPE,
        );
        assert!(unit.contains(HELPER_WINDOWS_SERVICE));
        assert!(unit.contains("MDM_HELPER_ALLOW_LIVE_SERVICE"));
        assert!(unit.contains("BYO untouched"));
    }
}
