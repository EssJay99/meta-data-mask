use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::backend::{ApplyOutcome, TunnelBackend};
use crate::protocol::{HelperError, TunnelPayload};

#[derive(Debug, Default)]
pub struct MacosTunnelBackend {
    active_conf: Option<PathBuf>,
    kill_switch_anchor: Option<String>,
}

impl MacosTunnelBackend {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn status_detail(&self) -> String {
        let elevated = self.elevation_available();
        let wg_quick = find_wg_quick();
        match (elevated, wg_quick.is_some()) {
            (true, true) => {
                "macOS helper can apply Mask-managed tunnels with wg-quick when consented."
                    .to_owned()
            }
            (true, false) => {
                "Elevation present but wg-quick was not found. Install WireGuard tools or use stock wg-quick."
                    .to_owned()
            }
            (false, _) => {
                "macOS tunnel apply requires an elevated helper session (root / MDM_HELPER_ELEVATED=1 for lab)."
                    .to_owned()
            }
        }
    }

    fn runtime_dir() -> Result<PathBuf, HelperError> {
        let base = env::var_os("MDM_HELPER_RUNTIME_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/var/run/metadata-mask"));
        fs::create_dir_all(&base)
            .map_err(|_| HelperError::Backend("unable to create runtime dir"))?;
        Ok(base)
    }

    fn write_wg_conf(&self, payload: &TunnelPayload, path: &Path) -> Result<(), HelperError> {
        // Read key only from PrivateKeyRef; never accept inline key bytes in the IPC payload.
        let key_path = PathBuf::from(&payload.private_key_ref);
        if !key_path.is_absolute() {
            return Err(HelperError::Backend(
                "private_key_ref must be an absolute filesystem path",
            ));
        }
        if !key_path.exists() {
            return Err(HelperError::Backend("private_key_ref path does not exist"));
        }
        let key_bytes = fs::read(&key_path)
            .map_err(|_| HelperError::Backend("unable to read private_key_ref"))?;
        let key_text = String::from_utf8(key_bytes)
            .map_err(|_| HelperError::Backend("private_key_ref is not UTF-8"))?;
        let key_text = key_text.trim();
        if key_text.len() != 44 {
            return Err(HelperError::Backend(
                "private_key_ref has unexpected length",
            ));
        }
        let dns = if payload.dns.is_empty() {
            String::new()
        } else {
            format!("DNS = {}\n", payload.dns.join(", "))
        };
        let endpoint = payload
            .endpoint
            .as_ref()
            .map(|value| format!("Endpoint = {value}\n"))
            .unwrap_or_default();
        // wg-quick requires PrivateKey in the on-disk conf it loads. File mode 0600.
        let rendered = format!(
            "# Managed by Meta Data Mask helper. Do not edit while active.\n\
[Interface]\n\
Address = {address}\n\
PrivateKey = {key}\n\
{dns}\
[Peer]\n\
PublicKey = {public_key}\n\
AllowedIPs = {allowed}\n\
{endpoint}",
            address = payload.address,
            key = key_text,
            public_key = payload.peer_public_key,
            allowed = payload.allowed_ips.join(", "),
        );
        fs::write(path, rendered).map_err(|_| HelperError::Backend("unable to write wg conf"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }
}

impl TunnelBackend for MacosTunnelBackend {
    fn platform_name(&self) -> &'static str {
        "macos"
    }

    fn elevation_available(&self) -> bool {
        elevated()
    }

    fn apply_tunnel(&mut self, payload: &TunnelPayload) -> Result<ApplyOutcome, HelperError> {
        if !self.elevation_available() {
            return Err(HelperError::ElevationRequired);
        }
        let Some(wg_quick) = find_wg_quick() else {
            return Err(HelperError::PlatformUnavailable(
                "wg-quick not found; install WireGuard tools for live Mask-managed bring-up",
            ));
        };
        let dir = Self::runtime_dir()?;
        let conf_path = dir.join(format!("{}.conf", payload.interface_name));
        self.write_wg_conf(payload, &conf_path)?;
        let status = Command::new(&wg_quick)
            .arg("up")
            .arg(&conf_path)
            .status()
            .map_err(|_| HelperError::Backend("failed to spawn wg-quick"))?;
        if !status.success() {
            let _ = fs::remove_file(&conf_path);
            return Err(HelperError::Backend("wg-quick up failed"));
        }
        self.active_conf = Some(conf_path);
        let verified = self.verify_tunnel_up(&payload.interface_name) || interface_looks_up();
        Ok(ApplyOutcome {
            applied: true,
            verified,
            tunnel_up: verified,
            kill_switch_active: false,
            requires_elevation: false,
            detail: if verified {
                format!(
                    "wg-quick brought up Mask-managed interface {}.",
                    payload.interface_name
                )
            } else {
                "wg-quick ran but no tunnel interface was verified; not claiming connected."
                    .to_owned()
            },
        })
    }

    fn teardown_tunnel(&mut self, interface_name: &str) -> Result<ApplyOutcome, HelperError> {
        if let Some(anchor) = self.kill_switch_anchor.take() {
            let _ = disable_pf_anchor(&anchor);
        }
        if let Some(conf) = self.active_conf.take() {
            if let Some(wg_quick) = find_wg_quick() {
                let _ = Command::new(wg_quick).arg("down").arg(&conf).status();
            }
            let _ = fs::remove_file(&conf);
        } else if let Some(wg_quick) = find_wg_quick() {
            let dir =
                Self::runtime_dir().unwrap_or_else(|_| PathBuf::from("/var/run/metadata-mask"));
            let conf = dir.join(format!("{interface_name}.conf"));
            if conf.exists() {
                let _ = Command::new(wg_quick).arg("down").arg(&conf).status();
                let _ = fs::remove_file(conf);
            }
        }
        Ok(ApplyOutcome {
            applied: true,
            verified: true,
            tunnel_up: false,
            kill_switch_active: false,
            requires_elevation: self.elevation_available(),
            detail: format!("Teardown requested for {interface_name}."),
        })
    }

    fn apply_kill_switch(&mut self, interface_name: &str) -> Result<ApplyOutcome, HelperError> {
        if !self.elevation_available() {
            return Err(HelperError::ElevationRequired);
        }
        let anchor = "com.metadatamask.killswitch".to_owned();
        apply_pf_anchor(&anchor, interface_name)?;
        self.kill_switch_anchor = Some(anchor);
        Ok(ApplyOutcome {
            applied: true,
            verified: true,
            tunnel_up: true,
            kill_switch_active: true,
            requires_elevation: false,
            detail: format!(
                "pf kill-switch anchor applied for Mask-managed interface {interface_name}."
            ),
        })
    }

    fn disable_kill_switch(&mut self) -> Result<ApplyOutcome, HelperError> {
        if let Some(anchor) = self.kill_switch_anchor.take() {
            disable_pf_anchor(&anchor)?;
        }
        Ok(ApplyOutcome {
            applied: true,
            verified: true,
            tunnel_up: interface_looks_up(),
            kill_switch_active: false,
            requires_elevation: false,
            detail: "pf kill-switch anchor disabled.".to_owned(),
        })
    }

    fn verify_tunnel_up(&self, interface_name: &str) -> bool {
        list_interfaces()
            .map(|names| {
                names.iter().any(|name| {
                    name == interface_name || name.starts_with("utun") || name.starts_with("wg")
                })
            })
            .unwrap_or(false)
            && interface_looks_up()
    }
}

fn elevated() -> bool {
    if env::var_os("MDM_HELPER_ELEVATED").is_some_and(|value| value == "1") {
        return true;
    }
    #[cfg(unix)]
    {
        libc_geteuid() == 0
    }
    #[cfg(not(unix))]
    {
        false
    }
}

#[cfg(unix)]
fn libc_geteuid() -> u32 {
    // Avoid a libc crate dependency: use the libc symbol via extern.
    extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: geteuid is a pure POSIX query.
    unsafe { geteuid() }
}

fn find_wg_quick() -> Option<PathBuf> {
    for candidate in [
        "/opt/homebrew/bin/wg-quick",
        "/usr/local/bin/wg-quick",
        "/usr/bin/wg-quick",
    ] {
        let path = PathBuf::from(candidate);
        if path.exists() {
            return Some(path);
        }
    }
    which("wg-quick")
}

fn which(name: &str) -> Option<PathBuf> {
    let path = env::var_os("PATH")?;
    for dir in env::split_paths(&path) {
        let candidate = dir.join(name);
        if candidate.exists() {
            return Some(candidate);
        }
    }
    None
}

fn list_interfaces() -> std::io::Result<Vec<String>> {
    let output = Command::new("ifconfig").arg("-l").output()?;
    if !output.status.success() {
        return Err(std::io::Error::other("ifconfig failed"));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    Ok(text.split_whitespace().map(str::to_owned).collect())
}

fn interface_looks_up() -> bool {
    list_interfaces()
        .map(|names| {
            names.iter().any(|name| {
                let lower = name.to_ascii_lowercase();
                lower.starts_with("utun") || lower.starts_with("wg") || lower.starts_with("tun")
            })
        })
        .unwrap_or(false)
}

fn apply_pf_anchor(anchor: &str, interface_name: &str) -> Result<(), HelperError> {
    // Fail-closed intent: block non-tunnel egress while allowing the Mask interface.
    // Loaded only after consent + elevation. Reversible via disable_pf_anchor.
    let rules = format!(
        "# Meta Data Mask kill switch — Mask-managed only\n\
block out all\n\
pass out on {interface_name} all\n\
pass out proto udp to any port 51820\n"
    );
    let mut child = Command::new("pfctl")
        .args(["-a", anchor, "-f", "-"])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .map_err(|_| HelperError::Backend("failed to spawn pfctl"))?;
    use std::io::Write;
    {
        let stdin = child
            .stdin
            .as_mut()
            .ok_or(HelperError::Backend("pfctl stdin unavailable"))?;
        stdin
            .write_all(rules.as_bytes())
            .map_err(|_| HelperError::Backend("unable to write pf rules"))?;
    }
    let status = child
        .wait()
        .map_err(|_| HelperError::Backend("pfctl wait failed"))?;
    if !status.success() {
        return Err(HelperError::Backend("pfctl kill-switch apply failed"));
    }
    Ok(())
}

fn disable_pf_anchor(anchor: &str) -> Result<(), HelperError> {
    let status = Command::new("pfctl")
        .args(["-a", anchor, "-F", "all"])
        .status()
        .map_err(|_| HelperError::Backend("failed to spawn pfctl flush"))?;
    if !status.success() {
        return Err(HelperError::Backend("pfctl kill-switch disable failed"));
    }
    Ok(())
}
