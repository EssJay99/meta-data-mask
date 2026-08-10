use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use crate::backend::{ApplyOutcome, TunnelBackend};
use crate::protocol::{HelperError, TunnelPayload};

/// Linux foundations: nftables rule planning + gated live apply.
/// Live `nft -f` only when elevated and `MDM_HELPER_ALLOW_LIVE_NFT=1`.
#[derive(Debug, Default)]
pub struct LinuxTunnelBackend {
    active_iface: Option<String>,
    kill_switch_table: Option<String>,
}

impl LinuxTunnelBackend {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn status_detail(&self) -> String {
        if !self.elevation_available() {
            return "Linux Mask-managed apply requires an elevated helper. Local shields still work with any VPN or none."
                .to_owned();
        }
        match (live_wg_allowed(), live_nft_allowed()) {
            (true, true) => {
                "Linux helper elevated with MDM_HELPER_ALLOW_LIVE_WG=1 and MDM_HELPER_ALLOW_LIVE_NFT=1; consented Mask-managed live apply is available."
                    .to_owned()
            }
            (true, false) => {
                "Linux helper elevated with live wg-quick enabled; nftables stays check/plan unless MDM_HELPER_ALLOW_LIVE_NFT=1."
                    .to_owned()
            }
            (false, true) => {
                "Linux helper elevated with live nftables enabled; wg-quick stays plan-only unless MDM_HELPER_ALLOW_LIVE_WG=1."
                    .to_owned()
            }
            (false, false) => {
                "Linux helper elevated: default is plan/check only. Set MDM_HELPER_ALLOW_LIVE_WG=1 and/or MDM_HELPER_ALLOW_LIVE_NFT=1 for gated live apply."
                    .to_owned()
            }
        }
    }

    #[must_use]
    pub fn render_nft_kill_switch(interface_name: &str) -> String {
        format!(
            "# Meta Data Mask kill switch — Mask-managed only\n\
table inet mdm_killswitch {{\n\
  chain output {{\n\
    type filter hook output priority 0; policy drop;\n\
    oifname \"{interface_name}\" accept\n\
    udp dport 51820 accept\n\
    ct state established,related accept\n\
  }}\n\
}}\n"
        )
    }

    fn runtime_dir() -> Result<PathBuf, HelperError> {
        let base = env::var_os("MDM_HELPER_RUNTIME_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/var/run/metadata-mask"));
        fs::create_dir_all(&base)
            .map_err(|_| HelperError::Backend("unable to create runtime dir"))?;
        Ok(base)
    }
}

impl TunnelBackend for LinuxTunnelBackend {
    fn platform_name(&self) -> &'static str {
        "linux"
    }

    fn elevation_available(&self) -> bool {
        elevated()
    }

    fn apply_tunnel(&mut self, payload: &TunnelPayload) -> Result<ApplyOutcome, HelperError> {
        if !self.elevation_available() {
            return Err(HelperError::ElevationRequired);
        }
        let dir = Self::runtime_dir()?;
        let plan_path = dir.join(format!("{}.apply.plan", payload.interface_name));
        let body = format!(
            "# Planned Mask-managed bring-up (not applied unless live tools + flags allow)\n\
interface={}\n\
address={}\n\
endpoint={}\n\
private_key_ref={}\n",
            payload.interface_name,
            payload.address,
            payload.endpoint.clone().unwrap_or_default(),
            payload.private_key_ref
        );
        fs::write(&plan_path, body)
            .map_err(|_| HelperError::Backend("unable to write apply plan"))?;

        if !live_wg_allowed() {
            return Ok(ApplyOutcome {
                applied: false,
                verified: false,
                tunnel_up: false,
                kill_switch_active: false,
                requires_elevation: false,
                detail: format!(
                    "Wrote Linux apply plan at {}. Live wg-quick requires MDM_HELPER_ALLOW_LIVE_WG=1; not claiming connected.",
                    plan_path.display()
                ),
            });
        }

        let Some(wg_quick) = find_wg_quick() else {
            return Err(HelperError::PlatformUnavailable(
                "wg-quick not found; install WireGuard tools for live Linux bring-up",
            ));
        };
        let conf_path = dir.join(format!("{}.conf", payload.interface_name));
        write_wg_conf(payload, &conf_path)?;
        let status = Command::new(&wg_quick)
            .arg("up")
            .arg(&conf_path)
            .status()
            .map_err(|_| HelperError::Backend("failed to spawn wg-quick"))?;
        if !status.success() {
            let _ = fs::remove_file(&conf_path);
            return Err(HelperError::Backend("wg-quick up failed"));
        }
        self.active_iface = Some(payload.interface_name.clone());
        let verified = self.verify_tunnel_up(&payload.interface_name);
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
                "wg-quick ran but interface was not verified; not claiming connected.".to_owned()
            },
        })
    }

    fn teardown_tunnel(&mut self, interface_name: &str) -> Result<ApplyOutcome, HelperError> {
        if self.kill_switch_table.is_some() {
            let _ = self.disable_kill_switch();
        }
        if live_wg_allowed() {
            if let Some(wg_quick) = find_wg_quick() {
                if let Ok(dir) = Self::runtime_dir() {
                    let conf = dir.join(format!("{interface_name}.conf"));
                    if conf.exists() {
                        let _ = Command::new(wg_quick).arg("down").arg(&conf).status();
                        let _ = fs::remove_file(conf);
                    }
                }
            }
        }
        self.active_iface = None;
        Ok(ApplyOutcome {
            applied: true,
            verified: true,
            tunnel_up: false,
            kill_switch_active: false,
            requires_elevation: self.elevation_available(),
            detail: format!("Linux teardown completed for {interface_name}."),
        })
    }

    fn apply_kill_switch(&mut self, interface_name: &str) -> Result<ApplyOutcome, HelperError> {
        if !self.elevation_available() {
            return Err(HelperError::ElevationRequired);
        }
        let rules = Self::render_nft_kill_switch(interface_name);
        let dir = Self::runtime_dir()?;
        let rules_path = dir.join("killswitch.nft");
        fs::write(&rules_path, &rules)
            .map_err(|_| HelperError::Backend("unable to write nft rules"))?;

        // Always prefer `nft -c` (check) before any live load.
        let check = Command::new("nft")
            .args(["-c", "-f"])
            .arg(&rules_path)
            .status();
        match check {
            Ok(status) if status.success() => {}
            Ok(_) => {
                return Err(HelperError::Backend("nftables rule check failed"));
            }
            Err(_) => {
                return Err(HelperError::PlatformUnavailable(
                    "nft binary not available for kill-switch foundations",
                ));
            }
        }

        if !live_nft_allowed() {
            return Ok(ApplyOutcome {
                applied: false,
                verified: true,
                tunnel_up: true,
                kill_switch_active: false,
                requires_elevation: false,
                detail: format!(
                    "nftables rules checked and stored at {}. Live load requires MDM_HELPER_ALLOW_LIVE_NFT=1.",
                    rules_path.display()
                ),
            });
        }

        let status = Command::new("nft")
            .arg("-f")
            .arg(&rules_path)
            .status()
            .map_err(|_| HelperError::Backend("failed to spawn nft"))?;
        if !status.success() {
            return Err(HelperError::Backend("nft live apply failed"));
        }
        self.kill_switch_table = Some("inet mdm_killswitch".to_owned());
        self.active_iface = Some(interface_name.to_owned());
        Ok(ApplyOutcome {
            applied: true,
            verified: true,
            tunnel_up: true,
            kill_switch_active: true,
            requires_elevation: false,
            detail: format!("nftables kill switch loaded for {interface_name}."),
        })
    }

    fn disable_kill_switch(&mut self) -> Result<ApplyOutcome, HelperError> {
        if let Some(_table) = self.kill_switch_table.take() {
            if live_nft_allowed() && self.elevation_available() {
                let _ = Command::new("nft")
                    .args(["delete", "table", "inet", "mdm_killswitch"])
                    .status();
            }
        }
        Ok(ApplyOutcome {
            applied: true,
            verified: true,
            tunnel_up: self
                .active_iface
                .as_ref()
                .is_some_and(|name| self.verify_tunnel_up(name)),
            kill_switch_active: false,
            requires_elevation: false,
            detail: "nftables kill switch disabled or cleared.".to_owned(),
        })
    }

    fn verify_tunnel_up(&self, interface_name: &str) -> bool {
        let path = format!("/sys/class/net/{interface_name}");
        std::path::Path::new(&path).exists()
    }
}

fn elevated() -> bool {
    if env::var_os("MDM_HELPER_ELEVATED").is_some_and(|value| value == "1") {
        return true;
    }
    #[cfg(unix)]
    {
        extern "C" {
            fn geteuid() -> u32;
        }
        // SAFETY: geteuid is a pure POSIX query.
        unsafe { geteuid() == 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

fn live_nft_allowed() -> bool {
    env::var_os("MDM_HELPER_ALLOW_LIVE_NFT").is_some_and(|value| value == "1")
}

fn live_wg_allowed() -> bool {
    env::var_os("MDM_HELPER_ALLOW_LIVE_WG").is_some_and(|value| value == "1")
}

fn find_wg_quick() -> Option<PathBuf> {
    for candidate in [
        "/usr/bin/wg-quick",
        "/usr/local/bin/wg-quick",
        "/bin/wg-quick",
    ] {
        let path = PathBuf::from(candidate);
        if path.exists() {
            return Some(path);
        }
    }
    let path = env::var_os("PATH")?;
    for dir in env::split_paths(&path) {
        let candidate = dir.join("wg-quick");
        if candidate.exists() {
            return Some(candidate);
        }
    }
    None
}

fn write_wg_conf(payload: &TunnelPayload, path: &std::path::Path) -> Result<(), HelperError> {
    let key_path = PathBuf::from(&payload.private_key_ref);
    if !key_path.is_absolute() {
        return Err(HelperError::Backend(
            "private_key_ref must be an absolute filesystem path",
        ));
    }
    if !key_path.exists() {
        return Err(HelperError::Backend("private_key_ref path does not exist"));
    }
    let key_bytes =
        fs::read(&key_path).map_err(|_| HelperError::Backend("unable to read private_key_ref"))?;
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

#[cfg(test)]
mod tests {
    use super::LinuxTunnelBackend;

    #[test]
    fn renders_nft_kill_switch_for_mask_iface() {
        let rules = LinuxTunnelBackend::render_nft_kill_switch("wg-mdm0");
        assert!(rules.contains("oifname \"wg-mdm0\" accept"));
        assert!(rules.contains("policy drop"));
        assert!(!rules.contains("iptables"));
    }
}
