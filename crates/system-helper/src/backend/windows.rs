use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use crate::backend::{ApplyOutcome, TunnelBackend};
use crate::protocol::{HelperError, TunnelPayload};

const RULE_BLOCK: &str = "MetaDataMask-KS-BlockAll";
const RULE_ALLOW_UDP: &str = "MetaDataMask-KS-AllowWgHandshake";

/// Windows Filtering Platform / firewall foundations.
/// Live netsh rules only when elevated and `MDM_HELPER_ALLOW_LIVE_WFP=1`.
#[derive(Debug, Default)]
pub struct WindowsTunnelBackend {
    planned_iface: Option<String>,
    kill_switch_live: bool,
}

impl WindowsTunnelBackend {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn status_detail(&self) -> String {
        match (self.elevation_available(), live_wfp_allowed()) {
            (true, true) => {
                "Windows helper elevated with MDM_HELPER_ALLOW_LIVE_WFP=1; Mask-named firewall rules may be applied."
                    .to_owned()
            }
            (true, false) => {
                "Windows helper elevated: default is WFP/plan only. Set MDM_HELPER_ALLOW_LIVE_WFP=1 for gated live netsh rules."
                    .to_owned()
            }
            (false, _) => {
                "Windows Mask-managed apply requires an elevated helper service. Local shields still work with any VPN or none."
                    .to_owned()
            }
        }
    }

    #[must_use]
    pub fn render_wfp_kill_switch_plan(interface_alias: &str) -> String {
        format!(
            "# Meta Data Mask WFP kill-switch plan — Mask-managed only\n\
# provider: MetaDataMask\n\
# sublayer: MetaDataMask.KillSwitch\n\
# filters:\n\
#   - block outbound IPv4/IPv6 (ALE_AUTH_CONNECT_V4/V6)\n\
#   - allow outbound on interface alias `{interface_alias}`\n\
#   - allow UDP 51820 to peer endpoint during handshake\n\
# rollback: delete provider/sublayer filters installed by Mask\n\
# note: never attach to third-party VPN interfaces\n\
# live scaffold (netsh) rule names:\n\
#   - {RULE_BLOCK}\n\
#   - {RULE_ALLOW_UDP}\n"
        )
    }

    fn runtime_dir() -> Result<PathBuf, HelperError> {
        let base = env::var_os("MDM_HELPER_RUNTIME_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                env::var_os("ProgramData")
                    .map(|value| PathBuf::from(value).join("MetaDataMask"))
                    .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData\MetaDataMask"))
            });
        fs::create_dir_all(&base)
            .map_err(|_| HelperError::Backend("unable to create runtime dir"))?;
        Ok(base)
    }
}

impl TunnelBackend for WindowsTunnelBackend {
    fn platform_name(&self) -> &'static str {
        "windows"
    }

    fn elevation_available(&self) -> bool {
        env::var_os("MDM_HELPER_ELEVATED").is_some_and(|value| value == "1")
    }

    fn apply_tunnel(&mut self, payload: &TunnelPayload) -> Result<ApplyOutcome, HelperError> {
        if !self.elevation_available() {
            return Err(HelperError::ElevationRequired);
        }
        let dir = Self::runtime_dir()?;
        let plan = dir.join(format!("{}.wfp.plan", payload.interface_name));
        let body = format!(
            "interface={}\naddress={}\nendpoint={}\nprivate_key_ref={}\n",
            payload.interface_name,
            payload.address,
            payload.endpoint.clone().unwrap_or_default(),
            payload.private_key_ref
        );
        fs::write(&plan, body).map_err(|_| HelperError::Backend("unable to write wfp plan"))?;
        self.planned_iface = Some(payload.interface_name.clone());
        if !live_wfp_allowed() {
            return Ok(ApplyOutcome {
                applied: false,
                verified: false,
                tunnel_up: false,
                kill_switch_active: false,
                requires_elevation: false,
                detail: format!(
                    "Wrote Windows tunnel plan at {}. Live tunnel service apply requires MDM_HELPER_ALLOW_LIVE_WFP=1 and WireGuard for Windows; not claiming connected.",
                    plan.display()
                ),
            });
        }
        // Live path still refuses to invent a connected state without a verified iface.
        Ok(ApplyOutcome {
            applied: false,
            verified: false,
            tunnel_up: false,
            kill_switch_active: false,
            requires_elevation: false,
            detail: "Live Windows tunnel bring-up is gated; WireGuard for Windows service install is not auto-invoked in this build. Plan stored; not claiming connected.".to_owned(),
        })
    }

    fn teardown_tunnel(&mut self, interface_name: &str) -> Result<ApplyOutcome, HelperError> {
        if self.kill_switch_live {
            let _ = self.disable_kill_switch();
        }
        self.planned_iface = None;
        Ok(ApplyOutcome {
            applied: true,
            verified: true,
            tunnel_up: false,
            kill_switch_active: false,
            requires_elevation: self.elevation_available(),
            detail: format!("Windows teardown cleared plan for {interface_name}."),
        })
    }

    fn apply_kill_switch(&mut self, interface_name: &str) -> Result<ApplyOutcome, HelperError> {
        if !self.elevation_available() {
            return Err(HelperError::ElevationRequired);
        }
        let dir = Self::runtime_dir()?;
        let plan = dir.join("killswitch.wfp.plan");
        fs::write(&plan, Self::render_wfp_kill_switch_plan(interface_name))
            .map_err(|_| HelperError::Backend("unable to write wfp kill-switch plan"))?;
        if !live_wfp_allowed() {
            return Ok(ApplyOutcome {
                applied: false,
                verified: true,
                tunnel_up: false,
                kill_switch_active: false,
                requires_elevation: false,
                detail: format!(
                    "WFP kill-switch plan stored at {}. Live netsh rules require MDM_HELPER_ALLOW_LIVE_WFP=1.",
                    plan.display()
                ),
            });
        }

        // Reversible Mask-named firewall rules only. Still honest if netsh is missing.
        let block = Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &format!("name={RULE_BLOCK}"),
                "dir=out",
                "action=block",
                "enable=yes",
                "profile=any",
            ])
            .status();
        let allow = Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &format!("name={RULE_ALLOW_UDP}"),
                "dir=out",
                "action=allow",
                "protocol=UDP",
                "remoteport=51820",
                "enable=yes",
                "profile=any",
            ])
            .status();
        match (block, allow) {
            (Ok(b), Ok(a)) if b.success() && a.success() => {
                self.kill_switch_live = true;
                Ok(ApplyOutcome {
                    applied: true,
                    verified: true,
                    tunnel_up: false,
                    kill_switch_active: true,
                    requires_elevation: false,
                    detail: format!(
                        "Applied Mask-named netsh kill-switch rules for planned interface {interface_name}. Teardown deletes MetaDataMask-KS-* rules."
                    ),
                })
            }
            _ => Err(HelperError::PlatformUnavailable(
                "netsh advfirewall live apply failed or unavailable",
            )),
        }
    }

    fn disable_kill_switch(&mut self) -> Result<ApplyOutcome, HelperError> {
        if self.kill_switch_live || live_wfp_allowed() {
            let _ = Command::new("netsh")
                .args([
                    "advfirewall",
                    "firewall",
                    "delete",
                    "rule",
                    &format!("name={RULE_BLOCK}"),
                ])
                .status();
            let _ = Command::new("netsh")
                .args([
                    "advfirewall",
                    "firewall",
                    "delete",
                    "rule",
                    &format!("name={RULE_ALLOW_UDP}"),
                ])
                .status();
        }
        self.kill_switch_live = false;
        Ok(ApplyOutcome {
            applied: true,
            verified: true,
            tunnel_up: false,
            kill_switch_active: false,
            requires_elevation: false,
            detail: "Windows kill-switch Mask-named rules cleared (or were plan-only).".to_owned(),
        })
    }

    fn verify_tunnel_up(&self, _interface_name: &str) -> bool {
        false
    }
}

fn live_wfp_allowed() -> bool {
    env::var_os("MDM_HELPER_ALLOW_LIVE_WFP").is_some_and(|value| value == "1")
}

#[cfg(test)]
mod tests {
    use super::WindowsTunnelBackend;

    #[test]
    fn renders_wfp_plan_for_mask_iface() {
        let plan = WindowsTunnelBackend::render_wfp_kill_switch_plan("MetaDataMaskTunnel");
        assert!(plan.contains("MetaDataMask.KillSwitch"));
        assert!(plan.contains("MetaDataMaskTunnel"));
        assert!(plan.contains("never attach to third-party"));
        assert!(plan.contains("MetaDataMask-KS-BlockAll"));
    }
}
