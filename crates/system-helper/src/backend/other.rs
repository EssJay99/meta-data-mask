use crate::backend::{ApplyOutcome, TunnelBackend};
use crate::protocol::{HelperError, TunnelPayload};

/// Windows / Linux (and any non-macOS) stub: honest unavailable, no silent mutation.
#[derive(Debug, Default)]
pub struct UnavailableTunnelBackend {
    platform: &'static str,
    detail: String,
}

impl UnavailableTunnelBackend {
    #[must_use]
    pub fn for_host() -> Self {
        #[cfg(target_os = "linux")]
        {
            return Self {
                platform: "linux",
                detail: "Linux Mask-managed tunnel apply is not implemented yet. Local shields still work with any VPN or none.".to_owned(),
            };
        }
        #[cfg(target_os = "windows")]
        {
            return Self {
                platform: "windows",
                detail: "Windows Mask-managed tunnel apply is not implemented yet. Local shields still work with any VPN or none.".to_owned(),
            };
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            Self {
                platform: "unknown",
                detail: "Tunnel apply is unavailable on this platform.".to_owned(),
            }
        }
    }

    #[must_use]
    pub fn status_detail(&self) -> String {
        self.detail.clone()
    }
}

impl TunnelBackend for UnavailableTunnelBackend {
    fn platform_name(&self) -> &'static str {
        self.platform
    }

    fn elevation_available(&self) -> bool {
        false
    }

    fn apply_tunnel(&mut self, _payload: &TunnelPayload) -> Result<ApplyOutcome, HelperError> {
        Err(HelperError::PlatformUnavailable(
            "Mask-managed tunnel apply is unavailable on this OS in this build",
        ))
    }

    fn teardown_tunnel(&mut self, _interface_name: &str) -> Result<ApplyOutcome, HelperError> {
        Err(HelperError::PlatformUnavailable(
            "Mask-managed tunnel teardown is unavailable on this OS in this build",
        ))
    }

    fn apply_kill_switch(&mut self, _interface_name: &str) -> Result<ApplyOutcome, HelperError> {
        Err(HelperError::PlatformUnavailable(
            "Mask-managed kill switch is unavailable on this OS in this build",
        ))
    }

    fn disable_kill_switch(&mut self) -> Result<ApplyOutcome, HelperError> {
        Err(HelperError::PlatformUnavailable(
            "Mask-managed kill switch is unavailable on this OS in this build",
        ))
    }

    fn verify_tunnel_up(&self, _interface_name: &str) -> bool {
        false
    }
}
