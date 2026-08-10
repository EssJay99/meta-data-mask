use crate::protocol::{HelperError, TunnelPayload};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
mod other;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "linux")]
pub use linux::LinuxTunnelBackend;
#[cfg(target_os = "windows")]
pub use windows::WindowsTunnelBackend;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApplyOutcome {
    pub applied: bool,
    pub verified: bool,
    pub tunnel_up: bool,
    pub kill_switch_active: bool,
    pub requires_elevation: bool,
    pub detail: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TunnelPlatformStatus {
    pub platform: &'static str,
    pub elevation_available: bool,
    pub apply_supported: bool,
    pub detail: String,
}

pub trait TunnelBackend {
    fn platform_name(&self) -> &'static str;
    fn elevation_available(&self) -> bool;
    fn apply_tunnel(&mut self, payload: &TunnelPayload) -> Result<ApplyOutcome, HelperError>;
    fn teardown_tunnel(&mut self, interface_name: &str) -> Result<ApplyOutcome, HelperError>;
    fn apply_kill_switch(&mut self, interface_name: &str) -> Result<ApplyOutcome, HelperError>;
    fn disable_kill_switch(&mut self) -> Result<ApplyOutcome, HelperError>;
    fn verify_tunnel_up(&self, interface_name: &str) -> bool;
}

#[derive(Debug, Default)]
pub struct MockTunnelBackend {
    pub verify: bool,
    pub elevated: bool,
    pub kill_switch: bool,
}

impl MockTunnelBackend {
    #[must_use]
    pub fn always_verifies() -> Self {
        Self {
            verify: true,
            elevated: true,
            kill_switch: false,
        }
    }

    #[must_use]
    pub fn never_verifies() -> Self {
        Self {
            verify: false,
            elevated: true,
            kill_switch: false,
        }
    }
}

impl TunnelBackend for MockTunnelBackend {
    fn platform_name(&self) -> &'static str {
        "mock"
    }

    fn elevation_available(&self) -> bool {
        self.elevated
    }

    fn apply_tunnel(&mut self, payload: &TunnelPayload) -> Result<ApplyOutcome, HelperError> {
        let verified = self.verify;
        Ok(ApplyOutcome {
            applied: verified,
            verified,
            tunnel_up: verified,
            kill_switch_active: false,
            requires_elevation: false,
            detail: if verified {
                format!(
                    "Mock backend verified interface {} after consented apply.",
                    payload.interface_name
                )
            } else {
                format!(
                    "Mock backend could not verify interface {}.",
                    payload.interface_name
                )
            },
        })
    }

    fn teardown_tunnel(&mut self, interface_name: &str) -> Result<ApplyOutcome, HelperError> {
        self.kill_switch = false;
        Ok(ApplyOutcome {
            applied: true,
            verified: true,
            tunnel_up: false,
            kill_switch_active: false,
            requires_elevation: false,
            detail: format!("Mock teardown of {interface_name} complete."),
        })
    }

    fn apply_kill_switch(&mut self, interface_name: &str) -> Result<ApplyOutcome, HelperError> {
        self.kill_switch = true;
        Ok(ApplyOutcome {
            applied: true,
            verified: true,
            tunnel_up: true,
            kill_switch_active: true,
            requires_elevation: false,
            detail: format!("Mock kill switch active for Mask-managed interface {interface_name}."),
        })
    }

    fn disable_kill_switch(&mut self) -> Result<ApplyOutcome, HelperError> {
        self.kill_switch = false;
        Ok(ApplyOutcome {
            applied: true,
            verified: true,
            tunnel_up: self.verify,
            kill_switch_active: false,
            requires_elevation: false,
            detail: "Mock kill switch disabled.".to_owned(),
        })
    }

    fn verify_tunnel_up(&self, _interface_name: &str) -> bool {
        self.verify
    }
}

pub struct PlatformTunnelBackend {
    #[cfg(target_os = "macos")]
    inner: macos::MacosTunnelBackend,
    #[cfg(target_os = "linux")]
    inner: linux::LinuxTunnelBackend,
    #[cfg(target_os = "windows")]
    inner: windows::WindowsTunnelBackend,
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    inner: other::UnavailableTunnelBackend,
}

#[must_use]
pub fn platform_backend() -> PlatformTunnelBackend {
    #[cfg(target_os = "macos")]
    {
        PlatformTunnelBackend {
            inner: macos::MacosTunnelBackend::new(),
        }
    }
    #[cfg(target_os = "linux")]
    {
        PlatformTunnelBackend {
            inner: linux::LinuxTunnelBackend::new(),
        }
    }
    #[cfg(target_os = "windows")]
    {
        PlatformTunnelBackend {
            inner: windows::WindowsTunnelBackend::new(),
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        PlatformTunnelBackend {
            inner: other::UnavailableTunnelBackend::for_host(),
        }
    }
}

impl PlatformTunnelBackend {
    #[must_use]
    pub fn status(&self) -> TunnelPlatformStatus {
        TunnelPlatformStatus {
            platform: self.platform_name(),
            elevation_available: self.elevation_available(),
            apply_supported: cfg!(any(
                target_os = "macos",
                target_os = "linux",
                target_os = "windows"
            )),
            detail: self.inner.status_detail(),
        }
    }
}

impl TunnelBackend for PlatformTunnelBackend {
    fn platform_name(&self) -> &'static str {
        self.inner.platform_name()
    }

    fn elevation_available(&self) -> bool {
        self.inner.elevation_available()
    }

    fn apply_tunnel(&mut self, payload: &TunnelPayload) -> Result<ApplyOutcome, HelperError> {
        self.inner.apply_tunnel(payload)
    }

    fn teardown_tunnel(&mut self, interface_name: &str) -> Result<ApplyOutcome, HelperError> {
        self.inner.teardown_tunnel(interface_name)
    }

    fn apply_kill_switch(&mut self, interface_name: &str) -> Result<ApplyOutcome, HelperError> {
        self.inner.apply_kill_switch(interface_name)
    }

    fn disable_kill_switch(&mut self) -> Result<ApplyOutcome, HelperError> {
        self.inner.disable_kill_switch()
    }

    fn verify_tunnel_up(&self, interface_name: &str) -> bool {
        self.inner.verify_tunnel_up(interface_name)
    }
}
