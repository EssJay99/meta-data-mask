use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelLifecycle {
    Idle,
    Planned,
    Applying,
    Connected { kill_switch_active: bool },
    FailClosed,
    Unavailable,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelSnapshot {
    pub lifecycle: TunnelLifecycle,
    pub interface_name: Option<String>,
    pub kill_switch_requested: bool,
    pub last_detail: String,
}

impl TunnelSnapshot {
    #[must_use]
    pub fn idle() -> Self {
        Self {
            lifecycle: TunnelLifecycle::Idle,
            interface_name: None,
            kill_switch_requested: false,
            last_detail: "No Mask-managed tunnel session is active.".to_owned(),
        }
    }

    #[must_use]
    pub fn tunnel_up(&self) -> bool {
        matches!(self.lifecycle, TunnelLifecycle::Connected { .. })
    }

    #[must_use]
    pub fn kill_switch_active(&self) -> bool {
        matches!(
            self.lifecycle,
            TunnelLifecycle::Connected {
                kill_switch_active: true
            } | TunnelLifecycle::FailClosed
        )
    }

    #[must_use]
    pub fn claims_connected(&self) -> bool {
        matches!(self.lifecycle, TunnelLifecycle::Connected { .. })
    }

    #[must_use]
    pub fn label(&self) -> &'static str {
        match self.lifecycle {
            TunnelLifecycle::Idle => "idle",
            TunnelLifecycle::Planned => "planned",
            TunnelLifecycle::Applying => "applying",
            TunnelLifecycle::Connected {
                kill_switch_active: true,
            } => "connected_kill_switch",
            TunnelLifecycle::Connected {
                kill_switch_active: false,
            } => "connected",
            TunnelLifecycle::FailClosed => "fail_closed",
            TunnelLifecycle::Unavailable => "unavailable",
        }
    }
}
