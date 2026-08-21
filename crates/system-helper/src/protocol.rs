use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const HELPER_PROTOCOL_VERSION: u8 = 2;
pub const SESSION_TOKEN_BYTES: usize = 32;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum HelperOperation {
    InspectDns,
    InspectLanDiscovery,
    PlanDnsSinkhole,
    PlanLanQuiet,
    PlanTunnelBringUp,
    PlanKillSwitch,
    InspectTunnelState,
    ApplyTunnelBringUp,
    ApplyKillSwitch,
    TeardownTunnel,
    DisableKillSwitch,
    AcknowledgeTunnelDrop,
    /// Consented elevated hosts-file sinkhole apply (Mask markers only).
    ApplyHostsSinkhole,
    /// Remove Mask-managed hosts sinkhole block.
    RollbackHostsSinkhole,
    /// Plan pointing OS DNS at Mask local filter (port 53 honesty).
    PlanSystemResolver,
    /// Consented elevated OS DNS → 127.0.0.1 apply.
    ApplySystemResolver,
    /// Restore previous OS DNS from Mask resolver state.
    RollbackSystemResolver,
}

impl HelperOperation {
    #[must_use]
    pub fn mutates_system(self) -> bool {
        matches!(
            self,
            Self::ApplyTunnelBringUp
                | Self::ApplyKillSwitch
                | Self::TeardownTunnel
                | Self::DisableKillSwitch
                | Self::AcknowledgeTunnelDrop
                | Self::ApplyHostsSinkhole
                | Self::RollbackHostsSinkhole
                | Self::ApplySystemResolver
                | Self::RollbackSystemResolver
        )
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ConsentReceipt {
    pub operation: HelperOperation,
    pub user_confirmed: bool,
    pub summary_acknowledged: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct TunnelPayload {
    /// Must be true for Mask-owned tunnel/kill-switch apply. BYO stays false.
    pub mask_managed: bool,
    pub interface_name: String,
    pub private_key_ref: String,
    pub address: String,
    pub dns: Vec<String>,
    pub peer_public_key: String,
    pub endpoint: Option<String>,
    pub allowed_ips: Vec<String>,
    pub kill_switch_requested: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct HostsPayload {
    /// Full marked hosts block (`# BEGIN` … `# END`).
    pub block: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ResolverPayload {
    /// Must be `127.0.0.1` — OS DNS APIs configure addresses on port 53.
    pub dns_server: String,
    /// Actual local filter bind (e.g. `127.0.0.1:5353` or `127.0.0.1:53`).
    pub filter_bind_addr: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct HelperRequest {
    pub protocol_version: u8,
    pub session_token: [u8; SESSION_TOKEN_BYTES],
    pub operation: HelperOperation,
    #[serde(default)]
    pub consent: Option<ConsentReceipt>,
    #[serde(default)]
    pub tunnel: Option<TunnelPayload>,
    #[serde(default)]
    pub hosts: Option<HostsPayload>,
    #[serde(default)]
    pub resolver: Option<ResolverPayload>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ChangePlan {
    pub operation: HelperOperation,
    pub requires_elevation: bool,
    pub reversible: bool,
    pub applies_changes: bool,
    pub summary: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct HelperResponse {
    pub operation: HelperOperation,
    pub applied: bool,
    pub requires_elevation: bool,
    pub reversible: bool,
    pub tunnel_up: bool,
    pub kill_switch_active: bool,
    /// True only when a tunnel interface was verified after apply.
    pub claims_connected: bool,
    pub lifecycle: String,
    pub detail: String,
    pub platform: String,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum HelperError {
    #[error("unsupported helper protocol version")]
    UnsupportedVersion,
    #[error("helper session authentication failed")]
    Unauthorized,
    #[error("explicit user consent is required before applying system changes")]
    ConsentRequired,
    #[error("consent receipt does not match the requested operation")]
    ConsentMismatch,
    #[error("Mask-managed tunnel required; BYO/third-party VPNs are not owned by Mask")]
    NotMaskManaged,
    #[error("tunnel payload is required for this operation")]
    MissingTunnelPayload,
    #[error("invalid tunnel payload: {0}")]
    InvalidTunnelPayload(&'static str),
    #[error("invalid hosts payload: {0}")]
    InvalidHostsPayload(&'static str),
    #[error("hosts payload is required for this operation")]
    MissingHostsPayload,
    #[error("invalid resolver payload: {0}")]
    InvalidResolverPayload(&'static str),
    #[error("resolver payload is required for this operation")]
    MissingResolverPayload,
    #[error("helper elevation is required")]
    ElevationRequired,
    #[error("operation is unavailable on this platform: {0}")]
    PlatformUnavailable(&'static str),
    #[error("illegal tunnel lifecycle transition: {0}")]
    IllegalTransition(&'static str),
    #[error("backend failure: {0}")]
    Backend(&'static str),
}
