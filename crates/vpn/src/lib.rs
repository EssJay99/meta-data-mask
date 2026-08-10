use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Client-side WireGuard scaffolding.
/// Live tunnel bring-up requires an elevated helper and explicit user consent.
/// This crate never mutates routing by itself.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VpnMode {
    None,
    BringYourOwn,
    OurVpnPending,
    OurVpnConnected,
    MaskManagedPending,
    MaskManagedConnected,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VpnEntitlementState {
    NotSubscribed,
    Active,
    Expired,
    Unavailable,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileSource {
    /// Third-party or user WireGuard profile used with Mask only for status/import.
    BringYourOwn,
    /// Single-node / loopback lab profile managed by Mask tooling.
    Lab,
    /// Future operated Meta Data Mask VPN profile.
    Operated,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagementMode {
    /// External VPN: Mask observes only. No kill switch ownership.
    External,
    /// Mask-managed tunnel (lab or operated): kill switch may be planned.
    MaskManaged,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WireGuardPeerConfig {
    pub public_key: String,
    pub endpoint: Option<String>,
    pub allowed_ips: Vec<String>,
    pub persistent_keepalive: Option<u16>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WireGuardInterfaceConfig {
    /// Path or keychain reference. Never an inline WireGuard private key.
    pub private_key_ref: String,
    pub address: String,
    pub dns: Vec<String>,
    pub mtu: Option<u16>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WireGuardClientConfig {
    pub interface: WireGuardInterfaceConfig,
    pub peer: WireGuardPeerConfig,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportedVpnProfile {
    pub source: ProfileSource,
    pub management: ManagementMode,
    pub config: WireGuardClientConfig,
    pub kill_switch_requested: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnStatus {
    pub mode: VpnMode,
    pub entitlement: VpnEntitlementState,
    pub tunnel_up: bool,
    pub config_present: bool,
    pub detail: String,
    pub local_shields_independent: bool,
    pub management: ManagementMode,
    pub kill_switch_eligible: bool,
    pub kill_switch_active: bool,
    pub connection_ready: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionPlan {
    pub applies_changes: bool,
    pub requires_elevation: bool,
    pub requires_user_consent: bool,
    pub management: ManagementMode,
    pub kill_switch: Option<KillSwitchPlan>,
    pub steps: Vec<String>,
    pub rollback: Vec<String>,
    pub detail: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KillSwitchPlan {
    pub applies_changes: bool,
    pub mask_managed_only: bool,
    pub blocks_non_tunnel_egress: bool,
    pub summary: String,
    pub rollback: String,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum VpnConfigError {
    #[error("WireGuard private keys must be referenced by path or keychain id, never inlined")]
    InlinePrivateKey,
    #[error("interface address is required")]
    MissingAddress,
    #[error("peer public key is required")]
    MissingPeerPublicKey,
    #[error("peer allowed IPs are required")]
    MissingAllowedIps,
    #[error("endpoint is required for operated VPN profiles")]
    MissingEndpoint,
    #[error("WireGuard config is malformed: {0}")]
    Malformed(&'static str),
    #[error("kill switch is only available for Mask-managed tunnels")]
    KillSwitchNotEligible,
}

impl WireGuardClientConfig {
    pub fn validate(&self, require_endpoint: bool) -> Result<(), VpnConfigError> {
        if self.interface.private_key_ref.trim().is_empty()
            || looks_like_inline_key(&self.interface.private_key_ref)
        {
            return Err(VpnConfigError::InlinePrivateKey);
        }
        if self.interface.address.trim().is_empty() {
            return Err(VpnConfigError::MissingAddress);
        }
        if self.peer.public_key.trim().is_empty() {
            return Err(VpnConfigError::MissingPeerPublicKey);
        }
        if self.peer.allowed_ips.is_empty() {
            return Err(VpnConfigError::MissingAllowedIps);
        }
        if require_endpoint
            && self
                .peer
                .endpoint
                .as_ref()
                .is_none_or(|value| value.trim().is_empty())
        {
            return Err(VpnConfigError::MissingEndpoint);
        }
        Ok(())
    }
}

impl ImportedVpnProfile {
    pub fn from_config(
        source: ProfileSource,
        config: WireGuardClientConfig,
        kill_switch_requested: bool,
    ) -> Result<Self, VpnConfigError> {
        let require_endpoint = matches!(source, ProfileSource::Lab | ProfileSource::Operated);
        config.validate(require_endpoint)?;
        let management = match source {
            ProfileSource::BringYourOwn => ManagementMode::External,
            ProfileSource::Lab | ProfileSource::Operated => ManagementMode::MaskManaged,
        };
        if kill_switch_requested && management != ManagementMode::MaskManaged {
            return Err(VpnConfigError::KillSwitchNotEligible);
        }
        Ok(Self {
            source,
            management,
            config,
            kill_switch_requested,
        })
    }
}

/// Parse a wg-quick style config. Inline PrivateKey values are rejected and must
/// be rewritten as a private_key_ref before import.
pub fn parse_wireguard_conf(text: &str) -> Result<WireGuardClientConfig, VpnConfigError> {
    let mut section = Section::None;
    let mut address = String::new();
    let mut dns = Vec::new();
    let mut mtu = None;
    let mut private_key_ref = String::new();
    let mut saw_inline_private = false;
    let mut public_key = String::new();
    let mut endpoint = None;
    let mut allowed_ips = Vec::new();
    let mut persistent_keepalive = None;

    for raw in text.lines() {
        let line = strip_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if line.eq_ignore_ascii_case("[Interface]") {
            section = Section::Interface;
            continue;
        }
        if line.eq_ignore_ascii_case("[Peer]") {
            section = Section::Peer;
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(VpnConfigError::Malformed("expected key = value"));
        };
        let key = key.trim();
        let value = value.trim();
        match section {
            Section::None => return Err(VpnConfigError::Malformed("content before section")),
            Section::Interface => match key {
                "Address" => address = value.to_owned(),
                "DNS" => {
                    dns = value
                        .split(',')
                        .map(str::trim)
                        .filter(|part| !part.is_empty())
                        .map(str::to_owned)
                        .collect();
                }
                "MTU" => {
                    mtu = Some(
                        value
                            .parse()
                            .map_err(|_| VpnConfigError::Malformed("invalid MTU"))?,
                    );
                }
                "PrivateKey" => {
                    if looks_like_inline_key(value) {
                        saw_inline_private = true;
                    } else {
                        private_key_ref = value.to_owned();
                    }
                }
                "PrivateKeyRef" | "PrivateKeyPath" => private_key_ref = value.to_owned(),
                _ => {}
            },
            Section::Peer => match key {
                "PublicKey" => public_key = value.to_owned(),
                "Endpoint" => endpoint = Some(value.to_owned()),
                "AllowedIPs" => {
                    allowed_ips = value
                        .split(',')
                        .map(str::trim)
                        .filter(|part| !part.is_empty())
                        .map(str::to_owned)
                        .collect();
                }
                "PersistentKeepalive" => {
                    persistent_keepalive = Some(
                        value
                            .parse()
                            .map_err(|_| VpnConfigError::Malformed("invalid keepalive"))?,
                    );
                }
                _ => {}
            },
        }
    }

    if saw_inline_private {
        return Err(VpnConfigError::InlinePrivateKey);
    }

    let config = WireGuardClientConfig {
        interface: WireGuardInterfaceConfig {
            private_key_ref,
            address,
            dns,
            mtu,
        },
        peer: WireGuardPeerConfig {
            public_key,
            endpoint,
            allowed_ips,
            persistent_keepalive,
        },
    };
    config.validate(false)?;
    Ok(config)
}

#[must_use]
pub fn status_from_observation(
    byo_tunnel_suspected: bool,
    our_config_present: bool,
    entitlement: VpnEntitlementState,
) -> VpnStatus {
    let mut status =
        status_from_profile_observation(byo_tunnel_suspected, None, entitlement, false);
    if our_config_present {
        status.config_present = true;
        if !status.tunnel_up {
            status.connection_ready = true;
            if matches!(entitlement, VpnEntitlementState::Active) {
                status.mode = VpnMode::OurVpnPending;
                status.detail =
                    "Our VPN entitlement is active, but the tunnel is not connected yet."
                        .to_owned();
            }
        }
    }
    status
}

#[must_use]
pub fn status_from_profile_observation(
    tunnel_interface_present: bool,
    profile: Option<&ImportedVpnProfile>,
    entitlement: VpnEntitlementState,
    kill_switch_active: bool,
) -> VpnStatus {
    let config_present = profile.is_some();
    let management = profile.map_or(ManagementMode::External, |profile| profile.management);
    let kill_switch_eligible = management == ManagementMode::MaskManaged;
    let active_kill_switch = kill_switch_eligible && kill_switch_active;

    if let Some(profile) = profile {
        if tunnel_interface_present && profile.management == ManagementMode::MaskManaged {
            return VpnStatus {
                mode: match profile.source {
                    ProfileSource::Operated => VpnMode::OurVpnConnected,
                    ProfileSource::Lab => VpnMode::MaskManagedConnected,
                    ProfileSource::BringYourOwn => VpnMode::BringYourOwn,
                },
                entitlement,
                tunnel_up: true,
                config_present: true,
                detail: "Mask-managed WireGuard tunnel interface is present. Local shields remain independent."
                    .to_owned(),
                local_shields_independent: true,
                management: ManagementMode::MaskManaged,
                kill_switch_eligible: true,
                kill_switch_active: active_kill_switch,
                connection_ready: true,
            };
        }
        if !tunnel_interface_present && profile.management == ManagementMode::MaskManaged {
            return VpnStatus {
                mode: match profile.source {
                    ProfileSource::Operated => VpnMode::OurVpnPending,
                    ProfileSource::Lab => VpnMode::MaskManagedPending,
                    ProfileSource::BringYourOwn => VpnMode::None,
                },
                entitlement,
                tunnel_up: false,
                config_present: true,
                detail: "Mask-managed profile is imported, but no tunnel interface is up yet. Connect requires elevation and consent."
                    .to_owned(),
                local_shields_independent: true,
                management: ManagementMode::MaskManaged,
                kill_switch_eligible: true,
                kill_switch_active: false,
                connection_ready: true,
            };
        }
    }

    if tunnel_interface_present {
        return VpnStatus {
            mode: VpnMode::BringYourOwn,
            entitlement,
            tunnel_up: true,
            config_present,
            detail: "A tunnel interface is present (any VPN). Mask does not own kill switch for external tunnels."
                .to_owned(),
            local_shields_independent: true,
            management: ManagementMode::External,
            kill_switch_eligible: false,
            kill_switch_active: false,
            connection_ready: config_present,
        };
    }

    match entitlement {
        VpnEntitlementState::Active if config_present => VpnStatus {
            mode: VpnMode::OurVpnPending,
            entitlement,
            tunnel_up: false,
            config_present: true,
            detail: "Our VPN entitlement is active, but the tunnel is not connected yet."
                .to_owned(),
            local_shields_independent: true,
            management,
            kill_switch_eligible,
            kill_switch_active: false,
            connection_ready: true,
        },
        VpnEntitlementState::Active => VpnStatus {
            mode: VpnMode::OurVpnPending,
            entitlement,
            tunnel_up: false,
            config_present: false,
            detail:
                "Our VPN subscription is active. Import a lab/operated profile to prepare connect."
                    .to_owned(),
            local_shields_independent: true,
            management: ManagementMode::External,
            kill_switch_eligible: false,
            kill_switch_active: false,
            connection_ready: false,
        },
        VpnEntitlementState::Expired => VpnStatus {
            mode: VpnMode::None,
            entitlement,
            tunnel_up: false,
            config_present,
            detail:
                "Our VPN subscription is expired. Local perpetual app features remain available."
                    .to_owned(),
            local_shields_independent: true,
            management,
            kill_switch_eligible: false,
            kill_switch_active: false,
            connection_ready: false,
        },
        VpnEntitlementState::NotSubscribed | VpnEntitlementState::Unavailable => VpnStatus {
            mode: VpnMode::None,
            entitlement,
            tunnel_up: false,
            config_present,
            detail: "No operated VPN tunnel is connected. Import a BYO/lab profile or use any VPN."
                .to_owned(),
            local_shields_independent: true,
            management,
            kill_switch_eligible,
            kill_switch_active: false,
            connection_ready: config_present,
        },
    }
}

pub fn plan_connection(profile: &ImportedVpnProfile) -> Result<ConnectionPlan, VpnConfigError> {
    let require_endpoint = !matches!(profile.source, ProfileSource::BringYourOwn);
    profile.config.validate(require_endpoint)?;

    let kill_switch = if profile.kill_switch_requested {
        Some(plan_kill_switch(profile)?)
    } else {
        None
    };

    let mut steps = vec![
        "Validate WireGuard profile shape and private key reference.".to_owned(),
        "Request user consent for tunnel bring-up.".to_owned(),
        "Ask elevated helper to create/configure the tunnel interface.".to_owned(),
        "Verify a real tunnel interface exists before reporting connected.".to_owned(),
    ];
    if kill_switch.is_some() {
        steps.push(
            "Apply Mask-managed kill switch only after the tunnel interface is confirmed up."
                .to_owned(),
        );
    }

    let detail = if profile.management == ManagementMode::MaskManaged {
        if kill_switch.is_some() {
            "Connection plan prepared. Fail-closed kill switch is requested but not active until an elevated helper applies it. No routing changes were applied by this process."
        } else {
            "Connection plan prepared. Kill switch was not requested — Mask will not claim fail-closed protection for this Mask-managed profile. No routing changes were applied by this process."
        }
    } else {
        "Connection plan prepared for an external profile. Mask does not own kill switch for third-party VPNs. No routing changes were applied by this process."
    };

    Ok(ConnectionPlan {
        applies_changes: false,
        requires_elevation: true,
        requires_user_consent: true,
        management: profile.management,
        kill_switch,
        steps,
        rollback: vec![
            "Bring the tunnel interface down.".to_owned(),
            "Remove Mask-managed kill switch rules if they were applied.".to_owned(),
            "Leave third-party VPN / OS networking untouched.".to_owned(),
        ],
        detail: detail.to_owned(),
    })
}

pub fn plan_kill_switch(profile: &ImportedVpnProfile) -> Result<KillSwitchPlan, VpnConfigError> {
    if profile.management != ManagementMode::MaskManaged {
        return Err(VpnConfigError::KillSwitchNotEligible);
    }
    Ok(KillSwitchPlan {
        applies_changes: false,
        mask_managed_only: true,
        blocks_non_tunnel_egress: true,
        summary: "Plan nftables/pf rules that allow only the Mask-managed tunnel and block other egress while connected."
            .to_owned(),
        rollback: "Delete Mask-managed kill switch rules and restore prior default egress."
            .to_owned(),
    })
}

pub fn render_lab_client_conf(config: &WireGuardClientConfig) -> Result<String, VpnConfigError> {
    config.validate(true)?;
    let dns = if config.interface.dns.is_empty() {
        String::new()
    } else {
        format!("DNS = {}\n", config.interface.dns.join(", "))
    };
    let mtu = config
        .interface
        .mtu
        .map_or(String::new(), |value| format!("MTU = {value}\n"));
    let keepalive = config
        .peer
        .persistent_keepalive
        .map_or(String::new(), |value| {
            format!("PersistentKeepalive = {value}\n")
        });
    let endpoint = config
        .peer
        .endpoint
        .as_ref()
        .map(|value| format!("Endpoint = {value}\n"))
        .unwrap_or_default();

    Ok(format!(
        "# Generated by Meta Data Mask lab scaffolding.
# Private key is loaded from {private_key_ref}; it is never written here.
[Interface]
Address = {address}
PrivateKeyRef = {private_key_ref}
{dns}{mtu}
[Peer]
PublicKey = {public_key}
AllowedIPs = {allowed_ips}
{endpoint}{keepalive}",
        private_key_ref = config.interface.private_key_ref,
        address = config.interface.address,
        public_key = config.peer.public_key,
        allowed_ips = config.peer.allowed_ips.join(", "),
    ))
}

#[derive(Clone, Copy)]
enum Section {
    None,
    Interface,
    Peer,
}

fn strip_comment(line: &str) -> &str {
    line.split_once('#').map_or(line, |(value, _)| value)
}

fn looks_like_inline_key(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed.len() == 44
        && trimmed
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '+' || ch == '/' || ch == '=')
}

#[cfg(test)]
mod tests {
    use super::{
        parse_wireguard_conf, plan_connection, plan_kill_switch, render_lab_client_conf,
        status_from_profile_observation, ImportedVpnProfile, ManagementMode, ProfileSource,
        VpnConfigError, VpnEntitlementState, VpnMode, WireGuardClientConfig,
        WireGuardInterfaceConfig, WireGuardPeerConfig,
    };

    fn sample_config() -> WireGuardClientConfig {
        WireGuardClientConfig {
            interface: WireGuardInterfaceConfig {
                private_key_ref: "keychain:mdm-lab-wg".to_owned(),
                address: "10.66.0.2/32".to_owned(),
                dns: vec!["10.66.0.1".to_owned()],
                mtu: Some(1420),
            },
            peer: WireGuardPeerConfig {
                public_key: "SERVERPUBLICKEYAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
                endpoint: Some("203.0.113.10:51820".to_owned()),
                allowed_ips: vec!["0.0.0.0/0".to_owned(), "::/0".to_owned()],
                persistent_keepalive: Some(25),
            },
        }
    }

    #[test]
    fn rejects_inline_private_keys() {
        let mut config = sample_config();
        config.interface.private_key_ref =
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned();
        assert_eq!(config.validate(true), Err(VpnConfigError::InlinePrivateKey));
    }

    #[test]
    fn renders_lab_conf_without_private_material() {
        let rendered = render_lab_client_conf(&sample_config()).expect("render");
        assert!(rendered.contains("PrivateKeyRef = keychain:mdm-lab-wg"));
        assert!(!rendered.contains("PrivateKey = AAAA"));
    }

    #[test]
    fn parses_conf_with_private_key_ref() {
        let conf = r"
[Interface]
Address = 10.66.0.2/32
PrivateKeyRef = /secure/client.key
DNS = 10.66.0.1

[Peer]
PublicKey = SERVERPUBLICKEYAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Endpoint = 203.0.113.10:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
";
        let parsed = parse_wireguard_conf(conf).expect("parse");
        assert_eq!(parsed.interface.private_key_ref, "/secure/client.key");
        assert_eq!(parsed.peer.allowed_ips.len(), 2);
    }

    #[test]
    fn rejects_inline_private_key_in_conf() {
        let conf = r"
[Interface]
Address = 10.66.0.2/32
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=

[Peer]
PublicKey = SERVERPUBLICKEYAAAAAAAAAAAAAAAAAAAAAAAAAAA=
AllowedIPs = 0.0.0.0/0
";
        assert_eq!(
            parse_wireguard_conf(conf),
            Err(VpnConfigError::InlinePrivateKey)
        );
    }

    #[test]
    fn kill_switch_only_for_mask_managed() {
        let byo =
            ImportedVpnProfile::from_config(ProfileSource::BringYourOwn, sample_config(), false)
                .expect("byo");
        assert_eq!(
            plan_kill_switch(&byo),
            Err(VpnConfigError::KillSwitchNotEligible)
        );
        assert_eq!(
            ImportedVpnProfile::from_config(ProfileSource::BringYourOwn, sample_config(), true),
            Err(VpnConfigError::KillSwitchNotEligible)
        );

        let lab = ImportedVpnProfile::from_config(ProfileSource::Lab, sample_config(), true)
            .expect("lab");
        let plan = plan_kill_switch(&lab).expect("kill switch plan");
        assert!(plan.mask_managed_only);
        assert!(!plan.applies_changes);
    }

    #[test]
    fn connection_plan_does_not_apply_changes() {
        let lab = ImportedVpnProfile::from_config(ProfileSource::Lab, sample_config(), true)
            .expect("lab");
        let plan = plan_connection(&lab).expect("plan");
        assert!(!plan.applies_changes);
        assert!(plan.requires_elevation);
        assert!(plan.requires_user_consent);
        assert!(plan.kill_switch.is_some());
    }

    #[test]
    fn status_never_claims_connected_without_tunnel() {
        let lab = ImportedVpnProfile::from_config(ProfileSource::Lab, sample_config(), false)
            .expect("lab");
        let status = status_from_profile_observation(
            false,
            Some(&lab),
            VpnEntitlementState::NotSubscribed,
            false,
        );
        assert!(!status.tunnel_up);
        assert_eq!(status.mode, VpnMode::MaskManagedPending);
        assert_eq!(status.management, ManagementMode::MaskManaged);
    }

    #[test]
    fn byo_status_keeps_local_shields_independent() {
        let status =
            status_from_profile_observation(true, None, VpnEntitlementState::NotSubscribed, false);
        assert_eq!(status.mode, VpnMode::BringYourOwn);
        assert!(status.local_shields_independent);
        assert!(!status.kill_switch_eligible);
    }
}
