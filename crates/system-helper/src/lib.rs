//! Privileged helper protocol for DNS/LAN planning and Mask-managed VPN apply.
//!
//! Mutating tunnel/kill-switch operations require an authenticated session token
//! and an explicit user consent receipt. BYO/third-party tunnels are never
//! owned by the kill switch.

mod backend;
mod bootstrap;
mod hosts;
mod ipc;
mod protocol;
mod resolver;
mod server;
mod session;
mod tunnel_state;
mod watcher;
mod windows_pipe;

#[cfg(test)]
pub(crate) mod test_env {
    use std::sync::Mutex;

    /// Serializes tests that mutate process environment variables.
    pub static ENV_LOCK: Mutex<()> = Mutex::new(());
}

pub use backend::{
    platform_backend, ApplyOutcome, MockTunnelBackend, PlatformTunnelBackend, TunnelBackend,
    TunnelPlatformStatus,
};
pub use bootstrap::{
    apply_windows_service_install, dev_socket_path, inspect_helper_signing, plan_signed_bootstrap,
    plan_unsigned_dev_bootstrap, plan_windows_signed_bootstrap,
    plan_windows_unsigned_dev_bootstrap, render_launchd_plist, render_windows_service_unit,
    system_socket_path, HelperBootstrapPlan, HelperSigningState, ServiceInstallOutcome,
    HELPER_DEV_LABEL, HELPER_LABEL, HELPER_WINDOWS_PIPE, HELPER_WINDOWS_SERVICE,
};
pub use hosts::{
    apply_hosts_sinkhole, default_hosts_path, live_hosts_allowed, plan_hosts_sinkhole,
    process_looks_elevated, rollback_hosts_sinkhole, HostsApplyOutcome, HostsPlan, HOSTS_PATH_ENV,
    LIVE_HOSTS_ENV,
};
pub use ipc::{
    decode_frame, default_socket_path, encode_frame, ipc_transport_label, probe_helper_install,
    read_frame, write_frame, HelperClient, HelperInstallStatus, HelperPresence, IpcEnvelope,
    MAX_IPC_FRAME_BYTES,
};
pub use protocol::{
    ConsentReceipt, HelperError, HelperOperation, HelperRequest, HelperResponse, HostsPayload,
    ResolverPayload, TunnelPayload, HELPER_PROTOCOL_VERSION, SESSION_TOKEN_BYTES,
};
pub use resolver::{
    apply_system_resolver, filter_ready_for_system_dns, live_resolver_allowed,
    plan_system_resolver, rollback_system_resolver, MemoryResolverBackend, PlatformResolverBackend,
    ResolverApplyOutcome, ResolverBackend, ResolverPlan, LIVE_RESOLVER_ENV, RESOLVER_STATE_ENV,
};
pub use server::{handle_ipc_client, HelperServerState};
pub use session::HelperSession;
pub use tunnel_state::{TunnelLifecycle, TunnelSnapshot};
pub use watcher::{
    observe_tunnel_drop, start_background_drop_watch, DropWatchConfig, DropWatchHandle,
};
pub use windows_pipe::{
    connect_named_pipe, default_named_pipe_path, serve_named_pipe, serve_named_pipe_once,
    NamedPipeStream,
};

use protocol::{ChangePlan, HelperOperation as Op};

#[must_use]
pub fn plan_operation(operation: HelperOperation) -> ChangePlan {
    match operation {
        Op::InspectDns => ChangePlan {
            operation: Op::InspectDns,
            requires_elevation: false,
            reversible: true,
            applies_changes: false,
            summary: "Inspect configured DNS ownership without changing resolver settings."
                .to_owned(),
        },
        Op::InspectLanDiscovery => ChangePlan {
            operation: Op::InspectLanDiscovery,
            requires_elevation: false,
            reversible: true,
            applies_changes: false,
            summary: "Inspect mDNS, LLMNR, NetBIOS, and sharing-service state.".to_owned(),
        },
        Op::PlanDnsSinkhole => ChangePlan {
            operation: Op::PlanDnsSinkhole,
            requires_elevation: true,
            reversible: true,
            applies_changes: false,
            summary:
                "Prepare a reversible Mask-marked hosts DNS sinkhole plan; user consent still required before apply."
                    .to_owned(),
        },
        Op::PlanSystemResolver => ChangePlan {
            operation: Op::PlanSystemResolver,
            requires_elevation: true,
            reversible: true,
            applies_changes: false,
            summary:
                "Prepare OS DNS → 127.0.0.1 (port 53) plan for Mask local filter; consent still required. Filter must listen on :53 for system-wide ownership."
                    .to_owned(),
        },
        Op::PlanLanQuiet => ChangePlan {
            operation: Op::PlanLanQuiet,
            requires_elevation: true,
            reversible: true,
            applies_changes: false,
            summary: "Prepare LAN discovery changes and rollback; user approval is still required."
                .to_owned(),
        },
        Op::PlanTunnelBringUp => ChangePlan {
            operation: Op::PlanTunnelBringUp,
            requires_elevation: true,
            reversible: true,
            applies_changes: false,
            summary: "Prepare Mask-managed WireGuard bring-up. No routing changes until consent + apply."
                .to_owned(),
        },
        Op::PlanKillSwitch => ChangePlan {
            operation: Op::PlanKillSwitch,
            requires_elevation: true,
            reversible: true,
            applies_changes: false,
            summary: "Prepare Mask-managed kill switch (fail-closed). External/BYO VPNs are ineligible."
                .to_owned(),
        },
        Op::InspectTunnelState => ChangePlan {
            operation: Op::InspectTunnelState,
            requires_elevation: false,
            reversible: true,
            applies_changes: false,
            summary: "Report Mask-managed tunnel lifecycle without changing the system.".to_owned(),
        },
        Op::ApplyTunnelBringUp
        | Op::ApplyKillSwitch
        | Op::TeardownTunnel
        | Op::DisableKillSwitch
        | Op::AcknowledgeTunnelDrop
        | Op::ApplyHostsSinkhole
        | Op::RollbackHostsSinkhole
        | Op::ApplySystemResolver
        | Op::RollbackSystemResolver => ChangePlan {
            operation,
            requires_elevation: true,
            reversible: true,
            applies_changes: false,
            summary: "Mutating helper operations require consent and return ApplyOutcome, not a silent plan."
                .to_owned(),
        },
    }
}

pub fn validate_request(
    request: &HelperRequest,
    expected_token: &[u8; SESSION_TOKEN_BYTES],
) -> Result<(), HelperError> {
    if request.protocol_version != HELPER_PROTOCOL_VERSION {
        return Err(HelperError::UnsupportedVersion);
    }
    if !constant_time_equal(&request.session_token, expected_token) {
        return Err(HelperError::Unauthorized);
    }
    Ok(())
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0_u8;
    for (&left_byte, &right_byte) in left.iter().zip(right) {
        difference |= left_byte ^ right_byte;
    }
    difference == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_bad_session_token() {
        let request = HelperRequest {
            protocol_version: HELPER_PROTOCOL_VERSION,
            session_token: [1_u8; 32],
            operation: HelperOperation::InspectDns,
            consent: None,
            tunnel: None,
            hosts: None,
            resolver: None,
        };
        assert_eq!(
            validate_request(&request, &[2_u8; 32]),
            Err(HelperError::Unauthorized)
        );
    }

    #[test]
    fn non_mutating_plans_never_apply_changes() {
        for operation in [
            HelperOperation::InspectDns,
            HelperOperation::InspectLanDiscovery,
            HelperOperation::PlanDnsSinkhole,
            HelperOperation::PlanLanQuiet,
            HelperOperation::PlanTunnelBringUp,
            HelperOperation::PlanKillSwitch,
            HelperOperation::InspectTunnelState,
            HelperOperation::PlanSystemResolver,
        ] {
            let plan = plan_operation(operation);
            assert!(!plan.applies_changes);
            assert!(plan.reversible);
            assert!(!operation.mutates_system());
        }
    }

    #[test]
    fn mutating_operations_are_marked() {
        assert!(HelperOperation::ApplyTunnelBringUp.mutates_system());
        assert!(HelperOperation::ApplyKillSwitch.mutates_system());
        assert!(HelperOperation::TeardownTunnel.mutates_system());
        assert!(HelperOperation::DisableKillSwitch.mutates_system());
        assert!(HelperOperation::AcknowledgeTunnelDrop.mutates_system());
        assert!(HelperOperation::ApplyHostsSinkhole.mutates_system());
        assert!(HelperOperation::RollbackHostsSinkhole.mutates_system());
        assert!(HelperOperation::ApplySystemResolver.mutates_system());
        assert!(HelperOperation::RollbackSystemResolver.mutates_system());
        assert!(!HelperOperation::PlanSystemResolver.mutates_system());
    }

    #[test]
    fn state_machine_applies_with_consent_and_fail_closes() {
        let token = [9_u8; SESSION_TOKEN_BYTES];
        let mut session = HelperSession::new(token, MockTunnelBackend::always_verifies());
        let payload = sample_payload(true);

        let planned = session
            .handle(HelperRequest {
                protocol_version: HELPER_PROTOCOL_VERSION,
                session_token: token,
                operation: HelperOperation::PlanTunnelBringUp,
                consent: None,
                tunnel: Some(payload.clone()),
                hosts: None,
                resolver: None,
            })
            .expect("plan");
        assert!(!planned.applied);
        assert_eq!(session.snapshot().lifecycle, TunnelLifecycle::Planned);

        let denied = session.handle(HelperRequest {
            protocol_version: HELPER_PROTOCOL_VERSION,
            session_token: token,
            operation: HelperOperation::ApplyTunnelBringUp,
            consent: None,
            tunnel: Some(payload.clone()),
            hosts: None,
            resolver: None,
        });
        assert_eq!(denied, Err(HelperError::ConsentRequired));

        let applied = session
            .handle(HelperRequest {
                protocol_version: HELPER_PROTOCOL_VERSION,
                session_token: token,
                operation: HelperOperation::ApplyTunnelBringUp,
                consent: Some(ConsentReceipt {
                    operation: HelperOperation::ApplyTunnelBringUp,
                    user_confirmed: true,
                    summary_acknowledged: plan_operation(HelperOperation::PlanTunnelBringUp)
                        .summary,
                }),
                tunnel: Some(payload.clone()),
                hosts: None,
                resolver: None,
            })
            .expect("apply tunnel");
        assert!(applied.applied);
        assert!(applied.tunnel_up);
        assert_eq!(
            session.snapshot().lifecycle,
            TunnelLifecycle::Connected {
                kill_switch_active: false
            }
        );

        let ks = session
            .handle(HelperRequest {
                protocol_version: HELPER_PROTOCOL_VERSION,
                session_token: token,
                operation: HelperOperation::ApplyKillSwitch,
                consent: Some(ConsentReceipt {
                    operation: HelperOperation::ApplyKillSwitch,
                    user_confirmed: true,
                    summary_acknowledged: plan_operation(HelperOperation::PlanKillSwitch).summary,
                }),
                tunnel: Some(payload.clone()),
                hosts: None,
                resolver: None,
            })
            .expect("apply kill switch");
        assert!(ks.applied);
        assert!(ks.kill_switch_active);

        let drop = session
            .handle(HelperRequest {
                protocol_version: HELPER_PROTOCOL_VERSION,
                session_token: token,
                operation: HelperOperation::AcknowledgeTunnelDrop,
                consent: Some(ConsentReceipt {
                    operation: HelperOperation::AcknowledgeTunnelDrop,
                    user_confirmed: true,
                    summary_acknowledged: "tunnel drop observed".to_owned(),
                }),
                tunnel: Some(payload.clone()),
                hosts: None,
                resolver: None,
            })
            .expect("fail closed");
        assert!(drop.kill_switch_active);
        assert!(!drop.tunnel_up);
        assert_eq!(session.snapshot().lifecycle, TunnelLifecycle::FailClosed);
        assert!(!drop.claims_connected);
    }

    #[test]
    fn rejects_external_management_for_apply() {
        let token = [3_u8; SESSION_TOKEN_BYTES];
        let mut session = HelperSession::new(token, MockTunnelBackend::always_verifies());
        let mut payload = sample_payload(false);
        payload.mask_managed = false;
        let err = session.handle(HelperRequest {
            protocol_version: HELPER_PROTOCOL_VERSION,
            session_token: token,
            operation: HelperOperation::ApplyTunnelBringUp,
            consent: Some(ConsentReceipt {
                operation: HelperOperation::ApplyTunnelBringUp,
                user_confirmed: true,
                summary_acknowledged: "ok".to_owned(),
            }),
            tunnel: Some(payload),
            hosts: None,
            resolver: None,
        });
        assert_eq!(err, Err(HelperError::NotMaskManaged));
    }

    #[test]
    fn never_claims_connected_without_verified_tunnel() {
        let token = [4_u8; SESSION_TOKEN_BYTES];
        let mut session = HelperSession::new(token, MockTunnelBackend::never_verifies());
        let payload = sample_payload(true);
        let _ = session
            .handle(HelperRequest {
                protocol_version: HELPER_PROTOCOL_VERSION,
                session_token: token,
                operation: HelperOperation::PlanTunnelBringUp,
                consent: None,
                tunnel: Some(payload.clone()),
                hosts: None,
                resolver: None,
            })
            .expect("plan");
        let outcome = session
            .handle(HelperRequest {
                protocol_version: HELPER_PROTOCOL_VERSION,
                session_token: token,
                operation: HelperOperation::ApplyTunnelBringUp,
                consent: Some(ConsentReceipt {
                    operation: HelperOperation::ApplyTunnelBringUp,
                    user_confirmed: true,
                    summary_acknowledged: plan_operation(HelperOperation::PlanTunnelBringUp)
                        .summary,
                }),
                tunnel: Some(payload),
                hosts: None,
                resolver: None,
            })
            .expect("apply attempted");
        assert!(!outcome.claims_connected);
        assert!(!outcome.tunnel_up);
        assert!(!matches!(
            session.snapshot().lifecycle,
            TunnelLifecycle::Connected { .. }
        ));
    }

    fn sample_payload(mask_managed: bool) -> TunnelPayload {
        TunnelPayload {
            mask_managed,
            interface_name: "wg-mdm0".to_owned(),
            private_key_ref: "/secure/mdm-lab-client.key".to_owned(),
            address: "10.66.0.2/32".to_owned(),
            dns: vec!["10.66.0.1".to_owned()],
            peer_public_key: "SERVERPUBLICKEYAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
            endpoint: Some("203.0.113.10:51820".to_owned()),
            allowed_ips: vec!["0.0.0.0/0".to_owned()],
            kill_switch_requested: mask_managed,
        }
    }
}
