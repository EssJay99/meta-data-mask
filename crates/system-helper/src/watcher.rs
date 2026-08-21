use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::backend::TunnelBackend;
use crate::protocol::{HelperError, HelperResponse};
use crate::session::HelperSession;
use crate::tunnel_state::TunnelLifecycle;

/// Observes Mask-managed tunnel liveness and fail-closes when a consented kill
/// switch is active. Never applies to BYO/external tunnels. Without an active
/// kill switch, this watcher does not mutate state (manual acknowledge remains).
pub fn observe_tunnel_drop<B: TunnelBackend>(
    session: &mut HelperSession<B>,
    interface_still_up: bool,
) -> Result<Option<HelperResponse>, HelperError> {
    if interface_still_up {
        return Ok(None);
    }
    let TunnelLifecycle::Connected {
        kill_switch_active: true,
    } = session.snapshot().lifecycle
    else {
        return Ok(None);
    };

    let response = session.handle(crate::protocol::HelperRequest {
        protocol_version: crate::HELPER_PROTOCOL_VERSION,
        session_token: *session.token(),
        operation: crate::protocol::HelperOperation::AcknowledgeTunnelDrop,
        consent: Some(crate::protocol::ConsentReceipt {
            operation: crate::protocol::HelperOperation::AcknowledgeTunnelDrop,
            user_confirmed: true,
            summary_acknowledged: "automatic watcher: tunnel drop with kill switch active"
                .to_owned(),
        }),
        tunnel: None,
        hosts: None,
        resolver: None,
    })?;
    Ok(Some(response))
}

#[derive(Clone, Debug)]
pub struct DropWatchConfig {
    pub interface_name: String,
    pub poll_interval: Duration,
}

pub struct DropWatchHandle {
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl DropWatchHandle {
    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

impl Drop for DropWatchHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

/// Start a dedicated background watcher. `probe` returns whether the Mask-managed
/// tunnel interface is still up. `on_drop` is invoked only when the probe reports down.
/// Caller must ensure Mask-managed + kill-switch-active semantics before starting.
pub fn start_background_drop_watch<P, H>(
    config: DropWatchConfig,
    mut probe: P,
    mut on_drop: H,
) -> DropWatchHandle
where
    P: FnMut(&str) -> bool + Send + 'static,
    H: FnMut() + Send + 'static,
{
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = Arc::clone(&stop);
    let interface = config.interface_name;
    let interval = config.poll_interval;
    let join = thread::spawn(move || {
        while !stop_thread.load(Ordering::SeqCst) {
            thread::sleep(interval);
            if stop_thread.load(Ordering::SeqCst) {
                break;
            }
            if !probe(&interface) {
                on_drop();
                // Keep looping so reconnect + subsequent drops are observed until stopped.
            }
        }
    });
    DropWatchHandle {
        stop,
        join: Some(join),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::MockTunnelBackend;
    use crate::protocol::{
        ConsentReceipt, HelperOperation, HelperRequest, TunnelPayload, SESSION_TOKEN_BYTES,
    };
    use crate::{plan_operation, HELPER_PROTOCOL_VERSION};
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;
    use std::time::Duration;

    fn payload() -> TunnelPayload {
        TunnelPayload {
            mask_managed: true,
            interface_name: "wg-mdm0".to_owned(),
            private_key_ref: "/secure/mdm-lab-client.key".to_owned(),
            address: "10.66.0.2/32".to_owned(),
            dns: vec!["10.66.0.1".to_owned()],
            peer_public_key: "SERVERPUBLICKEYAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
            endpoint: Some("203.0.113.10:51820".to_owned()),
            allowed_ips: vec!["0.0.0.0/0".to_owned()],
            kill_switch_requested: true,
        }
    }

    #[test]
    fn watcher_fail_closes_when_kill_switch_active() {
        let token = [1_u8; SESSION_TOKEN_BYTES];
        let mut session = HelperSession::new(token, MockTunnelBackend::always_verifies());
        let payload = payload();
        session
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
        session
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
            .expect("apply");
        session
            .handle(HelperRequest {
                protocol_version: HELPER_PROTOCOL_VERSION,
                session_token: token,
                operation: HelperOperation::ApplyKillSwitch,
                consent: Some(ConsentReceipt {
                    operation: HelperOperation::ApplyKillSwitch,
                    user_confirmed: true,
                    summary_acknowledged: plan_operation(HelperOperation::PlanKillSwitch).summary,
                }),
                tunnel: Some(payload),
                hosts: None,
                resolver: None,
            })
            .expect("ks");

        let response = observe_tunnel_drop(&mut session, false)
            .expect("observe")
            .expect("transition");
        assert!(response.kill_switch_active);
        assert!(!response.claims_connected);
        assert!(!response.tunnel_up);
        assert_eq!(session.snapshot().lifecycle, TunnelLifecycle::FailClosed);
    }

    #[test]
    fn watcher_ignores_connected_without_kill_switch() {
        let token = [2_u8; SESSION_TOKEN_BYTES];
        let mut session = HelperSession::new(token, MockTunnelBackend::always_verifies());
        let payload = payload();
        session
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
        session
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
            .expect("apply");
        assert!(observe_tunnel_drop(&mut session, false)
            .expect("observe")
            .is_none());
    }

    #[test]
    fn background_thread_invokes_on_drop() {
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_thread = Arc::clone(&hits);
        let handle = start_background_drop_watch(
            DropWatchConfig {
                interface_name: "wg-mdm0".to_owned(),
                poll_interval: Duration::from_millis(20),
            },
            |_| false,
            move || {
                hits_thread.fetch_add(1, Ordering::SeqCst);
            },
        );
        thread::sleep(Duration::from_millis(80));
        handle.stop();
        assert!(hits.load(Ordering::SeqCst) >= 1);
    }
}
