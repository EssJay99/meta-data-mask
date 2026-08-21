use crate::backend::{ApplyOutcome, TunnelBackend};
use crate::hosts::{self, HostsApplyOutcome};
use crate::plan_operation;
use crate::protocol::{
    ConsentReceipt, HelperError, HelperOperation, HelperRequest, HelperResponse, HostsPayload,
    ResolverPayload, TunnelPayload, SESSION_TOKEN_BYTES,
};
use crate::resolver::{self, PlatformResolverBackend, ResolverApplyOutcome};
use crate::tunnel_state::{TunnelLifecycle, TunnelSnapshot};
use crate::validate_request;

pub struct HelperSession<B: TunnelBackend> {
    token: [u8; SESSION_TOKEN_BYTES],
    backend: B,
    snapshot: TunnelSnapshot,
}

impl<B: TunnelBackend> HelperSession<B> {
    #[must_use]
    pub fn new(token: [u8; SESSION_TOKEN_BYTES], backend: B) -> Self {
        Self {
            token,
            backend,
            snapshot: TunnelSnapshot::idle(),
        }
    }

    #[must_use]
    pub fn snapshot(&self) -> TunnelSnapshot {
        self.snapshot.clone()
    }

    #[must_use]
    pub fn token(&self) -> &[u8; SESSION_TOKEN_BYTES] {
        &self.token
    }

    #[must_use]
    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    pub fn handle(&mut self, request: HelperRequest) -> Result<HelperResponse, HelperError> {
        validate_request(&request, &self.token)?;
        match request.operation {
            HelperOperation::InspectDns
            | HelperOperation::InspectLanDiscovery
            | HelperOperation::PlanLanQuiet
            | HelperOperation::PlanKillSwitch
            | HelperOperation::InspectTunnelState => Ok(self.plan_response(request.operation)),
            HelperOperation::PlanDnsSinkhole => self.plan_hosts(request.hosts.as_ref()),
            HelperOperation::PlanSystemResolver => self.plan_resolver(request.resolver.as_ref()),
            HelperOperation::PlanTunnelBringUp => self.plan_tunnel(request.tunnel.as_ref()),
            HelperOperation::ApplyTunnelBringUp => {
                self.require_consent(&request, HelperOperation::ApplyTunnelBringUp)?;
                self.apply_tunnel(request.tunnel.as_ref())
            }
            HelperOperation::ApplyKillSwitch => {
                self.require_consent(&request, HelperOperation::ApplyKillSwitch)?;
                self.apply_kill_switch(request.tunnel.as_ref())
            }
            HelperOperation::TeardownTunnel => {
                self.require_consent(&request, HelperOperation::TeardownTunnel)?;
                self.teardown(request.tunnel.as_ref())
            }
            HelperOperation::DisableKillSwitch => {
                self.require_consent(&request, HelperOperation::DisableKillSwitch)?;
                self.disable_kill_switch()
            }
            HelperOperation::AcknowledgeTunnelDrop => {
                self.require_consent(&request, HelperOperation::AcknowledgeTunnelDrop)?;
                self.acknowledge_drop()
            }
            HelperOperation::ApplyHostsSinkhole => {
                self.require_consent(&request, HelperOperation::ApplyHostsSinkhole)?;
                self.apply_hosts(request.hosts.as_ref())
            }
            HelperOperation::RollbackHostsSinkhole => {
                self.require_consent(&request, HelperOperation::RollbackHostsSinkhole)?;
                self.rollback_hosts()
            }
            HelperOperation::ApplySystemResolver => {
                self.require_consent(&request, HelperOperation::ApplySystemResolver)?;
                self.apply_resolver(request.resolver.as_ref())
            }
            HelperOperation::RollbackSystemResolver => {
                self.require_consent(&request, HelperOperation::RollbackSystemResolver)?;
                self.rollback_resolver()
            }
        }
    }

    fn plan_response(&self, operation: HelperOperation) -> HelperResponse {
        let plan = plan_operation(operation);
        HelperResponse {
            operation,
            applied: false,
            requires_elevation: plan.requires_elevation,
            reversible: true,
            tunnel_up: self.snapshot.tunnel_up(),
            kill_switch_active: self.snapshot.kill_switch_active(),
            claims_connected: self.snapshot.claims_connected(),
            lifecycle: self.snapshot.label().to_owned(),
            detail: plan.summary,
            platform: self.backend.platform_name().to_owned(),
        }
    }

    fn plan_hosts(&self, payload: Option<&HostsPayload>) -> Result<HelperResponse, HelperError> {
        let elevated = self.backend.elevation_available();
        let detail = if let Some(payload) = payload {
            let plan = hosts::plan_hosts_sinkhole(payload, elevated)?;
            plan.detail
        } else {
            let mut summary = plan_operation(HelperOperation::PlanDnsSinkhole).summary;
            summary.push_str(&format!(
                " elevated={} live_gate={}.",
                elevated,
                hosts::live_hosts_allowed()
            ));
            summary
        };
        Ok(HelperResponse {
            operation: HelperOperation::PlanDnsSinkhole,
            applied: false,
            requires_elevation: true,
            reversible: true,
            tunnel_up: self.snapshot.tunnel_up(),
            kill_switch_active: self.snapshot.kill_switch_active(),
            claims_connected: self.snapshot.claims_connected(),
            lifecycle: self.snapshot.label().to_owned(),
            detail,
            platform: self.backend.platform_name().to_owned(),
        })
    }

    fn apply_hosts(&self, payload: Option<&HostsPayload>) -> Result<HelperResponse, HelperError> {
        let payload = payload.ok_or(HelperError::MissingHostsPayload)?;
        let outcome =
            hosts::apply_hosts_sinkhole(payload, self.backend.elevation_available(), None)?;
        Ok(self.hosts_outcome_response(HelperOperation::ApplyHostsSinkhole, outcome))
    }

    fn rollback_hosts(&self) -> Result<HelperResponse, HelperError> {
        let outcome = hosts::rollback_hosts_sinkhole(self.backend.elevation_available(), None)?;
        Ok(self.hosts_outcome_response(HelperOperation::RollbackHostsSinkhole, outcome))
    }

    fn hosts_outcome_response(
        &self,
        operation: HelperOperation,
        outcome: HostsApplyOutcome,
    ) -> HelperResponse {
        HelperResponse {
            operation,
            applied: outcome.applied,
            requires_elevation: outcome.requires_elevation,
            reversible: true,
            tunnel_up: self.snapshot.tunnel_up(),
            kill_switch_active: self.snapshot.kill_switch_active(),
            claims_connected: self.snapshot.claims_connected(),
            lifecycle: self.snapshot.label().to_owned(),
            detail: outcome.detail,
            platform: self.backend.platform_name().to_owned(),
        }
    }

    fn plan_resolver(
        &self,
        payload: Option<&ResolverPayload>,
    ) -> Result<HelperResponse, HelperError> {
        let elevated = self.backend.elevation_available();
        let platform = PlatformResolverBackend;
        let detail = if let Some(payload) = payload {
            let plan = resolver::plan_system_resolver(payload, elevated, &platform)?;
            plan.detail
        } else {
            format!(
                "{} elevated={} live_gate={}.",
                plan_operation(HelperOperation::PlanSystemResolver).summary,
                elevated,
                resolver::live_resolver_allowed()
            )
        };
        Ok(HelperResponse {
            operation: HelperOperation::PlanSystemResolver,
            applied: false,
            requires_elevation: true,
            reversible: true,
            tunnel_up: self.snapshot.tunnel_up(),
            kill_switch_active: self.snapshot.kill_switch_active(),
            claims_connected: self.snapshot.claims_connected(),
            lifecycle: self.snapshot.label().to_owned(),
            detail,
            platform: self.backend.platform_name().to_owned(),
        })
    }

    fn apply_resolver(
        &self,
        payload: Option<&ResolverPayload>,
    ) -> Result<HelperResponse, HelperError> {
        let payload = payload.ok_or(HelperError::MissingResolverPayload)?;
        let platform = PlatformResolverBackend;
        let outcome = resolver::apply_system_resolver(
            payload,
            self.backend.elevation_available(),
            &platform,
            None,
        )?;
        Ok(self.resolver_outcome_response(HelperOperation::ApplySystemResolver, outcome))
    }

    fn rollback_resolver(&self) -> Result<HelperResponse, HelperError> {
        let platform = PlatformResolverBackend;
        let outcome = resolver::rollback_system_resolver(
            self.backend.elevation_available(),
            &platform,
            None,
        )?;
        Ok(self.resolver_outcome_response(HelperOperation::RollbackSystemResolver, outcome))
    }

    fn resolver_outcome_response(
        &self,
        operation: HelperOperation,
        outcome: ResolverApplyOutcome,
    ) -> HelperResponse {
        HelperResponse {
            operation,
            applied: outcome.applied,
            requires_elevation: outcome.requires_elevation,
            reversible: true,
            tunnel_up: self.snapshot.tunnel_up(),
            kill_switch_active: self.snapshot.kill_switch_active(),
            // Never overload tunnel claims_connected for DNS ownership.
            claims_connected: false,
            lifecycle: if outcome.system_resolver_owned {
                "system_resolver_owned".to_owned()
            } else {
                self.snapshot.label().to_owned()
            },
            detail: outcome.detail,
            platform: self.backend.platform_name().to_owned(),
        }
    }

    fn plan_tunnel(
        &mut self,
        payload: Option<&TunnelPayload>,
    ) -> Result<HelperResponse, HelperError> {
        let payload = payload.ok_or(HelperError::MissingTunnelPayload)?;
        validate_payload(payload)?;
        if !payload.mask_managed {
            return Err(HelperError::NotMaskManaged);
        }
        self.snapshot = TunnelSnapshot {
            lifecycle: TunnelLifecycle::Planned,
            interface_name: Some(payload.interface_name.clone()),
            kill_switch_requested: payload.kill_switch_requested,
            last_detail: plan_operation(HelperOperation::PlanTunnelBringUp).summary,
        };
        Ok(self.plan_response(HelperOperation::PlanTunnelBringUp))
    }

    fn apply_tunnel(
        &mut self,
        payload: Option<&TunnelPayload>,
    ) -> Result<HelperResponse, HelperError> {
        let payload = payload.ok_or(HelperError::MissingTunnelPayload)?;
        validate_payload(payload)?;
        if !payload.mask_managed {
            return Err(HelperError::NotMaskManaged);
        }
        match self.snapshot.lifecycle {
            TunnelLifecycle::Planned
            | TunnelLifecycle::FailClosed
            | TunnelLifecycle::Unavailable
            | TunnelLifecycle::Idle => {}
            TunnelLifecycle::Applying => {
                return Err(HelperError::IllegalTransition("apply already in progress"));
            }
            TunnelLifecycle::Connected { .. } => {
                return Err(HelperError::IllegalTransition(
                    "tunnel already connected; teardown before re-apply",
                ));
            }
        }

        self.snapshot.lifecycle = TunnelLifecycle::Applying;
        self.snapshot.interface_name = Some(payload.interface_name.clone());
        self.snapshot.kill_switch_requested = payload.kill_switch_requested;

        if !self.backend.elevation_available() {
            self.snapshot.lifecycle = TunnelLifecycle::Unavailable;
            self.snapshot.last_detail =
                "Elevation is required before Mask can bring up a managed tunnel.".to_owned();
            return Err(HelperError::ElevationRequired);
        }

        match self.backend.apply_tunnel(payload) {
            Ok(outcome) => self.finish_apply(HelperOperation::ApplyTunnelBringUp, outcome, payload),
            Err(error) => {
                self.snapshot.lifecycle = TunnelLifecycle::Unavailable;
                self.snapshot.last_detail = error.to_string();
                Err(error)
            }
        }
    }

    fn apply_kill_switch(
        &mut self,
        payload: Option<&TunnelPayload>,
    ) -> Result<HelperResponse, HelperError> {
        let payload = payload.ok_or(HelperError::MissingTunnelPayload)?;
        validate_payload(payload)?;
        if !payload.mask_managed {
            return Err(HelperError::NotMaskManaged);
        }
        let TunnelLifecycle::Connected {
            kill_switch_active: false,
        } = self.snapshot.lifecycle
        else {
            return Err(HelperError::IllegalTransition(
                "kill switch requires a verified Mask-managed tunnel",
            ));
        };
        if !self.backend.elevation_available() {
            return Err(HelperError::ElevationRequired);
        }
        let iface = self
            .snapshot
            .interface_name
            .clone()
            .unwrap_or_else(|| payload.interface_name.clone());
        let outcome = self.backend.apply_kill_switch(&iface)?;
        if outcome.kill_switch_active {
            self.snapshot.lifecycle = TunnelLifecycle::Connected {
                kill_switch_active: true,
            };
        }
        self.snapshot.last_detail = outcome.detail.clone();
        Ok(self.outcome_response(HelperOperation::ApplyKillSwitch, outcome))
    }

    fn teardown(&mut self, payload: Option<&TunnelPayload>) -> Result<HelperResponse, HelperError> {
        let iface = payload
            .map(|value| value.interface_name.clone())
            .or_else(|| self.snapshot.interface_name.clone())
            .ok_or(HelperError::MissingTunnelPayload)?;
        if self.snapshot.kill_switch_active() {
            let _ = self.backend.disable_kill_switch()?;
        }
        let outcome = self.backend.teardown_tunnel(&iface)?;
        self.snapshot = TunnelSnapshot::idle();
        self.snapshot.last_detail = outcome.detail.clone();
        Ok(self.outcome_response(HelperOperation::TeardownTunnel, outcome))
    }

    fn disable_kill_switch(&mut self) -> Result<HelperResponse, HelperError> {
        if !self.snapshot.kill_switch_active() {
            return Err(HelperError::IllegalTransition("kill switch is not active"));
        }
        let outcome = self.backend.disable_kill_switch()?;
        self.snapshot.lifecycle = match self.snapshot.lifecycle {
            TunnelLifecycle::FailClosed => TunnelLifecycle::Idle,
            TunnelLifecycle::Connected { .. } => TunnelLifecycle::Connected {
                kill_switch_active: false,
            },
            other => other,
        };
        if matches!(self.snapshot.lifecycle, TunnelLifecycle::Idle) {
            self.snapshot.interface_name = None;
        }
        self.snapshot.last_detail = outcome.detail.clone();
        Ok(self.outcome_response(HelperOperation::DisableKillSwitch, outcome))
    }

    fn acknowledge_drop(&mut self) -> Result<HelperResponse, HelperError> {
        match self.snapshot.lifecycle {
            TunnelLifecycle::Connected {
                kill_switch_active: true,
            } => {
                self.snapshot.lifecycle = TunnelLifecycle::FailClosed;
                self.snapshot.last_detail = "Tunnel dropped while kill switch was active. Fail-closed: non-tunnel egress remains blocked until reconnect or disable."
                    .to_owned();
                Ok(HelperResponse {
                    operation: HelperOperation::AcknowledgeTunnelDrop,
                    applied: true,
                    requires_elevation: false,
                    reversible: true,
                    tunnel_up: false,
                    kill_switch_active: true,
                    claims_connected: false,
                    lifecycle: self.snapshot.label().to_owned(),
                    detail: self.snapshot.last_detail.clone(),
                    platform: self.backend.platform_name().to_owned(),
                })
            }
            TunnelLifecycle::Connected {
                kill_switch_active: false,
            } => {
                self.snapshot.lifecycle = TunnelLifecycle::Idle;
                self.snapshot.interface_name = None;
                self.snapshot.last_detail =
                    "Tunnel dropped. Kill switch was not active, so egress was not fail-closed."
                        .to_owned();
                Ok(HelperResponse {
                    operation: HelperOperation::AcknowledgeTunnelDrop,
                    applied: true,
                    requires_elevation: false,
                    reversible: true,
                    tunnel_up: false,
                    kill_switch_active: false,
                    claims_connected: false,
                    lifecycle: self.snapshot.label().to_owned(),
                    detail: self.snapshot.last_detail.clone(),
                    platform: self.backend.platform_name().to_owned(),
                })
            }
            _ => Err(HelperError::IllegalTransition(
                "no connected Mask-managed tunnel to drop",
            )),
        }
    }

    fn finish_apply(
        &mut self,
        operation: HelperOperation,
        outcome: ApplyOutcome,
        payload: &TunnelPayload,
    ) -> Result<HelperResponse, HelperError> {
        self.snapshot.last_detail = outcome.detail.clone();
        if outcome.tunnel_up && outcome.verified {
            let kill_switch_active = outcome.kill_switch_active;
            self.snapshot.lifecycle = TunnelLifecycle::Connected { kill_switch_active };
            self.snapshot.interface_name = Some(payload.interface_name.clone());
        } else {
            self.snapshot.lifecycle = TunnelLifecycle::Unavailable;
            self.snapshot.last_detail = format!(
                "{} Tunnel was not verified up, so Mask will not claim connected/protected.",
                outcome.detail
            );
        }
        Ok(self.outcome_response(operation, outcome))
    }

    fn outcome_response(
        &self,
        operation: HelperOperation,
        outcome: ApplyOutcome,
    ) -> HelperResponse {
        HelperResponse {
            operation,
            applied: outcome.applied,
            requires_elevation: outcome.requires_elevation,
            reversible: true,
            tunnel_up: self.snapshot.tunnel_up() && outcome.tunnel_up,
            kill_switch_active: self.snapshot.kill_switch_active(),
            claims_connected: self.snapshot.claims_connected(),
            lifecycle: self.snapshot.label().to_owned(),
            detail: self.snapshot.last_detail.clone(),
            platform: self.backend.platform_name().to_owned(),
        }
    }

    fn require_consent(
        &self,
        request: &HelperRequest,
        expected: HelperOperation,
    ) -> Result<(), HelperError> {
        let Some(consent) = request.consent.as_ref() else {
            return Err(HelperError::ConsentRequired);
        };
        validate_consent(consent, expected)
    }
}

fn validate_consent(
    consent: &ConsentReceipt,
    expected: HelperOperation,
) -> Result<(), HelperError> {
    if !consent.user_confirmed {
        return Err(HelperError::ConsentRequired);
    }
    if consent.operation != expected {
        return Err(HelperError::ConsentMismatch);
    }
    if consent.summary_acknowledged.trim().is_empty() {
        return Err(HelperError::ConsentRequired);
    }
    Ok(())
}

fn validate_payload(payload: &TunnelPayload) -> Result<(), HelperError> {
    if payload.interface_name.trim().is_empty() {
        return Err(HelperError::InvalidTunnelPayload("interface_name required"));
    }
    if payload
        .interface_name
        .chars()
        .any(|ch| !(ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.'))
    {
        return Err(HelperError::InvalidTunnelPayload(
            "interface_name has illegal characters",
        ));
    }
    if payload.private_key_ref.trim().is_empty() {
        return Err(HelperError::InvalidTunnelPayload(
            "private_key_ref required",
        ));
    }
    if looks_like_inline_key(&payload.private_key_ref) {
        return Err(HelperError::InvalidTunnelPayload(
            "inline private keys are forbidden",
        ));
    }
    if payload.address.trim().is_empty() {
        return Err(HelperError::InvalidTunnelPayload("address required"));
    }
    if payload.peer_public_key.trim().is_empty() {
        return Err(HelperError::InvalidTunnelPayload(
            "peer_public_key required",
        ));
    }
    if payload.allowed_ips.is_empty() {
        return Err(HelperError::InvalidTunnelPayload("allowed_ips required"));
    }
    Ok(())
}

fn looks_like_inline_key(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed.len() == 44
        && trimmed
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '+' || ch == '/' || ch == '=')
}
