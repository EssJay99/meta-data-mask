use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use metadata_mask_leaks::inspect_local_network;
use metadata_mask_system_helper::{
    observe_tunnel_drop, plan_signed_bootstrap, plan_unsigned_dev_bootstrap,
    plan_windows_signed_bootstrap, plan_windows_unsigned_dev_bootstrap, platform_backend,
    probe_helper_install, start_background_drop_watch, ConsentReceipt, DropWatchConfig,
    DropWatchHandle, HelperBootstrapPlan, HelperClient, HelperInstallStatus, HelperOperation,
    HelperPresence, HelperRequest, HelperResponse, HelperSession, HelperSigningState,
    PlatformTunnelBackend, TunnelBackend, TunnelPayload, HELPER_PROTOCOL_VERSION,
    SESSION_TOKEN_BYTES,
};
use metadata_mask_vpn::{
    parse_wireguard_conf, plan_connection, status_from_profile_observation, ConnectionPlan,
    ImportedVpnProfile, ManagementMode, ProfileSource, VpnEntitlementState, VpnMode, VpnStatus,
};
use serde::Serialize;
use tauri::{AppHandle, Manager};

static PROFILE_CACHE: Mutex<Option<ImportedVpnProfile>> = Mutex::new(None);
static HELPER_SESSION: Mutex<Option<HelperSession<PlatformTunnelBackend>>> = Mutex::new(None);
static SESSION_TOKEN: Mutex<[u8; SESSION_TOKEN_BYTES]> = Mutex::new([0_u8; SESSION_TOKEN_BYTES]);
static PREFER_OOP: Mutex<bool> = Mutex::new(false);
static DROP_WATCH: Mutex<Option<DropWatchHandle>> = Mutex::new(None);

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct VpnStatusDto {
    mode: &'static str,
    entitlement: &'static str,
    tunnel_up: bool,
    config_present: bool,
    detail: String,
    local_shields_independent: bool,
    management: &'static str,
    kill_switch_eligible: bool,
    kill_switch_active: bool,
    connection_ready: bool,
    profile_source: Option<&'static str>,
    helper_lifecycle: Option<String>,
    helper_platform: Option<String>,
    claims_connected: bool,
    helper_transport: &'static str,
    helper_presence: &'static str,
    helper_claims_signed: bool,
    helper_signing_state: &'static str,
    drop_watcher_running: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ImportResultDto {
    ok: bool,
    source: &'static str,
    management: &'static str,
    kill_switch_requested: bool,
    endpoint: Option<String>,
    address: String,
    detail: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ConnectionPlanDto {
    applies_changes: bool,
    requires_elevation: bool,
    requires_user_consent: bool,
    management: &'static str,
    steps: Vec<String>,
    rollback: Vec<String>,
    detail: String,
    kill_switch_summary: Option<String>,
    helper_platform: String,
    helper_elevation_available: bool,
    helper_apply_supported: bool,
    helper_presence: &'static str,
    helper_transport: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct HelperApplyDto {
    applied: bool,
    tunnel_up: bool,
    kill_switch_active: bool,
    claims_connected: bool,
    lifecycle: String,
    detail: String,
    platform: String,
    requires_elevation: bool,
    helper_transport: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct HelperInstallDto {
    presence: &'static str,
    endpoint: String,
    transport: &'static str,
    detail: String,
    claims_signed: bool,
    signing_state: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct HelperBootstrapDto {
    mode: &'static str,
    label: &'static str,
    binary_path: String,
    socket_path: String,
    plist_path: String,
    requires_root: bool,
    claims_signed: bool,
    applies_changes: bool,
    platform: &'static str,
    steps: Vec<String>,
    detail: String,
}

#[tauri::command]
pub(crate) fn helper_install_status() -> HelperInstallDto {
    let status = probe_helper_install();
    if let Ok(mut prefer) = PREFER_OOP.lock() {
        *prefer = matches!(status.presence, HelperPresence::Installed);
    }
    install_dto(status)
}

#[tauri::command]
pub(crate) fn helper_bootstrap_plan(
    mode: String,
    binary_path: Option<String>,
) -> HelperBootstrapDto {
    let binary = PathBuf::from(
        binary_path
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| {
                std::env::var("MDM_HELPER_BIN")
                    .unwrap_or_else(|_| "metadata-mask-system-helper".to_owned())
            }),
    );
    let plan = match mode.as_str() {
        "signed" | "signed_ready" => plan_signed_bootstrap(&binary),
        "windows" | "windows_dev" | "windows_unsigned_dev" => {
            plan_windows_unsigned_dev_bootstrap(&binary)
        }
        "windows_signed" | "windows_signed_ready" => plan_windows_signed_bootstrap(&binary),
        _ => plan_unsigned_dev_bootstrap(&binary),
    };
    bootstrap_dto(plan)
}

#[tauri::command]
pub(crate) fn vpn_status(
    app: AppHandle,
    our_config_present: bool,
    entitlement: String,
) -> VpnStatusDto {
    let install = probe_helper_install();
    if let Ok(mut prefer) = PREFER_OOP.lock() {
        *prefer = matches!(install.presence, HelperPresence::Installed);
    }

    let report = inspect_local_network();
    let entitlement_state = parse_entitlement(&entitlement);
    let profile =
        load_profile(&app).or_else(|| PROFILE_CACHE.lock().ok().and_then(|guard| guard.clone()));

    // Status refresh still reconciles; dedicated background thread handles KS drops.
    if profile
        .as_ref()
        .is_some_and(|value| value.management == ManagementMode::MaskManaged)
    {
        let _ = run_drop_watcher(report.vpn_interface_suspected);
    }

    let helper = helper_snapshot();
    let kill_switch_active = helper
        .as_ref()
        .is_some_and(|value| value.kill_switch_active);
    let mut status = status_from_profile_observation(
        report.vpn_interface_suspected,
        profile.as_ref(),
        entitlement_state,
        kill_switch_active,
    );
    if our_config_present {
        status.config_present = true;
    }
    if let Some(helper) = helper.as_ref() {
        if helper.claims_connected && report.vpn_interface_suspected {
            status.tunnel_up = true;
            status.kill_switch_active = helper.kill_switch_active;
            if profile
                .as_ref()
                .is_some_and(|value| value.management == ManagementMode::MaskManaged)
            {
                status.mode = match profile.as_ref().map(|value| value.source) {
                    Some(ProfileSource::Operated) => VpnMode::OurVpnConnected,
                    Some(ProfileSource::Lab) => VpnMode::MaskManagedConnected,
                    _ => status.mode,
                };
                status.detail = helper.detail.clone();
            }
        } else if helper.lifecycle == "fail_closed" {
            status.tunnel_up = false;
            status.kill_switch_active = true;
            status.mode = VpnMode::MaskManagedPending;
            status.detail = helper.detail.clone();
        } else if !helper.claims_connected && !status.tunnel_up {
            status.detail = if helper.detail.is_empty() {
                status.detail
            } else {
                helper.detail.clone()
            };
        }
    }

    let mut dto = to_dto(status);
    dto.profile_source = profile.as_ref().map(|value| source_label(value.source));
    dto.helper_lifecycle = helper.as_ref().map(|value| value.lifecycle.clone());
    dto.helper_platform = helper.as_ref().map(|value| value.platform.clone());
    dto.claims_connected = helper.as_ref().is_some_and(|value| value.claims_connected)
        && report.vpn_interface_suspected;
    dto.helper_transport = active_transport();
    dto.helper_presence = presence_label(&install.presence);
    dto.helper_claims_signed = install.claims_signed;
    dto.helper_signing_state = signing_label(&install.signing_state);
    dto.drop_watcher_running = DROP_WATCH
        .lock()
        .map(|guard| guard.is_some())
        .unwrap_or(false);
    if !dto.claims_connected
        && (dto.mode == "mask_managed_connected" || dto.mode == "our_vpn_connected")
    {
        dto.mode = "mask_managed_pending";
        dto.tunnel_up = false;
    }
    if matches!(
        install.presence,
        HelperPresence::Missing | HelperPresence::Unreachable
    ) && profile
        .as_ref()
        .is_some_and(|value| value.management == ManagementMode::MaskManaged)
        && !dto.claims_connected
    {
        dto.detail = format!("{} Out-of-process helper: {}", dto.detail, install.detail);
    }
    dto
}

#[tauri::command]
pub(crate) fn import_wireguard_profile(
    app: AppHandle,
    conf_text: String,
    source: String,
    kill_switch_requested: bool,
) -> Result<ImportResultDto, String> {
    let source = parse_source(&source)?;
    let config = parse_wireguard_conf(&conf_text).map_err(|error| error.to_string())?;
    let profile = ImportedVpnProfile::from_config(source, config, kill_switch_requested)
        .map_err(|error| error.to_string())?;
    persist_profile(&app, &profile)?;
    if let Ok(mut guard) = PROFILE_CACHE.lock() {
        *guard = Some(profile.clone());
    }
    Ok(ImportResultDto {
        ok: true,
        source: source_label(profile.source),
        management: management_label(profile.management),
        kill_switch_requested: profile.kill_switch_requested,
        endpoint: profile.config.peer.endpoint.clone(),
        address: profile.config.interface.address.clone(),
        detail: "Profile imported and validated. No tunnel was started.".to_owned(),
    })
}

#[tauri::command]
pub(crate) fn plan_vpn_connection(app: AppHandle) -> Result<ConnectionPlanDto, String> {
    let profile = load_profile(&app)
        .or_else(|| PROFILE_CACHE.lock().ok()?.clone())
        .ok_or_else(|| "Import a WireGuard profile before planning a connection.".to_owned())?;
    let plan = plan_connection(&profile).map_err(|error| error.to_string())?;
    let backend = platform_backend();
    let status = backend.status();
    let install = probe_helper_install();
    ensure_session();
    if profile.management == ManagementMode::MaskManaged {
        let _ = dispatch(HelperRequest {
            protocol_version: HELPER_PROTOCOL_VERSION,
            session_token: current_token(),
            operation: HelperOperation::PlanTunnelBringUp,
            consent: None,
            tunnel: Some(payload_from_profile(&profile)),
            hosts: None,
            resolver: None,
        })?;
    }
    let mut dto = plan_dto(plan, &status);
    dto.helper_presence = presence_label(&install.presence);
    dto.helper_transport = active_transport();
    Ok(dto)
}

#[tauri::command]
pub(crate) fn apply_vpn_connection(
    app: AppHandle,
    user_consent: bool,
) -> Result<HelperApplyDto, String> {
    if !user_consent {
        return Err("Explicit user consent is required before applying tunnel changes.".to_owned());
    }
    let profile = load_profile(&app)
        .or_else(|| PROFILE_CACHE.lock().ok()?.clone())
        .ok_or_else(|| "Import a Mask-managed WireGuard profile before apply.".to_owned())?;
    if profile.management != ManagementMode::MaskManaged {
        return Err(
            "Kill switch and Mask apply are only available for Mask-managed tunnels. BYO/third-party VPNs stay external."
                .to_owned(),
        );
    }
    ensure_session();
    let token = current_token();
    let plan_summary =
        metadata_mask_system_helper::plan_operation(HelperOperation::PlanTunnelBringUp).summary;
    let response = dispatch(HelperRequest {
        protocol_version: HELPER_PROTOCOL_VERSION,
        session_token: token,
        operation: HelperOperation::ApplyTunnelBringUp,
        consent: Some(ConsentReceipt {
            operation: HelperOperation::ApplyTunnelBringUp,
            user_confirmed: true,
            summary_acknowledged: plan_summary,
        }),
        tunnel: Some(payload_from_profile(&profile)),
        hosts: None,
        resolver: None,
    })?;
    let mut dto = apply_dto(response);
    let report = inspect_local_network();
    if dto.claims_connected && !report.vpn_interface_suspected {
        dto.claims_connected = false;
        dto.tunnel_up = false;
        dto.detail.push_str(
            " Interface verification failed after apply — not marking connected/protected.",
        );
    }
    if profile.kill_switch_requested && dto.claims_connected {
        let ks_summary =
            metadata_mask_system_helper::plan_operation(HelperOperation::PlanKillSwitch).summary;
        match dispatch(HelperRequest {
            protocol_version: HELPER_PROTOCOL_VERSION,
            session_token: token,
            operation: HelperOperation::ApplyKillSwitch,
            consent: Some(ConsentReceipt {
                operation: HelperOperation::ApplyKillSwitch,
                user_confirmed: true,
                summary_acknowledged: ks_summary,
            }),
            tunnel: Some(payload_from_profile(&profile)),
            hosts: None,
            resolver: None,
        }) {
            Ok(ks) => {
                dto.kill_switch_active = ks.kill_switch_active;
                dto.lifecycle = ks.lifecycle;
                dto.detail = format!("{} {}", dto.detail, ks.detail);
                if ks.kill_switch_active {
                    start_background_watcher("wg-mdm0");
                }
            }
            Err(error) => {
                dto.detail = format!(
                    "{} Kill switch was requested but not applied: {error}",
                    dto.detail
                );
            }
        }
    }
    Ok(dto)
}

#[tauri::command]
pub(crate) fn teardown_vpn_connection(
    app: AppHandle,
    user_consent: bool,
) -> Result<HelperApplyDto, String> {
    if !user_consent {
        return Err("Explicit user consent is required before teardown.".to_owned());
    }
    stop_background_watcher();
    let profile = load_profile(&app).or_else(|| PROFILE_CACHE.lock().ok()?.clone());
    ensure_session();
    let response = dispatch(HelperRequest {
        protocol_version: HELPER_PROTOCOL_VERSION,
        session_token: current_token(),
        operation: HelperOperation::TeardownTunnel,
        consent: Some(ConsentReceipt {
            operation: HelperOperation::TeardownTunnel,
            user_confirmed: true,
            summary_acknowledged: "User requested reversible Mask-managed tunnel teardown."
                .to_owned(),
        }),
        tunnel: profile.as_ref().map(payload_from_profile),
        hosts: None,
        resolver: None,
    })?;
    Ok(apply_dto(response))
}

#[tauri::command]
pub(crate) fn acknowledge_vpn_tunnel_drop(app: AppHandle) -> Result<HelperApplyDto, String> {
    let profile = load_profile(&app).or_else(|| PROFILE_CACHE.lock().ok()?.clone());
    ensure_session();
    let response = dispatch(HelperRequest {
        protocol_version: HELPER_PROTOCOL_VERSION,
        session_token: current_token(),
        operation: HelperOperation::AcknowledgeTunnelDrop,
        consent: Some(ConsentReceipt {
            operation: HelperOperation::AcknowledgeTunnelDrop,
            user_confirmed: true,
            summary_acknowledged: "tunnel drop observed".to_owned(),
        }),
        tunnel: profile.as_ref().map(payload_from_profile),
        hosts: None,
        resolver: None,
    })?;
    Ok(apply_dto(response))
}

#[tauri::command]
pub(crate) fn clear_vpn_profile(app: AppHandle) -> Result<(), String> {
    let path = profile_path(&app)?;
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("unable to clear profile: {error}")),
    }
    if let Ok(mut guard) = PROFILE_CACHE.lock() {
        *guard = None;
    }
    Ok(())
}

fn run_drop_watcher(interface_up: bool) -> Result<(), String> {
    ensure_session();
    if oop_preferred() {
        let snapshot = helper_snapshot();
        let should_ack = snapshot
            .as_ref()
            .is_some_and(|value| value.kill_switch_active && !interface_up);
        if should_ack {
            let _ = dispatch(HelperRequest {
                protocol_version: HELPER_PROTOCOL_VERSION,
                session_token: current_token(),
                operation: HelperOperation::AcknowledgeTunnelDrop,
                consent: Some(ConsentReceipt {
                    operation: HelperOperation::AcknowledgeTunnelDrop,
                    user_confirmed: true,
                    summary_acknowledged: "automatic watcher: tunnel drop".to_owned(),
                }),
                tunnel: None,
                hosts: None,
                resolver: None,
            })?;
        }
        return Ok(());
    }
    let mut guard = HELPER_SESSION
        .lock()
        .map_err(|_| "helper session lock poisoned".to_owned())?;
    if let Some(session) = guard.as_mut() {
        let _ = observe_tunnel_drop(session, interface_up).map_err(|error| error.to_string())?;
    }
    Ok(())
}

fn start_background_watcher(interface_name: &str) {
    stop_background_watcher();
    let handle = start_background_drop_watch(
        DropWatchConfig {
            interface_name: interface_name.to_owned(),
            poll_interval: Duration::from_secs(2),
        },
        move |name| {
            let report = inspect_local_network();
            report.vpn_interface_suspected
                || std::path::Path::new(&format!("/sys/class/net/{name}")).exists()
        },
        move || {
            let _ = run_drop_watcher(false);
        },
    );
    if let Ok(mut guard) = DROP_WATCH.lock() {
        *guard = Some(handle);
    }
}

fn stop_background_watcher() {
    if let Ok(mut guard) = DROP_WATCH.lock() {
        if let Some(handle) = guard.take() {
            handle.stop();
        }
    }
}

pub(crate) fn dispatch(request: HelperRequest) -> Result<HelperResponse, String> {
    if oop_preferred() {
        match HelperClient::connect_default() {
            Ok(mut client) => {
                let _ = client.hello();
                return client.call(request).map_err(|error| error.to_string());
            }
            Err(error) => {
                if let Ok(mut prefer) = PREFER_OOP.lock() {
                    *prefer = false;
                }
                // Fall back to in-process with honest transport label.
                let _ = error;
            }
        }
    }
    with_session(|session| session.handle(request))
}

pub(crate) fn ensure_session() {
    let mut token_guard = SESSION_TOKEN
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    if token_guard.iter().all(|byte| *byte == 0) {
        fill_random_token(&mut token_guard);
    }
    let token = *token_guard;
    let mut session_guard = HELPER_SESSION
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    if session_guard.is_none() {
        *session_guard = Some(HelperSession::new(token, platform_backend()));
    }
}

pub(crate) fn current_token() -> [u8; SESSION_TOKEN_BYTES] {
    *SESSION_TOKEN
        .lock()
        .unwrap_or_else(|error| error.into_inner())
}

fn oop_preferred() -> bool {
    PREFER_OOP.lock().map(|guard| *guard).unwrap_or(false)
}

fn active_transport() -> &'static str {
    if oop_preferred() {
        metadata_mask_system_helper::ipc_transport_label()
    } else {
        "in_process_fallback"
    }
}

fn with_session(
    f: impl FnOnce(
        &mut HelperSession<PlatformTunnelBackend>,
    ) -> Result<HelperResponse, metadata_mask_system_helper::HelperError>,
) -> Result<HelperResponse, String> {
    let mut guard = HELPER_SESSION
        .lock()
        .map_err(|_| "helper session lock poisoned".to_owned())?;
    let session = guard
        .as_mut()
        .ok_or_else(|| "helper session missing".to_owned())?;
    f(session).map_err(|error| error.to_string())
}

fn helper_snapshot() -> Option<HelperResponse> {
    if oop_preferred() {
        if let Ok(mut client) = HelperClient::connect_default() {
            let _ = client.hello();
            if let Ok(response) = client.call(HelperRequest {
                protocol_version: HELPER_PROTOCOL_VERSION,
                session_token: current_token(),
                operation: HelperOperation::InspectTunnelState,
                consent: None,
                tunnel: None,
                hosts: None,
                resolver: None,
            }) {
                return Some(response);
            }
        }
    }
    let guard = HELPER_SESSION.lock().ok()?;
    let session = guard.as_ref()?;
    let snap = session.snapshot();
    let backend = platform_backend();
    Some(HelperResponse {
        operation: HelperOperation::InspectTunnelState,
        applied: false,
        requires_elevation: !backend.elevation_available(),
        reversible: true,
        tunnel_up: snap.tunnel_up(),
        kill_switch_active: snap.kill_switch_active(),
        claims_connected: snap.claims_connected(),
        lifecycle: snap.label().to_owned(),
        detail: snap.last_detail,
        platform: backend.platform_name().to_owned(),
    })
}

fn payload_from_profile(profile: &ImportedVpnProfile) -> TunnelPayload {
    TunnelPayload {
        mask_managed: profile.management == ManagementMode::MaskManaged,
        interface_name: "wg-mdm0".to_owned(),
        private_key_ref: profile.config.interface.private_key_ref.clone(),
        address: profile.config.interface.address.clone(),
        dns: profile.config.interface.dns.clone(),
        peer_public_key: profile.config.peer.public_key.clone(),
        endpoint: profile.config.peer.endpoint.clone(),
        allowed_ips: profile.config.peer.allowed_ips.clone(),
        kill_switch_requested: profile.kill_switch_requested,
    }
}

fn apply_dto(response: HelperResponse) -> HelperApplyDto {
    HelperApplyDto {
        applied: response.applied,
        tunnel_up: response.tunnel_up,
        kill_switch_active: response.kill_switch_active,
        claims_connected: response.claims_connected,
        lifecycle: response.lifecycle,
        detail: response.detail,
        platform: response.platform,
        requires_elevation: response.requires_elevation,
        helper_transport: active_transport(),
    }
}

fn plan_dto(
    plan: ConnectionPlan,
    status: &metadata_mask_system_helper::TunnelPlatformStatus,
) -> ConnectionPlanDto {
    ConnectionPlanDto {
        applies_changes: plan.applies_changes,
        requires_elevation: plan.requires_elevation,
        requires_user_consent: plan.requires_user_consent,
        management: management_label(plan.management),
        steps: plan.steps,
        rollback: plan.rollback,
        detail: plan.detail,
        kill_switch_summary: plan.kill_switch.map(|value| value.summary),
        helper_platform: status.platform.to_owned(),
        helper_elevation_available: status.elevation_available,
        helper_apply_supported: status.apply_supported,
        helper_presence: "unknown",
        helper_transport: active_transport(),
    }
}

fn to_dto(status: VpnStatus) -> VpnStatusDto {
    VpnStatusDto {
        mode: mode_label(status.mode),
        entitlement: entitlement_label(status.entitlement),
        tunnel_up: status.tunnel_up,
        config_present: status.config_present,
        detail: status.detail,
        local_shields_independent: status.local_shields_independent,
        management: management_label(status.management),
        kill_switch_eligible: status.kill_switch_eligible,
        kill_switch_active: status.kill_switch_active,
        connection_ready: status.connection_ready,
        profile_source: None,
        helper_lifecycle: None,
        helper_platform: None,
        claims_connected: false,
        helper_transport: active_transport(),
        helper_presence: "unknown",
        helper_claims_signed: false,
        helper_signing_state: "missing",
        drop_watcher_running: false,
    }
}

fn install_dto(status: HelperInstallStatus) -> HelperInstallDto {
    HelperInstallDto {
        presence: presence_label(&status.presence),
        endpoint: status.endpoint,
        transport: status.transport,
        detail: status.detail,
        claims_signed: status.claims_signed,
        signing_state: signing_label(&status.signing_state),
    }
}

fn bootstrap_dto(plan: HelperBootstrapPlan) -> HelperBootstrapDto {
    HelperBootstrapDto {
        mode: plan.mode,
        label: plan.label,
        binary_path: plan.binary_path,
        socket_path: plan.socket_path,
        plist_path: plan.plist_path,
        requires_root: plan.requires_root,
        claims_signed: plan.claims_signed,
        applies_changes: plan.applies_changes,
        platform: plan.platform,
        steps: plan.steps,
        detail: plan.detail,
    }
}

fn presence_label(presence: &HelperPresence) -> &'static str {
    match presence {
        HelperPresence::Installed => "installed",
        HelperPresence::Missing => "missing",
        HelperPresence::Unreachable => "unreachable",
    }
}

fn signing_label(state: &HelperSigningState) -> &'static str {
    match state {
        HelperSigningState::Signed => "signed",
        HelperSigningState::UnsignedDev => "unsigned_dev",
        HelperSigningState::Unknown => "unknown",
        HelperSigningState::Missing => "missing",
    }
}

fn fill_random_token(token: &mut [u8; SESSION_TOKEN_BYTES]) {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_nanos())
        .unwrap_or(0);
    for (index, byte) in token.iter_mut().enumerate() {
        *byte = ((nanos >> ((index % 16) * 8)) as u8)
            .wrapping_add(index as u8)
            .wrapping_mul(37);
    }
    token[0] ^= 0xA5;
    token[31] ^= 0x5A;
}

fn parse_entitlement(value: &str) -> VpnEntitlementState {
    match value {
        "active" => VpnEntitlementState::Active,
        "expired" => VpnEntitlementState::Expired,
        "unavailable" => VpnEntitlementState::Unavailable,
        _ => VpnEntitlementState::NotSubscribed,
    }
}

fn parse_source(value: &str) -> Result<ProfileSource, String> {
    match value {
        "bring_your_own" | "byo" => Ok(ProfileSource::BringYourOwn),
        "lab" => Ok(ProfileSource::Lab),
        "operated" => Ok(ProfileSource::Operated),
        _ => Err("source must be bring_your_own, lab, or operated".to_owned()),
    }
}

fn mode_label(mode: VpnMode) -> &'static str {
    match mode {
        VpnMode::None => "none",
        VpnMode::BringYourOwn => "bring_your_own",
        VpnMode::OurVpnPending => "our_vpn_pending",
        VpnMode::OurVpnConnected => "our_vpn_connected",
        VpnMode::MaskManagedPending => "mask_managed_pending",
        VpnMode::MaskManagedConnected => "mask_managed_connected",
    }
}

fn entitlement_label(state: VpnEntitlementState) -> &'static str {
    match state {
        VpnEntitlementState::NotSubscribed => "not_subscribed",
        VpnEntitlementState::Active => "active",
        VpnEntitlementState::Expired => "expired",
        VpnEntitlementState::Unavailable => "unavailable",
    }
}

fn management_label(mode: ManagementMode) -> &'static str {
    match mode {
        ManagementMode::External => "external",
        ManagementMode::MaskManaged => "mask_managed",
    }
}

fn source_label(source: ProfileSource) -> &'static str {
    match source {
        ProfileSource::BringYourOwn => "bring_your_own",
        ProfileSource::Lab => "lab",
        ProfileSource::Operated => "operated",
    }
}

fn profile_path(app: &AppHandle) -> Result<PathBuf, String> {
    app.path()
        .app_data_dir()
        .map(|directory| directory.join("vpn-profile.json"))
        .map_err(|error| format!("unable to resolve app data directory: {error}"))
}

fn persist_profile(app: &AppHandle, profile: &ImportedVpnProfile) -> Result<(), String> {
    let path = profile_path(app)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| format!("unable to create app data: {error}"))?;
    }
    let bytes = serde_json::to_vec_pretty(profile)
        .map_err(|error| format!("unable to serialize profile: {error}"))?;
    let temporary = path.with_extension(format!(
        "json.{}.tmp",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|value| value.as_millis())
            .unwrap_or(0)
    ));
    fs::write(&temporary, bytes).map_err(|error| format!("unable to write profile: {error}"))?;
    fs::rename(&temporary, &path).map_err(|error| format!("unable to store profile: {error}"))?;
    Ok(())
}

fn load_profile(app: &AppHandle) -> Option<ImportedVpnProfile> {
    let path = profile_path(app).ok()?;
    let bytes = fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}
