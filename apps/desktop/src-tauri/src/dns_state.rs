use std::sync::Mutex;

use metadata_mask_blocklist::{
    default_lab_engine, hosts_contains_mask_block, DnsEngineMode, HOSTS_BEGIN_MARKER,
};
use metadata_mask_dns_filter::{
    DnsFilterConfig, DnsFilterHandle, DnsFilterRuntimeStatus, DEFAULT_FILTER_ADDR, DEFAULT_UPSTREAM,
};
use metadata_mask_leaks::LocalFilterHint;
use metadata_mask_system_helper::{
    default_hosts_path, live_hosts_allowed, plan_hosts_sinkhole, process_looks_elevated,
    ConsentReceipt, HelperOperation, HelperRequest, HostsPayload, HELPER_PROTOCOL_VERSION,
    LIVE_HOSTS_ENV,
};
use serde::Serialize;

use crate::vpn_state;

static FILTER: Mutex<Option<DnsFilterHandle>> = Mutex::new(None);

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrackerDnsUiStatus {
    pub enabled: bool,
    pub mode: String,
    pub list_name: String,
    pub list_version: u32,
    pub entry_count: u32,
    pub signature_verified: bool,
    pub system_dns_override: bool,
    pub detail: String,
    pub filter: Option<DnsFilterRuntimeStatus>,
    pub guided_steps: Vec<String>,
    pub hosts_preview_lines: u32,
    pub hosts_live_gate: bool,
    pub hosts_requires_elevation: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostsSinkholePlanDto {
    pub block: String,
    pub hosts_path: String,
    pub already_applied: bool,
    pub domain_lines: u32,
    pub detail: String,
    pub requires_elevation: bool,
    pub live_gate_enabled: bool,
    pub live_gate_env: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostsSinkholeApplyDto {
    pub applied: bool,
    pub system_dns_override: bool,
    pub requires_elevation: bool,
    pub hosts_path: String,
    pub backup_path: Option<String>,
    pub detail: String,
    pub lifecycle: String,
    pub platform: String,
}

fn mode_label(mode: DnsEngineMode) -> String {
    match mode {
        DnsEngineMode::Stub => "stub".to_owned(),
        DnsEngineMode::LocalProxy => "local_proxy".to_owned(),
        DnsEngineMode::Guided => "guided".to_owned(),
        DnsEngineMode::SystemPending => "system_pending".to_owned(),
    }
}

fn guided_steps(bind: &str) -> Vec<String> {
    vec![
        format!(
            "Local filter is listening on {bind}. Apps that use this resolver get tracker sinkholing now."
        ),
        "For system-wide coverage: consent to the elevated hosts-file apply (Mask-marked, reversible), or set OS DNS manually to the filter address."
            .to_owned(),
        "Browsers with their own DoH (Firefox/Chrome secure DNS) can bypass local filters — disable browser DoH or use the companion."
            .to_owned(),
        format!(
            "Hosts-file sinkhole is reversible and marked with '{HOSTS_BEGIN_MARKER}'. Live apply also needs {LIVE_HOSTS_ENV}=1 on the helper."
        ),
    ]
}

fn hosts_file_has_mask_block() -> bool {
    std::fs::read_to_string(default_hosts_path())
        .map(|contents| hosts_contains_mask_block(&contents))
        .unwrap_or(false)
}

fn ui_status(enabled: bool) -> TrackerDnsUiStatus {
    let engine = default_lab_engine();
    let guard = FILTER
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let filter_status = guard.as_ref().map(DnsFilterHandle::status);
    let running = filter_status
        .as_ref()
        .map(|status| status.running)
        .unwrap_or(false);
    let system_override = hosts_file_has_mask_block();
    let elevated = process_looks_elevated();

    let mode = if !enabled {
        DnsEngineMode::Guided
    } else if system_override {
        DnsEngineMode::SystemPending
    } else if running {
        DnsEngineMode::LocalProxy
    } else {
        DnsEngineMode::Stub
    };

    let detail = filter_status.as_ref().map(|status| status.detail.clone());
    let base = engine.status_with_mode(enabled, mode, system_override, detail);
    let bind = filter_status
        .as_ref()
        .and_then(|status| status.bind_addr.clone())
        .unwrap_or_else(|| DEFAULT_FILTER_ADDR.to_owned());

    TrackerDnsUiStatus {
        enabled: base.enabled,
        mode: mode_label(base.mode),
        list_name: base.list_name,
        list_version: base.list_version,
        entry_count: base.entry_count,
        signature_verified: base.signature_verified,
        system_dns_override: system_override,
        detail: base.detail,
        filter: filter_status,
        guided_steps: if enabled {
            guided_steps(&bind)
        } else {
            Vec::new()
        },
        hosts_preview_lines: engine.hosts_sinkhole_domains().len() as u32 * 2,
        hosts_live_gate: live_hosts_allowed(),
        hosts_requires_elevation: !elevated,
    }
}

#[tauri::command]
pub fn tracker_dns_status(enabled: bool) -> TrackerDnsUiStatus {
    // If the shield is off, ensure the filter is stopped.
    if !enabled {
        let mut guard = FILTER
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(handle) = guard.take() {
            handle.stop();
        }
    }
    ui_status(enabled)
}

#[tauri::command]
pub fn tracker_dns_start_filter(prefer_system_port: bool) -> Result<TrackerDnsUiStatus, String> {
    {
        let mut guard = FILTER
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.is_some() {
            return Ok(ui_status(true));
        }
        let handle = DnsFilterHandle::start(
            default_lab_engine(),
            DnsFilterConfig {
                bind_addr: DEFAULT_FILTER_ADDR.to_owned(),
                upstream_addr: DEFAULT_UPSTREAM.to_owned(),
                prefer_system_port,
            },
        )
        .map_err(|error| error.to_string())?;
        *guard = Some(handle);
    }
    Ok(ui_status(true))
}

#[tauri::command]
pub fn tracker_dns_stop_filter() -> TrackerDnsUiStatus {
    {
        let mut guard = FILTER
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(handle) = guard.take() {
            handle.stop();
        }
    }
    ui_status(false)
}

#[tauri::command]
pub fn tracker_dns_hosts_plan() -> Result<HostsSinkholePlanDto, String> {
    let block = default_lab_engine().render_hosts_sinkhole_block();
    let payload = HostsPayload {
        block: block.clone(),
    };
    let elevated = process_looks_elevated();
    let plan = plan_hosts_sinkhole(&payload, elevated).map_err(|error| error.to_string())?;
    Ok(HostsSinkholePlanDto {
        block,
        hosts_path: plan.hosts_path,
        already_applied: plan.already_applied,
        domain_lines: plan.domain_lines,
        detail: plan.detail,
        requires_elevation: plan.requires_elevation,
        live_gate_enabled: plan.live_gate_enabled,
        live_gate_env: LIVE_HOSTS_ENV.to_owned(),
    })
}

#[tauri::command]
pub fn tracker_dns_hosts_apply(user_consent: bool) -> Result<HostsSinkholeApplyDto, String> {
    if !user_consent {
        return Err(
            "Explicit consent is required before writing the Mask Tracker DNS hosts block."
                .to_owned(),
        );
    }
    let block = default_lab_engine().render_hosts_sinkhole_block();
    let summary = format!(
        "Apply reversible Mask Tracker DNS hosts sinkhole ({HOSTS_BEGIN_MARKER}) to {}. Requires elevation and {LIVE_HOSTS_ENV}=1.",
        default_hosts_path().display()
    );
    vpn_state::ensure_session();
    let response = vpn_state::dispatch(HelperRequest {
        protocol_version: HELPER_PROTOCOL_VERSION,
        session_token: vpn_state::current_token(),
        operation: HelperOperation::ApplyHostsSinkhole,
        consent: Some(ConsentReceipt {
            operation: HelperOperation::ApplyHostsSinkhole,
            user_confirmed: true,
            summary_acknowledged: summary,
        }),
        tunnel: None,
        hosts: Some(HostsPayload { block }),
    })?;
    Ok(HostsSinkholeApplyDto {
        applied: response.applied,
        system_dns_override: response.applied || hosts_file_has_mask_block(),
        requires_elevation: response.requires_elevation,
        hosts_path: default_hosts_path().display().to_string(),
        backup_path: None,
        detail: response.detail,
        lifecycle: response.lifecycle,
        platform: response.platform,
    })
}

#[tauri::command]
pub fn tracker_dns_hosts_rollback(user_consent: bool) -> Result<HostsSinkholeApplyDto, String> {
    if !user_consent {
        return Err(
            "Explicit consent is required before removing the Mask hosts block.".to_owned(),
        );
    }
    let summary = format!(
        "Rollback Mask Tracker DNS hosts sinkhole from {}. Requires elevation and {LIVE_HOSTS_ENV}=1.",
        default_hosts_path().display()
    );
    vpn_state::ensure_session();
    let response = vpn_state::dispatch(HelperRequest {
        protocol_version: HELPER_PROTOCOL_VERSION,
        session_token: vpn_state::current_token(),
        operation: HelperOperation::RollbackHostsSinkhole,
        consent: Some(ConsentReceipt {
            operation: HelperOperation::RollbackHostsSinkhole,
            user_confirmed: true,
            summary_acknowledged: summary,
        }),
        tunnel: None,
        hosts: None,
    })?;
    Ok(HostsSinkholeApplyDto {
        applied: response.applied,
        system_dns_override: hosts_file_has_mask_block(),
        requires_elevation: response.requires_elevation,
        hosts_path: default_hosts_path().display().to_string(),
        backup_path: None,
        detail: response.detail,
        lifecycle: response.lifecycle,
        platform: response.platform,
    })
}

#[must_use]
pub fn local_filter_hint() -> LocalFilterHint {
    let guard = FILTER
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    match guard.as_ref().map(DnsFilterHandle::status) {
        Some(status) if status.running => LocalFilterHint {
            running: true,
            bind_addr: status.bind_addr,
        },
        _ => LocalFilterHint {
            running: false,
            bind_addr: None,
        },
    }
}
