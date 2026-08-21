use std::sync::Mutex;

use metadata_mask_blocklist::{default_lab_engine, DnsEngineMode};
use metadata_mask_dns_filter::{
    DnsFilterConfig, DnsFilterHandle, DnsFilterRuntimeStatus, DEFAULT_FILTER_ADDR, DEFAULT_UPSTREAM,
};
use metadata_mask_leaks::LocalFilterHint;
use serde::Serialize;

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
        "For system-wide coverage on macOS: System Settings → Network → DNS, or use an elevated hosts-file apply (coming via helper)."
            .to_owned(),
        "Browsers with their own DoH (Firefox/Chrome secure DNS) can bypass local filters — disable browser DoH or use the companion."
            .to_owned(),
        "Hosts-file sinkhole is reversible and marked with '# BEGIN Meta Data Mask Tracker DNS'."
            .to_owned(),
    ]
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

    let mode = if !enabled {
        DnsEngineMode::Guided
    } else if running {
        DnsEngineMode::LocalProxy
    } else {
        DnsEngineMode::Stub
    };

    let detail = filter_status.as_ref().map(|status| status.detail.clone());
    let base = engine.status_with_mode(enabled, mode, false, detail);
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
        system_dns_override: base.system_dns_override,
        detail: base.detail,
        filter: filter_status,
        guided_steps: if enabled {
            guided_steps(&bind)
        } else {
            Vec::new()
        },
        hosts_preview_lines: engine.hosts_sinkhole_domains().len() as u32 * 2,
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
pub fn tracker_dns_hosts_plan() -> Result<String, String> {
    Ok(default_lab_engine().render_hosts_sinkhole_block())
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
