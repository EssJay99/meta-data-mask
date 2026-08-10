use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use metadata_mask_blocklist::{default_lab_engine, TrackerDnsStatus};
use metadata_mask_core::{
    calculate_privacy_score, default_shield_observations, PrivacyScore, ShieldObservation,
};
use metadata_mask_leaks::{inspect_local_network, LeakReport};
use metadata_mask_scrub::{inspect_bytes, scrub_bytes, MediaInspection, ScrubError};
use serde::Serialize;
use std::sync::OnceLock;

mod companion_state;
mod license_state;
mod vpn_state;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ScrubResultDto {
    format: String,
    removed_segments: u32,
    output_base64: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct InspectionDto {
    format: String,
    metadata_segments: u32,
    has_identity_metadata: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DomainLookupDto {
    host: String,
    blocked: bool,
    matched: Option<String>,
}

fn blocklist_engine() -> &'static metadata_mask_blocklist::BlocklistEngine {
    static ENGINE: OnceLock<metadata_mask_blocklist::BlocklistEngine> = OnceLock::new();
    ENGINE.get_or_init(default_lab_engine)
}

#[tauri::command]
fn get_default_shields() -> Vec<ShieldObservation> {
    default_shield_observations()
}

#[tauri::command]
fn score_observations(observations: Vec<ShieldObservation>) -> PrivacyScore {
    calculate_privacy_score(&observations)
}

#[tauri::command]
fn inspect_media(bytes: Vec<u8>) -> Result<InspectionDto, String> {
    let inspection = inspect_bytes(&bytes).map_err(scrub_error_to_string)?;
    Ok(inspection_dto(inspection))
}

#[tauri::command]
fn scrub_media(bytes: Vec<u8>) -> Result<ScrubResultDto, String> {
    let scrubbed = scrub_bytes(&bytes).map_err(scrub_error_to_string)?;
    Ok(ScrubResultDto {
        format: format!("{:?}", scrubbed.format).to_ascii_lowercase(),
        removed_segments: scrubbed.removed_segments,
        output_base64: STANDARD.encode(&scrubbed.bytes),
    })
}

#[tauri::command]
fn run_local_leak_checks() -> LeakReport {
    inspect_local_network()
}

#[tauri::command]
fn tracker_dns_status(enabled: bool) -> TrackerDnsStatus {
    blocklist_engine().status(enabled)
}

#[tauri::command]
fn tracker_dns_lookup(host: String) -> DomainLookupDto {
    let engine = blocklist_engine();
    let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
    DomainLookupDto {
        host: normalized.clone(),
        blocked: engine.is_blocked(&normalized),
        matched: if engine.is_blocked(&normalized) {
            Some(normalized)
        } else {
            None
        },
    }
}

fn inspection_dto(inspection: MediaInspection) -> InspectionDto {
    InspectionDto {
        format: format!("{:?}", inspection.format).to_ascii_lowercase(),
        metadata_segments: inspection.metadata_segments,
        has_identity_metadata: inspection.has_identity_metadata,
    }
}

fn scrub_error_to_string(error: ScrubError) -> String {
    error.to_string()
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            get_default_shields,
            score_observations,
            inspect_media,
            scrub_media,
            run_local_leak_checks,
            tracker_dns_status,
            tracker_dns_lookup,
            license_state::license_status,
            license_state::activate_license,
            license_state::deactivate_local_license,
            companion_state::companion_status,
            vpn_state::vpn_status,
            vpn_state::helper_install_status,
            vpn_state::helper_bootstrap_plan,
            vpn_state::import_wireguard_profile,
            vpn_state::plan_vpn_connection,
            vpn_state::apply_vpn_connection,
            vpn_state::teardown_vpn_connection,
            vpn_state::acknowledge_vpn_tunnel_drop,
            vpn_state::clear_vpn_profile,
        ])
        .run(tauri::generate_context!())
        .expect("failed to run Meta Data Mask");
}
