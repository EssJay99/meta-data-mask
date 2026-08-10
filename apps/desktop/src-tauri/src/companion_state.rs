use std::fs;

use metadata_mask_companion_protocol::{
    now_unix, status_file_path, CompanionSettings, CompanionStatusFile,
};
use serde::Serialize;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CompanionStatusDto {
    state: &'static str,
    version: Option<String>,
    detail: String,
    updated_at: Option<u64>,
    bridge: &'static str,
    settings: Option<CompanionSettings>,
}

#[tauri::command]
pub(crate) fn companion_status() -> CompanionStatusDto {
    let path = match status_file_path() {
        Ok(path) => path,
        Err(_) => {
            return CompanionStatusDto {
                state: "unavailable",
                version: None,
                detail: "Native companion status path is unavailable on this platform.".to_owned(),
                updated_at: None,
                bridge: "unavailable",
                settings: None,
            };
        }
    };
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return CompanionStatusDto {
                state: "missing",
                version: None,
                detail: "No native-messaging ping has been received. Install/register the host, then open the extension."
                    .to_owned(),
                updated_at: None,
                bridge: "native_messaging",
                settings: None,
            };
        }
        Err(error) => {
            return CompanionStatusDto {
                state: "unavailable",
                version: None,
                detail: format!("Unable to read companion status: {error}"),
                updated_at: None,
                bridge: "native_messaging",
                settings: None,
            };
        }
    };
    let status: CompanionStatusFile = match serde_json::from_slice(&bytes) {
        Ok(status) => status,
        Err(_) => {
            return CompanionStatusDto {
                state: "unavailable",
                version: None,
                detail: "Companion status is malformed and was ignored.".to_owned(),
                updated_at: None,
                bridge: "native_messaging",
                settings: None,
            };
        }
    };
    let stale = status.is_stale_at(now_unix());
    CompanionStatusDto {
        state: if stale { "stale" } else { "installed" },
        version: Some(status.extension_version),
        detail: if stale {
            "Native host was seen, but its status is stale. Open the extension to refresh it."
                .to_owned()
        } else {
            "Companion was detected through the local native-messaging host. No browsing data was exchanged."
                .to_owned()
        },
        updated_at: Some(status.updated_at_unix),
        bridge: "native_messaging",
        settings: Some(status.settings),
    }
}
