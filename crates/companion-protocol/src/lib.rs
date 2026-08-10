use std::env;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const NATIVE_HOST_NAME: &str = "privacy.metadatamask.companion";
pub const PROTOCOL_VERSION: u8 = 1;
pub const MAX_MESSAGE_BYTES: usize = 64 * 1024;
pub const STATUS_STALE_AFTER_SECS: u64 = 7 * 24 * 60 * 60;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompanionSettings {
    pub block_trackers: bool,
    pub clean_links: bool,
    pub fingerprint_resistance: bool,
    pub pixel_hints: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, tag = "type", rename_all = "snake_case")]
pub enum HostRequest {
    Ping {
        protocol_version: u8,
        extension_version: String,
        settings: CompanionSettings,
    },
    GetStatus {
        protocol_version: u8,
    },
}

impl HostRequest {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        let version = match self {
            Self::Ping {
                protocol_version, ..
            }
            | Self::GetStatus { protocol_version } => *protocol_version,
        };
        if version != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(version));
        }
        if let Self::Ping {
            extension_version, ..
        } = self
        {
            if extension_version.is_empty()
                || extension_version.len() > 32
                || !extension_version
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'+'))
            {
                return Err(ProtocolError::InvalidExtensionVersion);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompanionStatusFile {
    pub protocol_version: u8,
    pub installed: bool,
    pub extension_version: String,
    pub updated_at_unix: u64,
    pub settings: CompanionSettings,
    pub source: String,
}

impl CompanionStatusFile {
    #[must_use]
    pub fn is_stale_at(&self, now_unix: u64) -> bool {
        now_unix.saturating_sub(self.updated_at_unix) > STATUS_STALE_AFTER_SECS
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, tag = "type", rename_all = "snake_case")]
pub enum HostResponse {
    Pong {
        protocol_version: u8,
        accepted: bool,
        updated_at_unix: u64,
    },
    Status {
        protocol_version: u8,
        status: Option<CompanionStatusFile>,
    },
    Error {
        protocol_version: u8,
        code: String,
        message: String,
    },
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum ProtocolError {
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u8),
    #[error("invalid extension version")]
    InvalidExtensionVersion,
    #[error("message exceeds size limit")]
    MessageTooLarge,
    #[error("message is malformed")]
    Malformed,
}

#[must_use]
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

pub fn status_file_path() -> Result<PathBuf, env::VarError> {
    #[cfg(target_os = "windows")]
    {
        return env::var("APPDATA").map(|root| {
            PathBuf::from(root)
                .join("Meta Data Mask")
                .join("companion-status.json")
        });
    }

    #[cfg(target_os = "macos")]
    {
        return env::var("HOME").map(|root| {
            PathBuf::from(root)
                .join("Library")
                .join("Application Support")
                .join("Meta Data Mask")
                .join("companion-status.json")
        });
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(root) = env::var("XDG_STATE_HOME") {
            return Ok(PathBuf::from(root)
                .join("metadata-mask")
                .join("companion-status.json"));
        }
        return env::var("HOME").map(|root| {
            PathBuf::from(root)
                .join(".local")
                .join("state")
                .join("metadata-mask")
                .join("companion-status.json")
        });
    }

    #[allow(unreachable_code)]
    Err(env::VarError::NotPresent)
}

#[cfg(test)]
mod tests {
    use super::{
        CompanionSettings, CompanionStatusFile, HostRequest, ProtocolError, PROTOCOL_VERSION,
        STATUS_STALE_AFTER_SECS,
    };

    #[test]
    fn rejects_unknown_message_fields() {
        let json = r#"{"type":"get_status","protocol_version":1,"url":"https://private.test"}"#;
        assert!(serde_json::from_str::<HostRequest>(json).is_err());
    }

    #[test]
    fn validates_version_and_extension_version() {
        let request = HostRequest::Ping {
            protocol_version: PROTOCOL_VERSION,
            extension_version: "0.1.0".to_owned(),
            settings: CompanionSettings {
                block_trackers: true,
                clean_links: true,
                fingerprint_resistance: false,
                pixel_hints: true,
            },
        };
        assert_eq!(request.validate(), Ok(()));

        let wrong = HostRequest::GetStatus {
            protocol_version: 99,
        };
        assert_eq!(wrong.validate(), Err(ProtocolError::UnsupportedVersion(99)));
    }

    #[test]
    fn marks_old_status_stale() {
        let status = CompanionStatusFile {
            protocol_version: PROTOCOL_VERSION,
            installed: true,
            extension_version: "0.1.0".to_owned(),
            updated_at_unix: 100,
            settings: CompanionSettings {
                block_trackers: true,
                clean_links: true,
                fingerprint_resistance: false,
                pixel_hints: true,
            },
            source: "native_messaging".to_owned(),
        };
        assert!(!status.is_stale_at(100 + STATUS_STALE_AFTER_SECS));
        assert!(status.is_stale_at(101 + STATUS_STALE_AFTER_SECS));
    }
}
