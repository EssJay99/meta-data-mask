use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;

use anyhow::{Context, Result};
use metadata_mask_companion_protocol::{
    now_unix, status_file_path, CompanionStatusFile, HostRequest, HostResponse, ProtocolError,
    MAX_MESSAGE_BYTES, PROTOCOL_VERSION,
};

fn main() -> Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();

    while let Some(request) = read_request(&mut reader)? {
        let response = handle_request(request);
        write_response(&mut writer, &response)?;
    }
    Ok(())
}

fn read_request(reader: &mut impl Read) -> Result<Option<HostRequest>> {
    let mut length_bytes = [0_u8; 4];
    match reader.read_exact(&mut length_bytes) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error).context("failed reading native message length"),
    }

    let length = u32::from_le_bytes(length_bytes) as usize;
    if length == 0 || length > MAX_MESSAGE_BYTES {
        return Err(ProtocolError::MessageTooLarge.into());
    }
    let mut payload = vec![0_u8; length];
    reader
        .read_exact(&mut payload)
        .context("failed reading native message payload")?;
    let request = serde_json::from_slice(&payload).map_err(|_| ProtocolError::Malformed)?;
    Ok(Some(request))
}

fn handle_request(request: HostRequest) -> HostResponse {
    if let Err(error) = request.validate() {
        return HostResponse::Error {
            protocol_version: PROTOCOL_VERSION,
            code: "invalid_request".to_owned(),
            message: error.to_string(),
        };
    }

    match request {
        HostRequest::Ping {
            extension_version,
            settings,
            ..
        } => {
            let updated_at_unix = now_unix();
            let status = CompanionStatusFile {
                protocol_version: PROTOCOL_VERSION,
                installed: true,
                extension_version,
                updated_at_unix,
                settings,
                source: "native_messaging".to_owned(),
            };
            match persist_status(&status) {
                Ok(()) => HostResponse::Pong {
                    protocol_version: PROTOCOL_VERSION,
                    accepted: true,
                    updated_at_unix,
                },
                Err(error) => HostResponse::Error {
                    protocol_version: PROTOCOL_VERSION,
                    code: "status_write_failed".to_owned(),
                    message: error.to_string(),
                },
            }
        }
        HostRequest::GetStatus { .. } => HostResponse::Status {
            protocol_version: PROTOCOL_VERSION,
            status: read_status().ok().flatten(),
        },
    }
}

fn persist_status(status: &CompanionStatusFile) -> Result<()> {
    let path = status_file_path().context("unable to resolve companion status path")?;
    let parent = path.parent().context("status path has no parent")?;
    fs::create_dir_all(parent).context("unable to create companion status directory")?;
    let temporary = path.with_extension("json.tmp");
    let bytes = serde_json::to_vec_pretty(status).context("unable to serialize status")?;
    fs::write(&temporary, bytes).context("unable to write temporary status")?;
    set_private_permissions(&temporary)?;
    replace_file(&temporary, &path)?;
    set_private_permissions(&path)
}

fn replace_file(temporary: &Path, destination: &Path) -> Result<()> {
    match fs::rename(temporary, destination) {
        Ok(()) => Ok(()),
        Err(_first_error) if destination.exists() => {
            fs::remove_file(destination).context("unable to replace previous status")?;
            fs::rename(temporary, destination).context("unable to install replacement status")
        }
        Err(error) => Err(error).context("unable to replace status"),
    }
}

fn read_status() -> Result<Option<CompanionStatusFile>> {
    let path = status_file_path().context("unable to resolve companion status path")?;
    if !path.exists() {
        return Ok(None);
    }
    let bytes = fs::read(path).context("unable to read companion status")?;
    let status = serde_json::from_slice(&bytes).context("invalid companion status")?;
    Ok(Some(status))
}

fn write_response(writer: &mut impl Write, response: &HostResponse) -> Result<()> {
    let payload = serde_json::to_vec(response).context("failed serializing host response")?;
    if payload.len() > MAX_MESSAGE_BYTES {
        return Err(ProtocolError::MessageTooLarge.into());
    }
    let length = u32::try_from(payload.len()).context("native response too large")?;
    writer
        .write_all(&length.to_le_bytes())
        .context("failed writing native response length")?;
    writer
        .write_all(&payload)
        .context("failed writing native response payload")?;
    writer.flush().context("failed flushing native response")
}

#[cfg(unix)]
fn set_private_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .context("unable to set private status permissions")
}

#[cfg(not(unix))]
fn set_private_permissions(_path: &Path) -> Result<()> {
    // Windows ACL hardening belongs in the installer. The status contains only
    // extension version and boolean settings, never browsing data.
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{handle_request, read_request, write_response};
    use metadata_mask_companion_protocol::{
        CompanionSettings, HostRequest, HostResponse, MAX_MESSAGE_BYTES, PROTOCOL_VERSION,
    };

    #[test]
    fn rejects_oversized_frames_before_allocation() {
        let mut bytes = ((MAX_MESSAGE_BYTES as u32) + 1).to_le_bytes().to_vec();
        bytes.extend_from_slice(b"{}");
        assert!(read_request(&mut bytes.as_slice()).is_err());
    }

    #[test]
    fn round_trips_framed_status_response() {
        let response = HostResponse::Status {
            protocol_version: PROTOCOL_VERSION,
            status: None,
        };
        let mut bytes = Vec::new();
        write_response(&mut bytes, &response).expect("write response");
        let length = u32::from_le_bytes(bytes[..4].try_into().expect("length")) as usize;
        assert_eq!(length, bytes.len() - 4);
    }

    #[test]
    fn rejects_protocol_mismatch() {
        let response = handle_request(HostRequest::Ping {
            protocol_version: 99,
            extension_version: "0.1.0".to_owned(),
            settings: CompanionSettings {
                block_trackers: true,
                clean_links: true,
                fingerprint_resistance: false,
                pixel_hints: true,
            },
        });
        assert!(matches!(response, HostResponse::Error { .. }));
    }
}
