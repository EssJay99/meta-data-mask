use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::protocol::{HelperError, HelperRequest, HelperResponse, HELPER_PROTOCOL_VERSION};

#[cfg(windows)]
use crate::windows_pipe::{connect_named_pipe, NamedPipeStream};

/// Maximum framed IPC payload (requests must stay small; no private key bytes).
pub const MAX_IPC_FRAME_BYTES: usize = 256 * 1024;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HelperPresence {
    Installed,
    Missing,
    Unreachable,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HelperInstallStatus {
    pub presence: HelperPresence,
    pub endpoint: String,
    pub transport: &'static str,
    pub detail: String,
    /// True only when a helper binary was inspected and code signature verified.
    pub claims_signed: bool,
    pub signing_state: crate::bootstrap::HelperSigningState,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum IpcEnvelope {
    Request { request: HelperRequest },
    Response { response: HelperResponse },
    Error { code: String, message: String },
    Hello { protocol_version: u8, role: String },
}

#[must_use]
pub fn default_socket_path() -> PathBuf {
    if let Some(path) = std::env::var_os("MDM_HELPER_SOCKET") {
        return PathBuf::from(path);
    }
    #[cfg(target_os = "macos")]
    {
        PathBuf::from("/var/run/metadata-mask/helper.sock")
    }
    #[cfg(target_os = "linux")]
    {
        PathBuf::from("/var/run/metadata-mask/helper.sock")
    }
    #[cfg(target_os = "windows")]
    {
        crate::windows_pipe::default_named_pipe_path()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        PathBuf::from("/tmp/metadata-mask-helper.sock")
    }
}

#[must_use]
pub fn ipc_transport_label() -> &'static str {
    #[cfg(unix)]
    {
        "unix_socket"
    }
    #[cfg(windows)]
    {
        "named_pipe"
    }
    #[cfg(not(any(unix, windows)))]
    {
        "unavailable"
    }
}

#[must_use]
pub fn probe_helper_install() -> HelperInstallStatus {
    let endpoint = default_socket_path();
    let endpoint_display = endpoint.display().to_string();
    let transport = ipc_transport_label();
    let binary_hint = std::env::var_os("MDM_HELPER_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("metadata-mask-system-helper"));
    let signing_state = crate::bootstrap::inspect_helper_signing(&binary_hint);
    let claims_signed = signing_state == crate::bootstrap::HelperSigningState::Signed;
    let signing_for_missing = if signing_state == crate::bootstrap::HelperSigningState::Missing {
        crate::bootstrap::HelperSigningState::Missing
    } else {
        signing_state
    };

    #[cfg(unix)]
    {
        if !endpoint.exists() {
            return HelperInstallStatus {
                presence: HelperPresence::Missing,
                endpoint: endpoint_display,
                transport,
                detail: "Out-of-process helper socket is not installed. Use unsigned-dev LaunchAgent bootstrap for lab, or signed LaunchDaemon when certs exist. Desktop can use in-process fallback for planning only.".to_owned(),
                claims_signed: false,
                signing_state: signing_for_missing,
            };
        }
        match HelperClient::connect(&endpoint) {
            Ok(mut client) => match client.hello() {
                Ok(()) => HelperInstallStatus {
                    presence: HelperPresence::Installed,
                    endpoint: endpoint_display,
                    transport,
                    detail: if claims_signed {
                        "Out-of-process helper is reachable and claims_signed=true after codesign verification.".to_owned()
                    } else {
                        format!(
                            "Out-of-process helper is reachable. signing_state={signing_state:?}; not claiming signed."
                        )
                    },
                    claims_signed,
                    signing_state,
                },
                Err(error) => HelperInstallStatus {
                    presence: HelperPresence::Unreachable,
                    endpoint: endpoint_display,
                    transport,
                    detail: format!("Helper socket exists but hello failed: {error}"),
                    claims_signed: false,
                    signing_state,
                },
            },
            Err(error) => HelperInstallStatus {
                presence: HelperPresence::Unreachable,
                endpoint: endpoint_display,
                transport,
                detail: format!("Helper socket exists but connect failed: {error}"),
                claims_signed: false,
                signing_state,
            },
        }
    }

    #[cfg(windows)]
    {
        match HelperClient::connect(&endpoint) {
            Ok(mut client) => match client.hello() {
                Ok(()) => HelperInstallStatus {
                    presence: HelperPresence::Installed,
                    endpoint: endpoint_display,
                    transport,
                    detail: if claims_signed {
                        "Out-of-process helper is reachable over named pipe; claims_signed=true after Authenticode Valid.".to_owned()
                    } else {
                        format!(
                            "Out-of-process helper is reachable over named pipe. signing_state={signing_state:?}; not claiming signed."
                        )
                    },
                    claims_signed,
                    signing_state,
                },
                Err(error) => HelperInstallStatus {
                    presence: HelperPresence::Unreachable,
                    endpoint: endpoint_display,
                    transport,
                    detail: format!(
                        "Helper named pipe accepted a connection but hello failed: {error}"
                    ),
                    claims_signed: false,
                    signing_state,
                },
            },
            Err(_) => HelperInstallStatus {
                presence: HelperPresence::Missing,
                endpoint: endpoint_display,
                transport,
                detail: "Out-of-process helper named pipe is not listening. Use helper_bootstrap_plan(windows_*) or scripts/helper-bootstrap-windows.ps1 -DryRun; live service needs admin + MDM_HELPER_ALLOW_LIVE_SERVICE=1. Desktop can use in-process fallback for planning only.".to_owned(),
                claims_signed: false,
                signing_state: signing_for_missing,
            },
        }
    }

    #[cfg(not(any(unix, windows)))]
    {
        HelperInstallStatus {
            presence: HelperPresence::Missing,
            endpoint: endpoint_display,
            transport,
            detail: "Out-of-process helper transport is unavailable on this platform.".to_owned(),
            claims_signed: false,
            signing_state: signing_for_missing,
        }
    }
}

pub fn encode_frame(envelope: &IpcEnvelope) -> Result<Vec<u8>, HelperError> {
    let payload = serde_json::to_vec(envelope).map_err(|_| HelperError::Backend("ipc encode"))?;
    if payload.len() > MAX_IPC_FRAME_BYTES {
        return Err(HelperError::Backend("ipc frame too large"));
    }
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

pub fn decode_frame(payload: &[u8]) -> Result<IpcEnvelope, HelperError> {
    serde_json::from_slice(payload).map_err(|_| HelperError::Backend("ipc decode"))
}

pub fn read_frame(reader: &mut (impl Read + ?Sized)) -> Result<Option<IpcEnvelope>, HelperError> {
    let mut length_bytes = [0_u8; 4];
    match reader.read_exact(&mut length_bytes) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(_) => return Err(HelperError::Backend("ipc read length")),
    }
    let length = u32::from_le_bytes(length_bytes) as usize;
    if length == 0 || length > MAX_IPC_FRAME_BYTES {
        return Err(HelperError::Backend("ipc length invalid"));
    }
    let mut payload = vec![0_u8; length];
    reader
        .read_exact(&mut payload)
        .map_err(|_| HelperError::Backend("ipc read payload"))?;
    decode_frame(&payload).map(Some)
}

pub fn write_frame(
    writer: &mut (impl Write + ?Sized),
    envelope: &IpcEnvelope,
) -> Result<(), HelperError> {
    let frame = encode_frame(envelope)?;
    writer
        .write_all(&frame)
        .map_err(|_| HelperError::Backend("ipc write"))?;
    writer
        .flush()
        .map_err(|_| HelperError::Backend("ipc flush"))?;
    Ok(())
}

enum HelperTransport {
    #[cfg(unix)]
    Unix(std::os::unix::net::UnixStream),
    #[cfg(windows)]
    Pipe(NamedPipeStream),
    #[cfg(not(any(unix, windows)))]
    Unsupported,
}

pub struct HelperClient {
    transport: HelperTransport,
}

impl HelperClient {
    pub fn connect(path: &Path) -> Result<Self, HelperError> {
        #[cfg(unix)]
        {
            let stream = std::os::unix::net::UnixStream::connect(path)
                .map_err(|_| HelperError::Backend("helper connect failed"))?;
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .ok();
            stream
                .set_write_timeout(Some(std::time::Duration::from_secs(5)))
                .ok();
            Ok(Self {
                transport: HelperTransport::Unix(stream),
            })
        }
        #[cfg(windows)]
        {
            let stream = connect_named_pipe(path)?;
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
            let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(5)));
            Ok(Self {
                transport: HelperTransport::Pipe(stream),
            })
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = path;
            Err(HelperError::PlatformUnavailable(
                "out-of-process helper client is unavailable on this platform",
            ))
        }
    }

    pub fn connect_default() -> Result<Self, HelperError> {
        Self::connect(&default_socket_path())
    }

    pub fn hello(&mut self) -> Result<(), HelperError> {
        self.with_stream(|stream| {
            write_frame(
                stream,
                &IpcEnvelope::Hello {
                    protocol_version: HELPER_PROTOCOL_VERSION,
                    role: "desktop".to_owned(),
                },
            )?;
            match read_frame(stream)? {
                Some(IpcEnvelope::Hello {
                    protocol_version, ..
                }) if protocol_version == HELPER_PROTOCOL_VERSION => Ok(()),
                Some(IpcEnvelope::Error { .. }) => Err(HelperError::Backend("helper hello")),
                _ => Err(HelperError::Backend("unexpected hello reply")),
            }
        })
    }

    pub fn call(&mut self, request: HelperRequest) -> Result<HelperResponse, HelperError> {
        self.with_stream(|stream| {
            write_frame(stream, &IpcEnvelope::Request { request })?;
            match read_frame(stream)? {
                Some(IpcEnvelope::Response { response }) => Ok(response),
                Some(IpcEnvelope::Error { .. }) => {
                    Err(HelperError::Backend("helper returned error"))
                }
                Some(_) => Err(HelperError::Backend("unexpected helper reply")),
                None => Err(HelperError::Backend("helper closed connection")),
            }
        })
    }

    fn with_stream<T>(
        &mut self,
        f: impl FnOnce(&mut dyn ReadWrite) -> Result<T, HelperError>,
    ) -> Result<T, HelperError> {
        match &mut self.transport {
            #[cfg(unix)]
            HelperTransport::Unix(stream) => f(stream),
            #[cfg(windows)]
            HelperTransport::Pipe(stream) => f(stream),
            #[cfg(not(any(unix, windows)))]
            HelperTransport::Unsupported => Err(HelperError::PlatformUnavailable(
                "out-of-process helper client is unavailable on this platform",
            )),
        }
    }
}

trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{HelperOperation, SESSION_TOKEN_BYTES};

    #[test]
    fn round_trips_hello_frame() {
        let envelope = IpcEnvelope::Hello {
            protocol_version: HELPER_PROTOCOL_VERSION,
            role: "helper".to_owned(),
        };
        let frame = encode_frame(&envelope).expect("encode");
        assert_eq!(&frame[..4], &(frame.len() as u32 - 4).to_le_bytes());
        let decoded = decode_frame(&frame[4..]).expect("decode");
        assert_eq!(decoded, envelope);
    }

    #[test]
    fn encodes_request_without_private_key_field() {
        let request = HelperRequest {
            protocol_version: HELPER_PROTOCOL_VERSION,
            session_token: [7_u8; SESSION_TOKEN_BYTES],
            operation: HelperOperation::InspectTunnelState,
            consent: None,
            tunnel: None,
            hosts: None,
            resolver: None,
        };
        let bytes = serde_json::to_vec(&IpcEnvelope::Request { request }).expect("json");
        let text = String::from_utf8(bytes).expect("utf8");
        assert!(!text.contains("PrivateKey"));
        assert!(text.contains("inspect_tunnel_state"));
    }
}
