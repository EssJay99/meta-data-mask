//! Shared out-of-process helper IPC session handling.
//!
//! Same consent / session-token rules for Unix sockets and Windows named pipes.

use std::io::{Read, Write};
use std::sync::Mutex;

use crate::backend::{platform_backend, PlatformTunnelBackend};
use crate::ipc::{read_frame, write_frame, IpcEnvelope};
use crate::protocol::{HelperError, HelperRequest, HelperResponse, HELPER_PROTOCOL_VERSION};
use crate::session::HelperSession;
use crate::SESSION_TOKEN_BYTES;

pub struct HelperServerState {
    token: Option<[u8; SESSION_TOKEN_BYTES]>,
    session: Option<HelperSession<PlatformTunnelBackend>>,
}

impl HelperServerState {
    #[must_use]
    pub fn new() -> Self {
        Self {
            token: None,
            session: None,
        }
    }

    pub fn handle_request(
        &mut self,
        request: HelperRequest,
    ) -> Result<HelperResponse, HelperError> {
        match self.token {
            None => {
                self.token = Some(request.session_token);
                self.session = Some(HelperSession::new(
                    request.session_token,
                    platform_backend(),
                ));
            }
            Some(expected) if expected != request.session_token => {
                return Err(HelperError::Unauthorized);
            }
            Some(_) => {}
        }
        let session = self
            .session
            .as_mut()
            .ok_or(HelperError::Backend("session missing"))?;
        session.handle(request)
    }
}

impl Default for HelperServerState {
    fn default() -> Self {
        Self::new()
    }
}

/// Serve one connected helper client until EOF. Framing + consent rules match Unix IPC.
pub fn handle_ipc_client(
    stream: &mut (impl Read + Write),
    state: &Mutex<HelperServerState>,
) -> Result<(), HelperError> {
    loop {
        let envelope = match read_frame(stream)? {
            Some(value) => value,
            None => return Ok(()),
        };
        match envelope {
            IpcEnvelope::Hello {
                protocol_version, ..
            } => {
                if protocol_version != HELPER_PROTOCOL_VERSION {
                    write_frame(
                        stream,
                        &IpcEnvelope::Error {
                            code: "unsupported_version".to_owned(),
                            message: "helper protocol version mismatch".to_owned(),
                        },
                    )?;
                    continue;
                }
                write_frame(
                    stream,
                    &IpcEnvelope::Hello {
                        protocol_version: HELPER_PROTOCOL_VERSION,
                        role: "helper".to_owned(),
                    },
                )?;
            }
            IpcEnvelope::Request { request } => {
                let response = {
                    let mut guard = state
                        .lock()
                        .map_err(|_| HelperError::Backend("helper state lock poisoned"))?;
                    guard.handle_request(request)
                };
                match response {
                    Ok(response) => write_frame(stream, &IpcEnvelope::Response { response })?,
                    Err(error) => write_frame(
                        stream,
                        &IpcEnvelope::Error {
                            code: "helper_error".to_owned(),
                            message: error.to_string(),
                        },
                    )?,
                }
            }
            other => write_frame(
                stream,
                &IpcEnvelope::Error {
                    code: "unexpected".to_owned(),
                    message: format!("unsupported envelope: {other:?}"),
                },
            )?,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{HelperOperation, HelperRequest, SESSION_TOKEN_BYTES};
    use std::collections::VecDeque;
    use std::io::{self, Read, Write};
    use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    /// In-memory duplex for cross-OS IPC smoke (no sockets/pipes required).
    struct MemEnd {
        tx: Option<SyncSender<Vec<u8>>>,
        rx: Receiver<Vec<u8>>,
        buf: VecDeque<u8>,
    }

    fn mem_duplex() -> (MemEnd, MemEnd) {
        let (a_tx, a_rx) = sync_channel::<Vec<u8>>(32);
        let (b_tx, b_rx) = sync_channel::<Vec<u8>>(32);
        (
            MemEnd {
                tx: Some(a_tx),
                rx: b_rx,
                buf: VecDeque::new(),
            },
            MemEnd {
                tx: Some(b_tx),
                rx: a_rx,
                buf: VecDeque::new(),
            },
        )
    }

    impl Read for MemEnd {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if self.buf.is_empty() {
                match self.rx.recv_timeout(Duration::from_secs(2)) {
                    Ok(chunk) => self.buf.extend(chunk),
                    Err(_) => return Ok(0),
                }
            }
            let n = out.len().min(self.buf.len());
            for slot in out.iter_mut().take(n) {
                *slot = self.buf.pop_front().expect("buf");
            }
            Ok(n)
        }
    }

    impl Write for MemEnd {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let tx = self
                .tx
                .as_ref()
                .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "closed"))?;
            tx.send(buf.to_vec())
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "peer closed"))?;
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn in_memory_hello_and_inspect_round_trip() {
        let (mut server_end, mut client_end) = mem_duplex();
        let state = Arc::new(Mutex::new(HelperServerState::new()));
        let state_server = Arc::clone(&state);

        let server = thread::spawn(move || handle_ipc_client(&mut server_end, &state_server));

        write_frame(
            &mut client_end,
            &IpcEnvelope::Hello {
                protocol_version: HELPER_PROTOCOL_VERSION,
                role: "desktop".to_owned(),
            },
        )
        .expect("hello write");
        match read_frame(&mut client_end).expect("hello read") {
            Some(IpcEnvelope::Hello {
                protocol_version,
                role,
            }) => {
                assert_eq!(protocol_version, HELPER_PROTOCOL_VERSION);
                assert_eq!(role, "helper");
            }
            other => panic!("unexpected hello reply: {other:?}"),
        }

        let token = [3_u8; SESSION_TOKEN_BYTES];
        write_frame(
            &mut client_end,
            &IpcEnvelope::Request {
                request: HelperRequest {
                    protocol_version: HELPER_PROTOCOL_VERSION,
                    session_token: token,
                    operation: HelperOperation::InspectTunnelState,
                    consent: None,
                    tunnel: None,
                    hosts: None,
                    resolver: None,
                },
            },
        )
        .expect("inspect write");
        match read_frame(&mut client_end).expect("inspect read") {
            Some(IpcEnvelope::Response { response }) => {
                assert!(!response.claims_connected);
                assert!(!response.tunnel_up);
                assert_eq!(response.operation, HelperOperation::InspectTunnelState);
            }
            other => panic!("unexpected inspect reply: {other:?}"),
        }

        // Closing the client writer ends the server loop.
        client_end.tx = None;
        drop(client_end);
        server.join().expect("server").expect("handle_ipc_client");
    }

    #[test]
    fn rejects_bad_session_token_over_ipc() {
        let (mut server_end, mut client_end) = mem_duplex();
        let state = Arc::new(Mutex::new(HelperServerState::new()));
        let state_server = Arc::clone(&state);
        let server = thread::spawn(move || handle_ipc_client(&mut server_end, &state_server));

        let token_a = [1_u8; SESSION_TOKEN_BYTES];
        let token_b = [2_u8; SESSION_TOKEN_BYTES];
        write_frame(
            &mut client_end,
            &IpcEnvelope::Request {
                request: HelperRequest {
                    protocol_version: HELPER_PROTOCOL_VERSION,
                    session_token: token_a,
                    operation: HelperOperation::InspectTunnelState,
                    consent: None,
                    tunnel: None,
                    hosts: None,
                    resolver: None,
                },
            },
        )
        .expect("first");
        let _ = read_frame(&mut client_end).expect("first reply");

        write_frame(
            &mut client_end,
            &IpcEnvelope::Request {
                request: HelperRequest {
                    protocol_version: HELPER_PROTOCOL_VERSION,
                    session_token: token_b,
                    operation: HelperOperation::InspectTunnelState,
                    consent: None,
                    tunnel: None,
                    hosts: None,
                    resolver: None,
                },
            },
        )
        .expect("second");
        match read_frame(&mut client_end).expect("auth reply") {
            Some(IpcEnvelope::Error { code, message }) => {
                assert_eq!(code, "helper_error");
                assert!(message.to_ascii_lowercase().contains("auth"));
            }
            other => panic!("expected unauthorized error, got {other:?}"),
        }

        client_end.tx = None;
        drop(client_end);
        let _ = server.join();
    }
}
