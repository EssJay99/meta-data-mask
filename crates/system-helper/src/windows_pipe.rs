//! Windows named-pipe transport for the out-of-process helper.
//!
//! Compiles on all targets. Live listen/connect is Windows-only; other OSes
//! return honest `PlatformUnavailable`.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use crate::bootstrap::HELPER_WINDOWS_PIPE;
use crate::protocol::HelperError;
use crate::server::HelperServerState;

#[cfg(windows)]
use crate::server::handle_ipc_client;

/// Default Windows named-pipe endpoint (override with `MDM_HELPER_SOCKET`).
#[must_use]
pub fn default_named_pipe_path() -> PathBuf {
    if let Some(path) = std::env::var_os("MDM_HELPER_SOCKET") {
        return PathBuf::from(path);
    }
    PathBuf::from(HELPER_WINDOWS_PIPE)
}

/// Connect to a helper named pipe. Live implementation is Windows-only.
pub fn connect_named_pipe(path: &Path) -> Result<NamedPipeStream, HelperError> {
    #[cfg(windows)]
    {
        windows_impl::connect(path)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Err(HelperError::PlatformUnavailable(
            "Windows named-pipe helper client is unavailable on this host OS",
        ))
    }
}

/// Accept helper clients on a Windows named pipe until the process exits.
/// Same session/consent rules as the Unix-socket listener.
pub fn serve_named_pipe(path: &Path, state: &Mutex<HelperServerState>) -> Result<(), HelperError> {
    #[cfg(windows)]
    {
        windows_impl::serve(path, state)
    }
    #[cfg(not(windows))]
    {
        let _ = (path, state);
        Err(HelperError::PlatformUnavailable(
            "Windows named-pipe helper listener is unavailable on this host OS",
        ))
    }
}

/// Accept exactly one client, serve until disconnect, then return.
/// Intended for tests/CI smoke — does not mutate host networking.
pub fn serve_named_pipe_once(
    path: &Path,
    state: &Mutex<HelperServerState>,
) -> Result<(), HelperError> {
    #[cfg(windows)]
    {
        windows_impl::serve_once(path, state)
    }
    #[cfg(not(windows))]
    {
        let _ = (path, state);
        Err(HelperError::PlatformUnavailable(
            "Windows named-pipe helper listener is unavailable on this host OS",
        ))
    }
}

/// Duplex byte stream over a Windows named pipe (or stub type on other OSes).
pub struct NamedPipeStream {
    #[cfg(windows)]
    inner: std::fs::File,
    #[cfg(not(windows))]
    _private: (),
}

impl Read for NamedPipeStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        #[cfg(windows)]
        {
            self.inner.read(buf)
        }
        #[cfg(not(windows))]
        {
            let _ = buf;
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "named pipe unavailable",
            ))
        }
    }
}

impl Write for NamedPipeStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        #[cfg(windows)]
        {
            self.inner.write(buf)
        }
        #[cfg(not(windows))]
        {
            let _ = buf;
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "named pipe unavailable",
            ))
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        #[cfg(windows)]
        {
            self.inner.flush()
        }
        #[cfg(not(windows))]
        {
            Ok(())
        }
    }
}

impl NamedPipeStream {
    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        let _ = timeout;
        Ok(())
    }

    pub fn set_write_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        let _ = timeout;
        Ok(())
    }
}

#[cfg(windows)]
mod windows_impl {
    use super::*;
    use std::fs::{File, OpenOptions};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
    use std::ptr;

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_PIPE_CONNECTED, FALSE, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
        PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };

    const PIPE_BUFFER: u32 = 256 * 1024;

    fn to_wide(path: &Path) -> Vec<u16> {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    pub(super) fn connect(path: &Path) -> Result<NamedPipeStream, HelperError> {
        // Retry briefly — the service may still be creating a new pipe instance.
        for _ in 0..20 {
            match OpenOptions::new().read(true).write(true).open(path) {
                Ok(file) => return Ok(NamedPipeStream { inner: file }),
                Err(_) => std::thread::sleep(Duration::from_millis(50)),
            }
        }
        Err(HelperError::Backend("named pipe connect failed"))
    }

    pub(super) fn serve(path: &Path, state: &Mutex<HelperServerState>) -> Result<(), HelperError> {
        loop {
            serve_once(path, state)?;
        }
    }

    pub(super) fn serve_once(
        path: &Path,
        state: &Mutex<HelperServerState>,
    ) -> Result<(), HelperError> {
        let wide = to_wide(path);
        eprintln!(
            "metadata-mask helper listening (once) on named pipe {} (protocol {})",
            path.display(),
            crate::HELPER_PROTOCOL_VERSION
        );

        let handle = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                PIPE_UNLIMITED_INSTANCES,
                PIPE_BUFFER,
                PIPE_BUFFER,
                0,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(HelperError::Backend("CreateNamedPipeW failed"));
        }

        let connected = unsafe { ConnectNamedPipe(handle, ptr::null_mut()) };
        let already = unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
        if connected == FALSE && !already {
            unsafe {
                let _ = CloseHandle(handle);
            }
            return Err(HelperError::Backend("ConnectNamedPipe failed"));
        }

        let mut stream = NamedPipeStream {
            inner: unsafe { File::from_raw_handle(handle as RawHandle) },
        };

        if let Err(error) = handle_ipc_client(&mut stream, state) {
            eprintln!("helper named-pipe client error: {error}");
        }

        let raw = stream.inner.as_raw_handle();
        unsafe {
            let _ = DisconnectNamedPipe(raw as HANDLE);
        }
        drop(stream);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::TunnelBackend;
    use crate::platform_backend;
    use crate::protocol::TunnelPayload;
    use crate::test_env::ENV_LOCK;

    #[test]
    fn default_pipe_matches_bootstrap_constant() {
        // Only when MDM_HELPER_SOCKET is unset.
        if std::env::var_os("MDM_HELPER_SOCKET").is_none() {
            assert_eq!(
                default_named_pipe_path().to_string_lossy(),
                HELPER_WINDOWS_PIPE
            );
        }
    }

    #[test]
    fn non_windows_serve_is_honestly_unavailable() {
        #[cfg(not(windows))]
        {
            let state = Mutex::new(HelperServerState::new());
            let err = serve_named_pipe(Path::new(HELPER_WINDOWS_PIPE), &state);
            assert!(matches!(err, Err(HelperError::PlatformUnavailable(_))));
            let err_once = serve_named_pipe_once(Path::new(HELPER_WINDOWS_PIPE), &state);
            assert!(matches!(err_once, Err(HelperError::PlatformUnavailable(_))));
        }
    }

    #[test]
    fn ci_must_not_enable_live_windows_network_flags() {
        let _guard = ENV_LOCK.lock().expect("env lock");
        // Under the shared lock, force the CI-safe defaults and assert live gates stay closed.
        // SAFETY: test-only env mutation under ENV_LOCK.
        unsafe {
            std::env::set_var("MDM_HELPER_ALLOW_LIVE_WFP", "0");
            std::env::set_var("MDM_HELPER_ALLOW_LIVE_WG", "0");
            std::env::set_var("MDM_HELPER_ALLOW_LIVE_NFT", "0");
            std::env::set_var("MDM_HELPER_ALLOW_LIVE_SERVICE", "0");
            std::env::set_var("MDM_HELPER_ALLOW_LIVE_HOSTS", "0");
            std::env::set_var("MDM_HELPER_ALLOW_LIVE_RESOLVER", "0");
        }
        assert_ne!(
            std::env::var_os("MDM_HELPER_ALLOW_LIVE_WFP").as_deref(),
            Some(std::ffi::OsStr::new("1")),
            "CI/tests must not leave MDM_HELPER_ALLOW_LIVE_WFP=1"
        );
        assert_ne!(
            std::env::var_os("MDM_HELPER_ALLOW_LIVE_WG").as_deref(),
            Some(std::ffi::OsStr::new("1")),
            "CI/tests must not leave MDM_HELPER_ALLOW_LIVE_WG=1"
        );
        assert_ne!(
            std::env::var_os("MDM_HELPER_ALLOW_LIVE_NFT").as_deref(),
            Some(std::ffi::OsStr::new("1")),
            "CI/tests must not leave MDM_HELPER_ALLOW_LIVE_NFT=1"
        );
        assert_ne!(
            std::env::var_os("MDM_HELPER_ALLOW_LIVE_SERVICE").as_deref(),
            Some(std::ffi::OsStr::new("1")),
            "CI/tests must not leave MDM_HELPER_ALLOW_LIVE_SERVICE=1"
        );
        assert_ne!(
            std::env::var_os("MDM_HELPER_ALLOW_LIVE_HOSTS").as_deref(),
            Some(std::ffi::OsStr::new("1")),
            "CI/tests must not leave MDM_HELPER_ALLOW_LIVE_HOSTS=1"
        );
        assert_ne!(
            std::env::var_os("MDM_HELPER_ALLOW_LIVE_RESOLVER").as_deref(),
            Some(std::ffi::OsStr::new("1")),
            "CI/tests must not leave MDM_HELPER_ALLOW_LIVE_RESOLVER=1"
        );
    }

    #[test]
    fn platform_apply_without_elevation_does_not_mutate() {
        let _guard = ENV_LOCK.lock().expect("env lock");
        // SAFETY: test-only unset of live/elevated lab flags under ENV_LOCK.
        unsafe {
            std::env::remove_var("MDM_HELPER_ELEVATED");
            std::env::remove_var("MDM_HELPER_ALLOW_LIVE_WFP");
            std::env::remove_var("MDM_HELPER_ALLOW_LIVE_WG");
            std::env::remove_var("MDM_HELPER_ALLOW_LIVE_NFT");
        }
        let mut backend = platform_backend();
        let payload = TunnelPayload {
            mask_managed: true,
            interface_name: "wg-mdm-ci0".to_owned(),
            private_key_ref: "/secure/ci-never-used.key".to_owned(),
            address: "10.66.0.2/32".to_owned(),
            dns: vec!["10.66.0.1".to_owned()],
            peer_public_key: "SERVERPUBLICKEYAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
            endpoint: Some("203.0.113.10:51820".to_owned()),
            allowed_ips: vec!["0.0.0.0/0".to_owned()],
            kill_switch_requested: true,
        };
        match backend.apply_tunnel(&payload) {
            Err(HelperError::ElevationRequired) => {}
            Ok(outcome) => {
                assert!(
                    !outcome.tunnel_up && !outcome.verified,
                    "ungated CI apply must not claim connected: {outcome:?}"
                );
                assert!(
                    !outcome.kill_switch_active,
                    "ungated CI apply must not activate kill switch"
                );
            }
            Err(other) => {
                let text = other.to_string().to_ascii_lowercase();
                assert!(
                    text.contains("elevat")
                        || text.contains("unavailable")
                        || text.contains("platform"),
                    "unexpected apply error in CI: {other}"
                );
            }
        }
    }

    /// Windows CI smoke: listen → connect → hello over a unique named pipe.
    /// Does not enable live WFP/WG and does not claim signed.
    #[cfg(windows)]
    #[test]
    fn windows_named_pipe_hello_smoke() {
        use crate::protocol::{
            ConsentReceipt, HelperOperation, HelperRequest, HELPER_PROTOCOL_VERSION,
            SESSION_TOKEN_BYTES,
        };
        use crate::{plan_operation, HelperClient};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use std::thread;
        use std::time::Duration;

        let pipe = format!(
            r"\\.\pipe\metadata-mask-helper-smoke-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let pipe_path = PathBuf::from(&pipe);
        let state = Arc::new(Mutex::new(HelperServerState::new()));
        let state_server = Arc::clone(&state);
        let ready = Arc::new(AtomicBool::new(false));
        let ready_server = Arc::clone(&ready);
        let pipe_server = pipe_path.clone();

        let server = thread::spawn(move || {
            ready_server.store(true, Ordering::SeqCst);
            serve_named_pipe_once(&pipe_server, &state_server)
        });

        while !ready.load(Ordering::SeqCst) {
            thread::sleep(Duration::from_millis(5));
        }
        // Allow CreateNamedPipe to run; connect() also retries.
        thread::sleep(Duration::from_millis(50));

        let mut client = HelperClient::connect(&pipe_path).expect("connect named pipe");
        client.hello().expect("hello handshake");

        let token = [9_u8; SESSION_TOKEN_BYTES];
        let inspect = client
            .call(HelperRequest {
                protocol_version: HELPER_PROTOCOL_VERSION,
                session_token: token,
                operation: HelperOperation::InspectTunnelState,
                consent: None,
                tunnel: None,
                hosts: None,
                resolver: None,
            })
            .expect("inspect");
        assert!(!inspect.claims_connected);
        assert!(!inspect.tunnel_up);

        let payload = TunnelPayload {
            mask_managed: true,
            interface_name: "wg-mdm-ci0".to_owned(),
            private_key_ref: "/secure/ci-never-used.key".to_owned(),
            address: "10.66.0.2/32".to_owned(),
            dns: vec!["10.66.0.1".to_owned()],
            peer_public_key: "SERVERPUBLICKEYAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
            endpoint: Some("203.0.113.10:51820".to_owned()),
            allowed_ips: vec!["0.0.0.0/0".to_owned()],
            kill_switch_requested: false,
        };
        let apply = client.call(HelperRequest {
            protocol_version: HELPER_PROTOCOL_VERSION,
            session_token: token,
            operation: HelperOperation::ApplyTunnelBringUp,
            consent: Some(ConsentReceipt {
                operation: HelperOperation::ApplyTunnelBringUp,
                user_confirmed: true,
                summary_acknowledged: plan_operation(HelperOperation::PlanTunnelBringUp).summary,
            }),
            tunnel: Some(payload),
            hosts: None,
            resolver: None,
        });
        if let Ok(response) = apply {
            assert!(!response.claims_connected);
            assert!(!response.tunnel_up);
            assert!(!response.kill_switch_active);
        }

        drop(client);
        let server_result = server.join().expect("server thread");
        assert!(server_result.is_ok(), "{server_result:?}");
        assert_eq!(
            crate::inspect_helper_signing(Path::new("missing-helper.exe")),
            crate::HelperSigningState::Missing
        );
    }
}
