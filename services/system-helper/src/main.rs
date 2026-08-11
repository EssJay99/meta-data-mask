use std::env;
use std::path::PathBuf;
use std::sync::Mutex;
#[cfg(unix)]
use std::time::Duration;

#[cfg(unix)]
use anyhow::Context;
use anyhow::Result;
#[cfg(not(any(unix, windows)))]
use metadata_mask_system_helper::HELPER_PROTOCOL_VERSION;
#[cfg(windows)]
use metadata_mask_system_helper::{default_named_pipe_path, serve_named_pipe, HelperServerState};
#[cfg(unix)]
use metadata_mask_system_helper::{
    default_socket_path, handle_ipc_client, HelperServerState, HELPER_PROTOCOL_VERSION,
};

#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};

fn main() -> Result<()> {
    #[cfg(unix)]
    {
        let socket_path = env::var_os("MDM_HELPER_SOCKET")
            .map(PathBuf::from)
            .unwrap_or_else(default_socket_path);
        run_unix(socket_path)
    }

    #[cfg(windows)]
    {
        let pipe_path = env::var_os("MDM_HELPER_SOCKET")
            .map(PathBuf::from)
            .unwrap_or_else(default_named_pipe_path);
        run_windows_named_pipe(pipe_path)
    }

    #[cfg(not(any(unix, windows)))]
    {
        anyhow::bail!(
            "metadata-mask-system-helper-service requires Unix sockets or Windows named pipes"
        );
    }
}

#[cfg(unix)]
fn run_unix(socket_path: PathBuf) -> Result<()> {
    if let Some(parent) = socket_path.parent() {
        fs::create_dir_all(parent).with_context(|| {
            format!(
                "unable to create helper socket directory {}",
                parent.display()
            )
        })?;
    }
    if socket_path.exists() {
        fs::remove_file(&socket_path).ok();
    }

    let listener = UnixListener::bind(&socket_path)
        .with_context(|| format!("unable to bind {}", socket_path.display()))?;
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600));
    }

    eprintln!(
        "metadata-mask helper listening on {} (protocol {})",
        socket_path.display(),
        HELPER_PROTOCOL_VERSION
    );

    let state = Mutex::new(HelperServerState::new());
    for connection in listener.incoming() {
        match connection {
            Ok(stream) => {
                if let Err(error) = handle_unix_client(stream, &state) {
                    eprintln!("helper client error: {error:#}");
                }
            }
            Err(error) => eprintln!("helper accept error: {error}"),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn handle_unix_client(mut stream: UnixStream, state: &Mutex<HelperServerState>) -> Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;
    handle_ipc_client(&mut stream, state).map_err(|error| anyhow::anyhow!("{error}"))
}

#[cfg(windows)]
fn run_windows_named_pipe(pipe_path: PathBuf) -> Result<()> {
    let state = Mutex::new(HelperServerState::new());
    serve_named_pipe(&pipe_path, &state).map_err(|error| anyhow::anyhow!("{error}"))
}
