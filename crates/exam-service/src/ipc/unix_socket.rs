//! Unix Domain Socket IPC server for Linux and macOS using the exact same
//! 4-byte big-endian length-prefixed JSON framing as Windows Named Pipes.

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;

use tokio::net::UnixListener;
use tokio::sync::{watch, Semaphore};
use tracing::{error, info, warn};

use crate::coordinator::SessionCoordinator;
use crate::ipc::named_pipe::{handle_client_stream, IpcError, MAX_CONCURRENT_IPC_CLIENTS};

/// Runs the Unix Domain Socket IPC server at `socket_path` until `shutdown_rx` signals `true`.
pub async fn run_unix_socket_server(
    socket_path: String,
    coordinator: Arc<SessionCoordinator>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), IpcError> {
    let path = Path::new(&socket_path);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    if path.exists() {
        let _ = fs::remove_file(path);
    }

    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_IPC_CLIENTS));
    let listener = UnixListener::bind(path)?;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o660));
    info!(socket = %socket_path, "Unix Domain Socket IPC server listening");

    loop {
        tokio::select! {
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, _addr)) => {
                        let Ok(permit) = semaphore.clone().try_acquire_owned() else {
                            warn!("IPC concurrent client limit reached; dropping excess connection");
                            continue;
                        };
                        let coord = Arc::clone(&coordinator);
                        tokio::spawn(async move {
                            let _permit = permit;
                            handle_client_stream(stream, coord).await;
                        });
                    }
                    Err(err) => {
                        error!(error = %err, socket = %socket_path, "Unix socket accept() failed");
                    }
                }
            }
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    info!(socket = %socket_path, "Unix Domain Socket IPC server shutting down");
                    break;
                }
            }
        }
    }

    let _ = fs::remove_file(path);
    Ok(())
}
