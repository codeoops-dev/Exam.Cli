//! Cross-platform Inter-Process Communication (IPC) server speaking `exam-protocol`'s
//! 4-byte big-endian length-prefixed JSON framing over Windows Named Pipes (Windows)
//! or Unix Domain Sockets (Linux / macOS).

pub mod named_pipe;
#[cfg(unix)]
pub mod unix_socket;

use std::sync::Arc;

use tokio::sync::watch;

use crate::coordinator::SessionCoordinator;

pub use named_pipe::{read_frame_async, run_pipe_server, write_frame_async, IpcError};

#[cfg(windows)]
pub use named_pipe::send_request_over_pipe;

#[cfg(unix)]
pub use unix_socket::run_unix_socket_server;

/// Starts the platform-native IPC server at `endpoint` (Windows Named Pipe on Windows,
/// Unix Domain Socket on Linux/macOS) until `shutdown_rx` signals `true`.
pub async fn run_ipc_server(
    endpoint: String,
    coordinator: Arc<SessionCoordinator>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), IpcError> {
    #[cfg(windows)]
    {
        run_pipe_server(endpoint, coordinator, shutdown_rx).await
    }
    #[cfg(unix)]
    {
        run_unix_socket_server(endpoint, coordinator, shutdown_rx).await
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (endpoint, coordinator, shutdown_rx);
        Err(IpcError::UnsupportedPlatform)
    }
}
