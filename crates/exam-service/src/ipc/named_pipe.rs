//! Windows Named Pipe IPC server with 4-byte big-endian length-prefixed JSON framing.

use std::sync::Arc;
use std::time::Duration;

use exam_protocol::{
    encode_message, ProtocolError, ProtocolErrorCode, RequestEnvelope, ResponseEnvelope,
    FRAME_HEADER_LEN, MAX_MESSAGE_SIZE,
};
use serde::de::DeserializeOwned;
use serde::Serialize;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;
#[cfg(windows)]
use tokio::sync::Semaphore;
#[cfg(windows)]
use tracing::{error, info};
use tracing::{debug, warn};
use uuid::Uuid;

use crate::coordinator::SessionCoordinator;

/// Per-frame I/O timeout for IPC client connections to mitigate slowloris/hung-client DoS.
pub(crate) const IPC_IO_TIMEOUT: Duration = Duration::from_secs(15);

/// Maximum number of concurrent IPC client connections accepted simultaneously.
pub(crate) const MAX_CONCURRENT_IPC_CLIENTS: usize = 64;

/// Errors returned by the IPC transport layer.
#[derive(Debug, Error)]
pub enum IpcError {
    #[error("IPC I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("IPC protocol error: {0}")]
    Protocol(#[from] ProtocolError),

    #[error("named pipe IPC is only supported on Windows")]
    UnsupportedPlatform,
}

/// Reads a single length-prefixed JSON frame asynchronously while enforcing
/// [`exam_protocol::MAX_MESSAGE_SIZE`].
pub async fn read_frame_async<R, T>(reader: &mut R) -> Result<T, ProtocolError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut header = [0u8; FRAME_HEADER_LEN];
    reader.read_exact(&mut header).await?;

    let declared_len = u32::from_be_bytes(header) as usize;
    if declared_len == 0 {
        return Err(ProtocolError::InvalidFrame(
            "frame payload length must be greater than zero".to_string(),
        ));
    }
    if declared_len > MAX_MESSAGE_SIZE {
        return Err(ProtocolError::MessageTooLarge {
            size: declared_len,
            max: MAX_MESSAGE_SIZE,
        });
    }

    let mut body = vec![0u8; declared_len];
    reader.read_exact(&mut body).await?;
    Ok(serde_json::from_slice(&body)?)
}

/// Encodes and writes a single length-prefixed JSON frame asynchronously.
pub async fn write_frame_async<W, T>(writer: &mut W, message: &T) -> Result<(), ProtocolError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let frame = encode_message(message)?;
    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}

pub(crate) async fn handle_client_stream<S>(mut stream: S, coordinator: Arc<SessionCoordinator>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        let read_res =
            tokio::time::timeout(IPC_IO_TIMEOUT, read_frame_async::<_, RequestEnvelope>(&mut stream))
                .await;
        match read_res {
            Ok(Ok(envelope)) => {
                debug!(request_id = %envelope.request_id, "Received IPC request");
                let response = coordinator.handle_request(envelope).await;
                let write_res =
                    tokio::time::timeout(IPC_IO_TIMEOUT, write_frame_async(&mut stream, &response))
                        .await;
                if !matches!(write_res, Ok(Ok(()))) {
                    warn!("Failed or timed out writing IPC response");
                    break;
                }
            }
            Ok(Err(ProtocolError::Io(ref io_err)))
                if matches!(
                    io_err.kind(),
                    std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::ConnectionReset
                ) =>
            {
                debug!("IPC client disconnected cleanly");
                break;
            }
            Ok(Err(err)) => {
                warn!(error = %err, "Rejected invalid IPC frame");
                let error_resp = ResponseEnvelope::error(
                    Uuid::nil(),
                    ProtocolErrorCode::InvalidRequest,
                    err.to_string(),
                );
                let _ = tokio::time::timeout(
                    IPC_IO_TIMEOUT,
                    write_frame_async(&mut stream, &error_resp),
                )
                .await;
                break;
            }
            Err(_) => {
                debug!("IPC client read timed out; closing connection");
                break;
            }
        }
    }
}

/// Runs the Windows Named Pipe IPC server until `shutdown_rx` signals `true`.
///
/// Rejects remote SMB pipe clients (`reject_remote_clients(true)`), bounds concurrent
/// connections via a semaphore, and pre-creates the next pipe instance immediately.
#[cfg(windows)]
pub async fn run_pipe_server(
    pipe_name: String,
    coordinator: Arc<SessionCoordinator>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), IpcError> {
    use tokio::net::windows::named_pipe::ServerOptions;

    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_IPC_CLIENTS));
    let mut server = ServerOptions::new()
        .first_pipe_instance(true)
        .reject_remote_clients(true)
        .create(&pipe_name)?;

    info!(pipe = %pipe_name, "Named pipe IPC server listening (local clients only)");

    loop {
        tokio::select! {
            connect_res = server.connect() => {
                if let Err(err) = connect_res {
                    error!(error = %err, pipe = %pipe_name, "Named pipe connect() failed");
                    continue;
                }

                let connected_client = server;
                server = match ServerOptions::new()
                    .reject_remote_clients(true)
                    .create(&pipe_name)
                {
                    Ok(next) => next,
                    Err(err) => {
                        error!(error = %err, pipe = %pipe_name, "Failed to create next pipe instance");
                        return Err(IpcError::Io(err));
                    }
                };

                let Ok(permit) = semaphore.clone().try_acquire_owned() else {
                    warn!("IPC concurrent client limit reached; dropping excess connection");
                    continue;
                };

                let coord = Arc::clone(&coordinator);
                tokio::spawn(async move {
                    let _permit = permit;
                    handle_client_stream(connected_client, coord).await;
                });
            }
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    info!(pipe = %pipe_name, "Named pipe IPC server shutting down");
                    break;
                }
            }
        }
    }

    Ok(())
}

/// Stub for non-Windows compilation targets.
#[cfg(not(windows))]
pub async fn run_pipe_server(
    _pipe_name: String,
    _coordinator: Arc<SessionCoordinator>,
    _shutdown_rx: watch::Receiver<bool>,
) -> Result<(), IpcError> {
    Err(IpcError::UnsupportedPlatform)
}

/// Connects to a running Windows Named Pipe server, sends one [`RequestEnvelope`],
/// and reads back the [`ResponseEnvelope`].
#[cfg(windows)]
pub async fn send_request_over_pipe(
    pipe_name: &str,
    request: &RequestEnvelope,
) -> Result<ResponseEnvelope, IpcError> {
    use std::time::Duration;
    use tokio::net::windows::named_pipe::ClientOptions;

    const ERROR_PIPE_BUSY: i32 = 231;

    let mut client = loop {
        match ClientOptions::new().open(pipe_name) {
            Ok(client) => break client,
            Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            Err(err) => return Err(IpcError::Io(err)),
        }
    };

    write_frame_async(&mut client, request).await?;
    let response = read_frame_async(&mut client).await?;
    Ok(response)
}
