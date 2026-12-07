//! Cross-platform IPC client for communicating with `ExamCliService`.
//!
//! - On Windows: connects via Named Pipe (`tokio::net::windows::named_pipe::ClientOptions`)
//!   with exponential-backoff retry on `ERROR_PIPE_BUSY` (231).
//! - On Linux/macOS (Unix): connects via Unix Domain Socket (`tokio::net::UnixStream`).
//!
//! This module is intentionally stateless: each CLI invocation opens an IPC
//! connection, exchanges a single 4-byte big-endian length-prefixed JSON
//! `RequestEnvelope` / `ResponseEnvelope`, validates protocol version and
//! `request_id` correlation, and closes the connection.

use std::io;
use std::time::Duration;

use exam_protocol::{
    decode_message, default_ipc_endpoint, encode_message, ProtocolError, ProtocolVersion, Request,
    RequestEnvelope, ResponseEnvelope, CURRENT_PROTOCOL_VERSION, FRAME_HEADER_LEN,
    MAX_MESSAGE_SIZE,
};
use serde::de::DeserializeOwned;
use serde::Serialize;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;
use uuid::Uuid;

/// Win32 `ERROR_FILE_NOT_FOUND` (2): named pipe does not exist (service offline).
#[cfg_attr(not(windows), allow(dead_code))]
pub const ERROR_FILE_NOT_FOUND: i32 = 2;

/// Win32 `ERROR_ACCESS_DENIED` (5): caller lacks permission to open the pipe.
#[cfg_attr(not(windows), allow(dead_code))]
pub const ERROR_ACCESS_DENIED: i32 = 5;

/// Win32 `ERROR_PIPE_BUSY` (231): all pipe instances are currently busy.
#[cfg(windows)]
pub const ERROR_PIPE_BUSY: i32 = 231;

/// Configuration for [`IpcClient`].
#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub pipe_name: String,
    pub connect_timeout: Duration,
    pub io_timeout: Duration,
    #[cfg_attr(not(windows), allow(dead_code))]
    pub initial_retry_delay: Duration,
    #[cfg_attr(not(windows), allow(dead_code))]
    pub max_retry_delay: Duration,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            pipe_name: default_ipc_endpoint().to_string(),
            connect_timeout: Duration::from_secs(5),
            io_timeout: Duration::from_secs(15),
            initial_retry_delay: Duration::from_millis(25),
            max_retry_delay: Duration::from_millis(250),
        }
    }
}

impl ClientConfig {
    /// Creates a client configuration targeting the given IPC endpoint
    /// (Windows Named Pipe path or Unix Domain Socket path).
    pub fn with_pipe_name(pipe_name: impl Into<String>) -> Self {
        Self {
            pipe_name: pipe_name.into(),
            ..Self::default()
        }
    }
}

/// Errors produced by the CLI IPC client.
#[derive(Debug, Error)]
pub enum ClientError {
    #[error("request validation failed: {0}")]
    Validation(#[source] ProtocolError),

    #[error("ExamCliService is not reachable at endpoint '{pipe_name}'")]
    ServiceUnavailable {
        pipe_name: String,
        #[source]
        source: io::Error,
    },

    #[error("access denied while connecting to endpoint '{pipe_name}'")]
    AccessDenied {
        pipe_name: String,
        #[source]
        source: io::Error,
    },

    #[error("timed out connecting to endpoint '{pipe_name}' after {elapsed_ms} ms (service busy)")]
    ConnectTimeout {
        pipe_name: String,
        elapsed_ms: u128,
    },

    #[error("timed out waiting for response from ExamCliService after {timeout_ms} ms")]
    IoTimeout { timeout_ms: u128 },

    #[error("protocol framing or serialization error: {0}")]
    Protocol(#[from] ProtocolError),

    #[error("incompatible protocol version from service: expected {expected}, got {actual}")]
    IncompatibleVersion {
        expected: ProtocolVersion,
        actual: ProtocolVersion,
    },

    #[error("response request_id mismatch: expected {expected}, got {actual}")]
    RequestIdMismatch { expected: Uuid, actual: Uuid },

    #[error("IPC I/O error: {0}")]
    Io(#[from] io::Error),

    #[cfg(not(any(windows, unix)))]
    #[error("local IPC is only supported on Windows (Named Pipe) and Unix (Unix Domain Socket)")]
    UnsupportedPlatform,
}

/// Thin, stateless IPC client for `ExamCliService`.
#[derive(Debug, Clone)]
pub struct IpcClient {
    config: ClientConfig,
}

impl IpcClient {
    /// Creates a new IPC client with the given configuration.
    pub fn new(config: ClientConfig) -> Self {
        Self { config }
    }

    /// Creates a new IPC client targeting `pipe_name` (Named Pipe or Unix Socket)
    /// with default timeouts and retry policy.
    pub fn with_pipe_name(pipe_name: impl Into<String>) -> Self {
        Self::new(ClientConfig::with_pipe_name(pipe_name))
    }

    /// Builds a [`RequestEnvelope`] for `request`, validates it, sends it over the
    /// configured IPC transport, and returns the validated [`ResponseEnvelope`].
    pub async fn send_request(&self, request: Request) -> Result<ResponseEnvelope, ClientError> {
        let envelope = RequestEnvelope::new(request);
        self.send_envelope(&envelope).await
    }

    /// Validates and sends an explicit [`RequestEnvelope`], then reads and verifies
    /// the correlated [`ResponseEnvelope`].
    pub async fn send_envelope(
        &self,
        envelope: &RequestEnvelope,
    ) -> Result<ResponseEnvelope, ClientError> {
        envelope.validate().map_err(ClientError::Validation)?;

        #[cfg(windows)]
        {
            let mut pipe = self.connect_with_retry().await?;
            self.exchange_on_stream(&mut pipe, envelope).await
        }

        #[cfg(unix)]
        {
            let mut stream = self.connect_unix().await?;
            self.exchange_on_stream(&mut stream, envelope).await
        }

        #[cfg(not(any(windows, unix)))]
        {
            let _ = envelope;
            Err(ClientError::UnsupportedPlatform)
        }
    }

    #[cfg(any(windows, unix))]
    async fn exchange_on_stream<S>(
        &self,
        stream: &mut S,
        envelope: &RequestEnvelope,
    ) -> Result<ResponseEnvelope, ClientError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let response = timeout(self.config.io_timeout, async {
            write_framed_async(stream, envelope).await?;
            read_framed_async::<_, ResponseEnvelope>(stream).await
        })
        .await
        .map_err(|_| ClientError::IoTimeout {
            timeout_ms: self.config.io_timeout.as_millis(),
        })??;

        verify_response(envelope, &response)?;
        Ok(response)
    }

    #[cfg(windows)]
    async fn connect_with_retry(
        &self,
    ) -> Result<tokio::net::windows::named_pipe::NamedPipeClient, ClientError> {
        use tokio::net::windows::named_pipe::ClientOptions;
        use tokio::time::{sleep, Instant};

        let started = Instant::now();
        let deadline = started + self.config.connect_timeout;
        let mut delay = self.config.initial_retry_delay;

        loop {
            match ClientOptions::new().open(&self.config.pipe_name) {
                Ok(client) => return Ok(client),
                Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(ClientError::ConnectTimeout {
                            pipe_name: self.config.pipe_name.clone(),
                            elapsed_ms: started.elapsed().as_millis(),
                        });
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    sleep(delay.min(remaining)).await;
                    delay = (delay * 2).min(self.config.max_retry_delay);
                }
                Err(err) if err.raw_os_error() == Some(ERROR_FILE_NOT_FOUND) => {
                    return Err(ClientError::ServiceUnavailable {
                        pipe_name: self.config.pipe_name.clone(),
                        source: err,
                    });
                }
                Err(err) if err.raw_os_error() == Some(ERROR_ACCESS_DENIED) => {
                    return Err(ClientError::AccessDenied {
                        pipe_name: self.config.pipe_name.clone(),
                        source: err,
                    });
                }
                Err(err) => return Err(ClientError::Io(err)),
            }
        }
    }

    #[cfg(unix)]
    async fn connect_unix(&self) -> Result<tokio::net::UnixStream, ClientError> {
        use tokio::net::UnixStream;
        use tokio::time::Instant;

        let started = Instant::now();
        match timeout(
            self.config.connect_timeout,
            UnixStream::connect(&self.config.pipe_name),
        )
        .await
        {
            Ok(Ok(stream)) => Ok(stream),
            Ok(Err(err))
                if matches!(
                    err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                ) =>
            {
                Err(ClientError::ServiceUnavailable {
                    pipe_name: self.config.pipe_name.clone(),
                    source: err,
                })
            }
            Ok(Err(err)) if err.kind() == io::ErrorKind::PermissionDenied => {
                Err(ClientError::AccessDenied {
                    pipe_name: self.config.pipe_name.clone(),
                    source: err,
                })
            }
            Ok(Err(err)) => Err(ClientError::Io(err)),
            Err(_) => Err(ClientError::ConnectTimeout {
                pipe_name: self.config.pipe_name.clone(),
                elapsed_ms: started.elapsed().as_millis(),
            }),
        }
    }
}

/// Verifies protocol version compatibility and `request_id` correlation on a received response.
pub fn verify_response(
    request: &RequestEnvelope,
    response: &ResponseEnvelope,
) -> Result<(), ClientError> {
    if !response
        .version
        .is_compatible_with(&CURRENT_PROTOCOL_VERSION)
    {
        return Err(ClientError::IncompatibleVersion {
            expected: CURRENT_PROTOCOL_VERSION,
            actual: response.version,
        });
    }

    if response.request_id != request.request_id {
        return Err(ClientError::RequestIdMismatch {
            expected: request.request_id,
            actual: response.request_id,
        });
    }

    Ok(())
}

/// Encodes `message` as a 4-byte big-endian length-prefixed JSON frame and writes it asynchronously.
pub async fn write_framed_async<W, T>(writer: &mut W, message: &T) -> Result<(), ClientError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let frame = encode_message(message)?;
    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads a 4-byte big-endian length-prefixed JSON frame asynchronously without allocating
/// more than [`MAX_MESSAGE_SIZE`] bytes.
pub async fn read_framed_async<R, T>(reader: &mut R) -> Result<T, ClientError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut header = [0u8; FRAME_HEADER_LEN];
    reader.read_exact(&mut header).await?;

    let declared_len = u32::from_be_bytes(header) as usize;
    if declared_len == 0 {
        return Err(ClientError::Protocol(ProtocolError::InvalidFrame(
            "frame payload length must be greater than zero".to_string(),
        )));
    }
    if declared_len > MAX_MESSAGE_SIZE {
        return Err(ClientError::Protocol(ProtocolError::MessageTooLarge {
            size: declared_len,
            max: MAX_MESSAGE_SIZE,
        }));
    }

    let mut frame = vec![0u8; FRAME_HEADER_LEN + declared_len];
    frame[..FRAME_HEADER_LEN].copy_from_slice(&header);
    reader
        .read_exact(&mut frame[FRAME_HEADER_LEN..])
        .await?;

    Ok(decode_message(&frame)?)
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use chrono::{TimeZone, Utc};
    use exam_protocol::{
        ExamAvailabilityDto, ExamResultDto, FileCheckDto, Response, ScheduledExamDto,
        SessionSnapshot, SessionStatusDto, WorkspaceCheckDto,
    };
    use tokio::net::windows::named_pipe::ServerOptions;
    use tokio::time::sleep;

    fn unique_pipe_name() -> String {
        format!(r"\\.\pipe\ExamCliClientTest-{}", Uuid::new_v4())
    }

    #[tokio::test]
    async fn named_pipe_round_trip_ping_start_list_check_and_results() {
        let pipe_name = unique_pipe_name();

        let server_pipe_name = pipe_name.clone();
        let server = ServerOptions::new()
            .first_pipe_instance(true)
            .create(&server_pipe_name)
            .expect("create first pipe instance");

        let server_task = tokio::spawn(async move {
            // 1. Ping -> Pong
            server.connect().await.expect("accept ping connection");
            let mut server = server;
            let req: RequestEnvelope = read_framed_async(&mut server)
                .await
                .expect("read ping request");
            assert_eq!(req.payload, Request::Ping);

            let resp = ResponseEnvelope::new(
                req.request_id,
                Response::Pong {
                    service_version: "0.1.0-test".to_string(),
                    uptime_secs: 95,
                },
            );
            write_framed_async(&mut server, &resp)
                .await
                .expect("write pong response");
            sleep(Duration::from_millis(20)).await;
            server.disconnect().expect("disconnect after ping");

            // 2. Start -> Started
            server.connect().await.expect("accept start connection");
            let req2: RequestEnvelope = read_framed_async(&mut server)
                .await
                .expect("read start request");
            assert_eq!(
                req2.payload,
                Request::Start {
                    token: "EXAM-SECRET-123".to_string(),
                    candidate_id: Some("student.42".to_string()),
                    accept_lockdown: true,
                }
            );

            let snapshot = SessionSnapshot {
                session_id: Some(Uuid::new_v4()),
                exam_id: Some("CS101".to_string()),
                exam_title: Some("Systems Exam".to_string()),
                candidate_id: Some("student.42".to_string()),
                status: SessionStatusDto::Running,
                started_at: None,
                ends_at: None,
                remaining_seconds: Some(3600),
                workspace_path: Some(r"C:\ExamWorkspace\s1".to_string()),
                allowed_files: vec!["solution.py".to_string()],
                message: Some("Started".to_string()),
                language: "python".to_string(),
                source_filename: "solution.py".to_string(),
                prompt_filename: "README.txt".to_string(),
                lockdown_active: true,
                bundle_path: None,
                receipt_code: None,
            };
            let resp2 = ResponseEnvelope::new(req2.request_id, Response::Started(snapshot));
            write_framed_async(&mut server, &resp2)
                .await
                .expect("write started response");
            sleep(Duration::from_millis(20)).await;
            server.disconnect().expect("disconnect after start");

            // 3. ListExams -> Exams
            server.connect().await.expect("accept list_exams connection");
            let req3: RequestEnvelope = read_framed_async(&mut server)
                .await
                .expect("read list_exams request");
            assert_eq!(req3.payload, Request::ListExams);

            let exams = vec![ScheduledExamDto {
                exam_id: "PY101".to_string(),
                title: "Python Midterm".to_string(),
                language: "python".to_string(),
                source_filename: "solution.py".to_string(),
                prompt_filename: "README.txt".to_string(),
                scheduled_start: Utc.with_ymd_and_hms(2026, 12, 8, 9, 0, 0).unwrap(),
                scheduled_end: Utc.with_ymd_and_hms(2026, 12, 8, 11, 0, 0).unwrap(),
                duration_secs: 7200,
                availability: ExamAvailabilityDto::Active,
            }];
            let resp3 = ResponseEnvelope::new(req3.request_id, Response::Exams(exams));
            write_framed_async(&mut server, &resp3)
                .await
                .expect("write exams response");
            sleep(Duration::from_millis(20)).await;
            server.disconnect().expect("disconnect after list_exams");

            // 4. Check -> CheckResult
            server.connect().await.expect("accept check connection");
            let req4: RequestEnvelope = read_framed_async(&mut server)
                .await
                .expect("read check request");
            assert_eq!(req4.payload, Request::Check);

            let check = WorkspaceCheckDto {
                session_id: Uuid::nil(),
                exam_id: "PY101".to_string(),
                language: "python".to_string(),
                files: vec![FileCheckDto {
                    relative_path: "solution.py".to_string(),
                    exists: true,
                    size_bytes: 128,
                    sha256: Some("abc123".to_string()),
                    non_empty: true,
                }],
                syntax_check_passed: Some(true),
                syntax_check_output: Some("Syntax OK".to_string()),
                ready_to_submit: true,
            };
            let resp4 = ResponseEnvelope::new(req4.request_id, Response::CheckResult(check));
            write_framed_async(&mut server, &resp4)
                .await
                .expect("write check response");
            sleep(Duration::from_millis(20)).await;
            server.disconnect().expect("disconnect after check");

            // 5. GetResults -> Results
            server.connect().await.expect("accept results connection");
            let req5: RequestEnvelope = read_framed_async(&mut server)
                .await
                .expect("read results request");
            assert_eq!(
                req5.payload,
                Request::GetResults {
                    exam_id: Some("PY101".to_string()),
                    receipt_code: None,
                    import_path: None,
                }
            );

            let results = vec![ExamResultDto {
                result_id: Uuid::nil(),
                exam_id: "PY101".to_string(),
                exam_title: "Python Midterm".to_string(),
                candidate_id: "student.42".to_string(),
                candidate_name: "Alice".to_string(),
                receipt_code: Some("EXM-2026-ABCD".to_string()),
                score: 92.5,
                max_score: 100.0,
                passed: true,
                status_label: "PASSED".to_string(),
                feedback: "Great work!".to_string(),
                graded_at: Utc.with_ymd_and_hms(2026, 12, 8, 12, 0, 0).unwrap(),
                viewed_at: None,
                from_history: false,
            }];
            let resp5 = ResponseEnvelope::new(req5.request_id, Response::Results(results));
            write_framed_async(&mut server, &resp5)
                .await
                .expect("write results response");
        });

        let client = IpcClient::with_pipe_name(&pipe_name);
        let pong = client
            .send_request(Request::Ping)
            .await
            .expect("ping should succeed");
        assert!(matches!(
            pong.payload,
            Response::Pong {
                ref service_version,
                uptime_secs: 95,
            } if service_version == "0.1.0-test"
        ));

        let started = client
            .send_request(Request::Start {
                token: "EXAM-SECRET-123".to_string(),
                candidate_id: Some("student.42".to_string()),
                accept_lockdown: true,
            })
            .await
            .expect("start should succeed");
        assert!(matches!(
            started.payload,
            Response::Started(ref s) if s.status == SessionStatusDto::Running && s.lockdown_active
        ));

        let listed = client
            .send_request(Request::ListExams)
            .await
            .expect("list_exams should succeed");
        assert!(matches!(
            listed.payload,
            Response::Exams(ref items) if items.len() == 1 && items[0].exam_id == "PY101"
        ));

        let checked = client
            .send_request(Request::Check)
            .await
            .expect("check should succeed");
        assert!(matches!(
            checked.payload,
            Response::CheckResult(ref report) if report.ready_to_submit
        ));

        let results = client
            .send_request(Request::GetResults {
                exam_id: Some("PY101".to_string()),
                receipt_code: None,
                import_path: None,
            })
            .await
            .expect("get_results should succeed");
        assert!(matches!(
            results.payload,
            Response::Results(ref items) if items.len() == 1 && items[0].passed
        ));

        server_task.await.expect("server task should complete");
    }

    #[tokio::test]
    async fn rejects_request_id_mismatch() {
        let pipe_name = unique_pipe_name();
        let mut server = ServerOptions::new()
            .first_pipe_instance(true)
            .create(&pipe_name)
            .expect("create pipe");

        let server_task = tokio::spawn(async move {
            server.connect().await.expect("accept connection");
            let _req: RequestEnvelope = read_framed_async(&mut server).await.expect("read req");
            let wrong_id = Uuid::new_v4();
            let resp = ResponseEnvelope::new(
                wrong_id,
                Response::Pong {
                    service_version: "0.1.0".to_string(),
                    uptime_secs: 1,
                },
            );
            write_framed_async(&mut server, &resp)
                .await
                .expect("write resp");
        });

        let client = IpcClient::with_pipe_name(&pipe_name);
        let err = client
            .send_request(Request::Ping)
            .await
            .expect_err("mismatched request_id must fail");
        assert!(matches!(err, ClientError::RequestIdMismatch { .. }));

        server_task.await.expect("server task should complete");
    }

    #[tokio::test]
    async fn rejects_incompatible_protocol_version() {
        let pipe_name = unique_pipe_name();
        let mut server = ServerOptions::new()
            .first_pipe_instance(true)
            .create(&pipe_name)
            .expect("create pipe");

        let server_task = tokio::spawn(async move {
            server.connect().await.expect("accept connection");
            let req: RequestEnvelope = read_framed_async(&mut server).await.expect("read req");
            let resp = ResponseEnvelope {
                version: ProtocolVersion::new(2, 0),
                request_id: req.request_id,
                payload: Response::Pong {
                    service_version: "2.0.0".to_string(),
                    uptime_secs: 1,
                },
            };
            write_framed_async(&mut server, &resp)
                .await
                .expect("write resp");
        });

        let client = IpcClient::with_pipe_name(&pipe_name);
        let err = client
            .send_request(Request::Ping)
            .await
            .expect_err("incompatible version must fail");
        assert!(matches!(
            err,
            ClientError::IncompatibleVersion {
                expected: ProtocolVersion { major: 1, minor: 0 },
                actual: ProtocolVersion { major: 2, minor: 0 },
            }
        ));

        server_task.await.expect("server task should complete");
    }

    #[tokio::test]
    async fn retries_on_pipe_busy_and_succeeds() {
        let pipe_name = unique_pipe_name();
        let mut server = ServerOptions::new()
            .first_pipe_instance(true)
            .max_instances(1)
            .create(&pipe_name)
            .expect("create single-instance pipe");

        let server_task = tokio::spawn(async move {
            // Accept first client and hold connection briefly so the second client sees ERROR_PIPE_BUSY.
            server.connect().await.expect("accept first client");
            sleep(Duration::from_millis(80)).await;
            let req1: RequestEnvelope = read_framed_async(&mut server).await.expect("read req1");
            let resp1 = ResponseEnvelope::new(
                req1.request_id,
                Response::Pong {
                    service_version: "0.1.0".to_string(),
                    uptime_secs: 10,
                },
            );
            write_framed_async(&mut server, &resp1)
                .await
                .expect("write resp1");
            // Wait briefly for client1 to finish reading, then disconnect and reuse the pipe instance.
            sleep(Duration::from_millis(20)).await;
            server.disconnect().expect("disconnect first client");

            // Accept the retrying second client on the same pipe instance.
            server.connect().await.expect("accept second client");
            let req2: RequestEnvelope = read_framed_async(&mut server).await.expect("read req2");
            let resp2 = ResponseEnvelope::new(
                req2.request_id,
                Response::Pong {
                    service_version: "0.1.0".to_string(),
                    uptime_secs: 11,
                },
            );
            write_framed_async(&mut server, &resp2)
                .await
                .expect("write resp2");
        });

        let client1 = IpcClient::with_pipe_name(&pipe_name);
        let client2 = IpcClient::new(ClientConfig {
            pipe_name: pipe_name.clone(),
            connect_timeout: Duration::from_secs(2),
            io_timeout: Duration::from_secs(2),
            initial_retry_delay: Duration::from_millis(15),
            max_retry_delay: Duration::from_millis(50),
        });

        let (r1, r2) = tokio::join!(client1.send_request(Request::Ping), async {
            // Slight stagger so client1 acquires the sole pipe instance first.
            sleep(Duration::from_millis(20)).await;
            client2.send_request(Request::Ping).await
        });

        assert!(r1.is_ok(), "client1 failed: {r1:?}");
        assert!(
            r2.is_ok(),
            "client2 should recover from ERROR_PIPE_BUSY: {r2:?}"
        );

        server_task.await.expect("server task should complete");
    }

    #[tokio::test]
    async fn offline_pipe_returns_service_unavailable() {
        let pipe_name = unique_pipe_name();
        let client = IpcClient::with_pipe_name(&pipe_name);

        let err = client
            .send_request(Request::Ping)
            .await
            .expect_err("non-existent pipe must fail");
        assert!(matches!(err, ClientError::ServiceUnavailable { .. }));
    }
}
