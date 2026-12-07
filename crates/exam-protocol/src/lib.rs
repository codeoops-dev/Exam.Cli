//! IPC communication contract between `exam-cli` and `exam-service`.
//!
//! This crate is intentionally decoupled from both `exam-domain` and `exam-service`
//! internals so the CLI and service share a minimal, versioned wire protocol.

pub mod requests;
pub mod responses;
pub mod version;

use std::io::{Read, Write};

use serde::de::DeserializeOwned;
use serde::Serialize;
use thiserror::Error;

pub use requests::{
    Request, RequestEnvelope, MAX_CANDIDATE_ID_LENGTH, MAX_TOKEN_LENGTH,
};
pub use responses::{
    ExamAvailabilityDto, ExamPublicInfo, ExamResultDto, FileCheckDto, ProtocolErrorCode, Response,
    ResponseEnvelope, ScheduledExamDto, SessionSnapshot, SessionStatusDto, WorkspaceCheckDto,
};
pub use version::{
    default_ipc_endpoint, ProtocolVersion, CURRENT_PROTOCOL_VERSION, DEFAULT_LINUX_SOCKET_PATH,
    DEFAULT_MACOS_SOCKET_PATH, DEFAULT_PIPE_NAME,
};

/// Maximum permitted serialized payload size in bytes (64 KiB).
///
/// Enforced on both encoding and decoding to prevent memory exhaustion over IPC.
pub const MAX_MESSAGE_SIZE: usize = 64 * 1024;

/// Length in bytes of the big-endian `u32` frame header preceding each JSON payload.
pub const FRAME_HEADER_LEN: usize = 4;

/// Errors produced during protocol validation, framing, or serialization.
#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("incompatible protocol version: expected {expected}, got {actual}")]
    IncompatibleVersion {
        expected: ProtocolVersion,
        actual: ProtocolVersion,
    },

    #[error("invalid token: {0}")]
    InvalidToken(String),

    #[error("invalid candidate_id: {0}")]
    InvalidCandidateId(String),

    #[error("message size {size} bytes exceeds maximum allowed size of {max} bytes")]
    MessageTooLarge { size: usize, max: usize },

    #[error("invalid message frame: {0}")]
    InvalidFrame(String),

    #[error("JSON serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Serializes `message` as a length-prefixed JSON frame (`[u32 BE length][UTF-8 JSON]`).
///
/// Returns [`ProtocolError::MessageTooLarge`] if the serialized JSON exceeds [`MAX_MESSAGE_SIZE`].
pub fn encode_message<T: Serialize>(message: &T) -> Result<Vec<u8>, ProtocolError> {
    let payload = serde_json::to_vec(message)?;
    if payload.len() > MAX_MESSAGE_SIZE {
        return Err(ProtocolError::MessageTooLarge {
            size: payload.len(),
            max: MAX_MESSAGE_SIZE,
        });
    }

    let len = u32::try_from(payload.len()).map_err(|_| ProtocolError::MessageTooLarge {
        size: payload.len(),
        max: MAX_MESSAGE_SIZE,
    })?;

    let mut frame = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

/// Decodes a single length-prefixed JSON frame (`[u32 BE length][UTF-8 JSON]`).
///
/// Rejects truncated frames, empty payloads, trailing garbage, and frames whose
/// declared or actual payload length exceeds [`MAX_MESSAGE_SIZE`].
pub fn decode_message<T: DeserializeOwned>(frame: &[u8]) -> Result<T, ProtocolError> {
    if frame.len() < FRAME_HEADER_LEN {
        return Err(ProtocolError::InvalidFrame(format!(
            "frame too short: expected at least {FRAME_HEADER_LEN} header bytes, got {}",
            frame.len()
        )));
    }

    let header: [u8; FRAME_HEADER_LEN] = frame[..FRAME_HEADER_LEN]
        .try_into()
        .expect("slice length matches FRAME_HEADER_LEN");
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

    let body = &frame[FRAME_HEADER_LEN..];
    if body.len() != declared_len {
        return Err(ProtocolError::InvalidFrame(format!(
            "frame length mismatch: header declared {declared_len} bytes, got {}",
            body.len()
        )));
    }

    Ok(serde_json::from_slice(body)?)
}

/// Encodes `message` and writes the complete length-prefixed frame to `writer`.
pub fn write_framed_message<W: Write, T: Serialize>(
    writer: &mut W,
    message: &T,
) -> Result<(), ProtocolError> {
    let frame = encode_message(message)?;
    writer.write_all(&frame)?;
    writer.flush()?;
    Ok(())
}

/// Reads a single length-prefixed JSON frame from `reader` without allocating
/// more than [`MAX_MESSAGE_SIZE`] bytes.
pub fn read_framed_message<R: Read, T: DeserializeOwned>(
    reader: &mut R,
) -> Result<T, ProtocolError> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    reader.read_exact(&mut header)?;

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
    reader.read_exact(&mut body)?;
    Ok(serde_json::from_slice(&body)?)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use chrono::{TimeZone, Utc};
    use uuid::Uuid;

    use super::*;

    fn sample_snapshot() -> SessionSnapshot {
        SessionSnapshot {
            session_id: Some(Uuid::new_v4()),
            exam_id: Some("CS101-MIDTERM-2026".to_string()),
            exam_title: Some("Data Structures Midterm".to_string()),
            candidate_id: Some("student.42".to_string()),
            status: SessionStatusDto::Running,
            started_at: Some(Utc.with_ymd_and_hms(2026, 12, 7, 9, 0, 0).unwrap()),
            ends_at: Some(Utc.with_ymd_and_hms(2026, 12, 7, 11, 0, 0).unwrap()),
            remaining_seconds: Some(3540),
            workspace_path: Some(r"C:\ProgramData\ExamCli\workspaces\session-1".to_string()),
            allowed_files: vec!["solution.py".to_string(), "prompt.md".to_string()],
            message: Some("Session active".to_string()),
            language: "python".to_string(),
            source_filename: "solution.py".to_string(),
            prompt_filename: "prompt.md".to_string(),
            lockdown_active: true,
            bundle_path: None,
            receipt_code: Some("RCPT-2026-AB12CD34".to_string()),
        }
    }

    #[test]
    fn protocol_version_compatibility_rules() {
        let v1_0 = ProtocolVersion::new(1, 0);
        let v1_1 = ProtocolVersion::new(1, 1);
        let v1_9 = ProtocolVersion::new(1, 9);
        let v2_0 = ProtocolVersion::new(2, 0);
        let v0_1 = ProtocolVersion::new(0, 1);
        let v0_2 = ProtocolVersion::new(0, 2);

        assert_eq!(CURRENT_PROTOCOL_VERSION, v1_0);
        assert_eq!(DEFAULT_PIPE_NAME, r"\\.\pipe\ExamCliService");
        assert_eq!(DEFAULT_LINUX_SOCKET_PATH, "/run/exam-cli/service.sock");
        assert_eq!(DEFAULT_MACOS_SOCKET_PATH, "/var/run/exam-cli/service.sock");
        #[cfg(windows)]
        assert_eq!(default_ipc_endpoint(), DEFAULT_PIPE_NAME);
        #[cfg(target_os = "macos")]
        assert_eq!(default_ipc_endpoint(), DEFAULT_MACOS_SOCKET_PATH);
        #[cfg(all(not(windows), not(target_os = "macos")))]
        assert_eq!(default_ipc_endpoint(), DEFAULT_LINUX_SOCKET_PATH);
        assert_eq!(v1_0.to_string(), "1.0");

        assert!(v1_0.is_compatible_with(&v1_0));
        assert!(v1_0.is_compatible_with(&v1_1));
        assert!(v1_9.is_compatible_with(&v1_0));
        assert!(!v1_0.is_compatible_with(&v2_0));
        assert!(!v2_0.is_compatible_with(&v1_0));

        assert!(v0_1.is_compatible_with(&v0_1));
        assert!(!v0_1.is_compatible_with(&v0_2));
        assert!(!v0_1.is_compatible_with(&v1_0));
    }

    #[test]
    fn request_envelope_round_trip_all_variants() {
        let requests = vec![
            Request::ListExams,
            Request::Start {
                token: "EXAM-2026-ABCD1234".to_string(),
                candidate_id: Some("candidate_01@uni.edu".to_string()),
                accept_lockdown: true,
            },
            Request::Start {
                token: format!("{}.{}", "A".repeat(512), "B".repeat(64)),
                candidate_id: None,
                accept_lockdown: false,
            },
            Request::Status,
            Request::Info,
            Request::Recover,
            Request::Check,
            Request::Submit,
            Request::GetResults {
                exam_id: Some("PY101-FINAL-2026".to_string()),
                receipt_code: Some("RCPT-2026-AB12CD34".to_string()),
                import_path: None,
            },
            Request::GetResults {
                exam_id: None,
                receipt_code: None,
                import_path: Some("/tmp/result.signed.json".to_string()),
            },
            Request::Ping,
        ];

        for payload in requests {
            let envelope = RequestEnvelope::new(payload);
            envelope.validate().expect("valid request should pass");

            let encoded = encode_message(&envelope).expect("encode should succeed");
            let decoded: RequestEnvelope =
                decode_message(&encoded).expect("decode should succeed");
            assert_eq!(decoded, envelope);

            let mut buf = Vec::new();
            write_framed_message(&mut buf, &envelope).expect("write should succeed");
            let mut cursor = Cursor::new(buf);
            let stream_decoded: RequestEnvelope =
                read_framed_message(&mut cursor).expect("stream read should succeed");
            assert_eq!(stream_decoded, envelope);
        }
    }

    #[test]
    fn response_envelope_round_trip_all_variants() {
        let request_id = Uuid::new_v4();
        let snapshot = sample_snapshot();
        let session_id = snapshot.session_id.unwrap();

        let responses = vec![
            Response::Exams(vec![ScheduledExamDto {
                exam_id: "PY101-FINAL-2026".to_string(),
                title: "Python Algorithms Final".to_string(),
                language: "python".to_string(),
                source_filename: "solution.py".to_string(),
                prompt_filename: "prompt.md".to_string(),
                scheduled_start: Utc.with_ymd_and_hms(2026, 12, 8, 9, 0, 0).unwrap(),
                scheduled_end: Utc.with_ymd_and_hms(2026, 12, 8, 11, 0, 0).unwrap(),
                duration_secs: 7200,
                availability: ExamAvailabilityDto::Active,
            }]),
            Response::Started(snapshot.clone()),
            Response::Status(SessionSnapshot::idle(Some("No active exam".to_string()))),
            Response::Info(ExamPublicInfo {
                exam_id: "CS101-MIDTERM-2026".to_string(),
                title: "Data Structures Midterm".to_string(),
                description: Some("Closed-book offline coding exam".to_string()),
                duration_seconds: 7200,
                allowed_files: vec!["solution.py".to_string(), "prompt.md".to_string()],
                instructions: Some("Edit only solution.py inside your workspace.".to_string()),
                workspace_path: Some(r"C:\ProgramData\ExamCli\workspaces\abc".to_string()),
                status: SessionStatusDto::Running,
                language: "python".to_string(),
                source_filename: "solution.py".to_string(),
                prompt_filename: "prompt.md".to_string(),
                lockdown_active: true,
                packaging_order: vec!["solution.py".to_string(), "manifest.json".to_string()],
            }),
            Response::Recovered {
                snapshot: snapshot.clone(),
                recovered: true,
                detail: "Re-attached to running session".to_string(),
            },
            Response::CheckResult(WorkspaceCheckDto {
                session_id,
                exam_id: "CS101-MIDTERM-2026".to_string(),
                language: "python".to_string(),
                files: vec![FileCheckDto {
                    relative_path: "solution.py".to_string(),
                    exists: true,
                    size_bytes: 512,
                    sha256: Some("abc123def456".to_string()),
                    non_empty: true,
                }],
                syntax_check_passed: Some(true),
                syntax_check_output: Some("OK".to_string()),
                ready_to_submit: true,
            }),
            Response::Submitted {
                session_id,
                bundle_hash: Some("e3b0c44298fc1c149afbf4c8996fb924".to_string()),
                bundle_path: Some(r"C:\ProgramData\ExamCli\bundles\session.exambundle".to_string()),
                receipt_code: Some("RCPT-2026-AB12CD34".to_string()),
                message: "Submission finalized".to_string(),
            },
            Response::Results(vec![ExamResultDto {
                result_id: Uuid::new_v4(),
                exam_id: "CS101-MIDTERM-2026".to_string(),
                exam_title: "Data Structures Midterm".to_string(),
                candidate_id: "student.42".to_string(),
                candidate_name: "Student Forty-Two".to_string(),
                receipt_code: Some("RCPT-2026-AB12CD34".to_string()),
                score: 92.5,
                max_score: 100.0,
                passed: true,
                status_label: "Passed".to_string(),
                feedback: "All unit tests passed.".to_string(),
                graded_at: Utc.with_ymd_and_hms(2026, 12, 8, 12, 0, 0).unwrap(),
                viewed_at: None,
                from_history: false,
            }]),
            Response::Pong {
                service_version: "0.1.0".to_string(),
                uptime_secs: 420,
            },
            Response::Error {
                code: ProtocolErrorCode::LockdownNotAccepted,
                message: "Candidate must confirm lockdown before starting".to_string(),
            },
        ];

        for payload in responses {
            let envelope = ResponseEnvelope::new(request_id, payload);
            let encoded = encode_message(&envelope).expect("encode should succeed");
            let decoded: ResponseEnvelope =
                decode_message(&encoded).expect("decode should succeed");
            assert_eq!(decoded, envelope);
        }
    }

    #[test]
    fn all_status_and_error_code_variants_serialize() {
        let statuses = [
            SessionStatusDto::Idle,
            SessionStatusDto::Pending,
            SessionStatusDto::Running,
            SessionStatusDto::Expired,
            SessionStatusDto::Submitted,
            SessionStatusDto::Finalized,
            SessionStatusDto::Interrupted,
            SessionStatusDto::Invalidated,
        ];
        for status in statuses {
            let json = serde_json::to_string(&status).unwrap();
            let parsed: SessionStatusDto = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed, status);
            assert_eq!(json, format!("\"{status}\""));
        }

        let availabilities = [
            ExamAvailabilityDto::Upcoming,
            ExamAvailabilityDto::Active,
            ExamAvailabilityDto::Ended,
        ];
        for avail in availabilities {
            let json = serde_json::to_string(&avail).unwrap();
            let parsed: ExamAvailabilityDto = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed, avail);
            assert_eq!(json, format!("\"{avail}\""));
        }

        let codes = [
            ProtocolErrorCode::VersionMismatch,
            ProtocolErrorCode::InvalidRequest,
            ProtocolErrorCode::InvalidToken,
            ProtocolErrorCode::TokenConsumed,
            ProtocolErrorCode::SessionAlreadyActive,
            ProtocolErrorCode::NoActiveSession,
            ProtocolErrorCode::SessionInvalidated,
            ProtocolErrorCode::Unauthorized,
            ProtocolErrorCode::ServerUnreachable,
            ProtocolErrorCode::InternalError,
            ProtocolErrorCode::EnvironmentBlocked,
            ProtocolErrorCode::LockdownNotAccepted,
            ProtocolErrorCode::ExamNotOpenYet,
            ProtocolErrorCode::ExamWindowClosed,
            ProtocolErrorCode::LockdownFailed,
        ];
        for code in codes {
            let json = serde_json::to_string(&code).unwrap();
            let parsed: ProtocolErrorCode = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed, code);
            assert_eq!(json, format!("\"{code}\""));
        }
    }

    #[test]
    fn request_validation_rejects_incompatible_version() {
        let env = RequestEnvelope {
            version: ProtocolVersion::new(2, 0),
            request_id: Uuid::new_v4(),
            payload: Request::Ping,
        };
        let err = env.validate().unwrap_err();
        assert!(matches!(
            err,
            ProtocolError::IncompatibleVersion {
                expected: ProtocolVersion { major: 1, minor: 0 },
                actual: ProtocolVersion { major: 2, minor: 0 },
            }
        ));
    }

    #[test]
    fn request_validation_rejects_bad_tokens() {
        let bad_tokens = [
            "".to_string(),
            "   ".to_string(),
            "token with spaces".to_string(),
            "token\nnewline".to_string(),
            "token\0null".to_string(),
            "non-ascii-آزمون".to_string(),
            "a".repeat(MAX_TOKEN_LENGTH + 1),
        ];

        for token in bad_tokens {
            let env = RequestEnvelope::new(Request::Start {
                token,
                candidate_id: None,
                accept_lockdown: true,
            });
            assert!(
                matches!(env.validate(), Err(ProtocolError::InvalidToken(_))),
                "expected InvalidToken error"
            );
        }
    }

    #[test]
    fn request_validation_rejects_bad_candidate_ids() {
        let bad_ids = [
            "".to_string(),
            "   ".to_string(),
            "../admin".to_string(),
            r"foo\bar".to_string(),
            "foo/bar".to_string(),
            "user name".to_string(),
            "user;drop".to_string(),
            "c".repeat(MAX_CANDIDATE_ID_LENGTH + 1),
        ];

        for id in bad_ids {
            let env = RequestEnvelope::new(Request::Start {
                token: "VALID-TOKEN-123".to_string(),
                candidate_id: Some(id),
                accept_lockdown: true,
            });
            assert!(
                matches!(env.validate(), Err(ProtocolError::InvalidCandidateId(_))),
                "expected InvalidCandidateId error"
            );
        }
    }

    #[test]
    fn oversized_frame_is_rejected_on_encode_decode_and_stream_read() {
        // Oversized payload on encode
        let huge_response = ResponseEnvelope::error(
            Uuid::new_v4(),
            ProtocolErrorCode::InternalError,
            "x".repeat(MAX_MESSAGE_SIZE + 1),
        );
        let encode_err = encode_message(&huge_response).unwrap_err();
        assert!(matches!(
            encode_err,
            ProtocolError::MessageTooLarge {
                max: MAX_MESSAGE_SIZE,
                ..
            }
        ));

        // Oversized declared length header on decode_message (without huge allocation)
        let oversized_len = (MAX_MESSAGE_SIZE as u32) + 1;
        let mut fake_frame = Vec::from(oversized_len.to_be_bytes());
        fake_frame.extend_from_slice(b"{}");
        let decode_err = decode_message::<RequestEnvelope>(&fake_frame).unwrap_err();
        assert!(matches!(
            decode_err,
            ProtocolError::MessageTooLarge {
                size,
                max: MAX_MESSAGE_SIZE,
            } if size == MAX_MESSAGE_SIZE + 1
        ));

        // Oversized declared length header on read_framed_message (e.g. 1 GiB DoS attempt)
        let dos_header = (1024u32 * 1024 * 1024).to_be_bytes();
        let mut cursor = Cursor::new(dos_header.to_vec());
        let stream_err = read_framed_message::<_, RequestEnvelope>(&mut cursor).unwrap_err();
        assert!(matches!(
            stream_err,
            ProtocolError::MessageTooLarge {
                size,
                max: MAX_MESSAGE_SIZE,
            } if size == 1024 * 1024 * 1024
        ));
    }

    #[test]
    fn malformed_frames_are_rejected() {
        // Too short
        assert!(matches!(
            decode_message::<RequestEnvelope>(&[0, 1]),
            Err(ProtocolError::InvalidFrame(_))
        ));

        // Zero length
        assert!(matches!(
            decode_message::<RequestEnvelope>(&[0, 0, 0, 0]),
            Err(ProtocolError::InvalidFrame(_))
        ));

        // Length mismatch (truncated body)
        let truncated = [0, 0, 0, 10, b'{', b'}'];
        assert!(matches!(
            decode_message::<RequestEnvelope>(&truncated),
            Err(ProtocolError::InvalidFrame(_))
        ));

        // Trailing bytes
        let mut valid = encode_message(&RequestEnvelope::new(Request::Ping)).unwrap();
        valid.push(b' ');
        assert!(matches!(
            decode_message::<RequestEnvelope>(&valid),
            Err(ProtocolError::InvalidFrame(_))
        ));

        // Zero-length on stream reader
        let mut zero_cursor = Cursor::new([0u8, 0, 0, 0]);
        assert!(matches!(
            read_framed_message::<_, RequestEnvelope>(&mut zero_cursor),
            Err(ProtocolError::InvalidFrame(_))
        ));
    }

    #[test]
    fn serde_defaults_preserve_backward_compatibility() {
        // Request::Start without accept_lockdown defaults to false and passes structural validation
        let raw_start = r#"{"type":"start","token":"SIGNED-TOKEN-123"}"#;
        let parsed: Request = serde_json::from_str(raw_start).unwrap();
        assert_eq!(
            parsed,
            Request::Start {
                token: "SIGNED-TOKEN-123".to_string(),
                candidate_id: None,
                accept_lockdown: false,
            }
        );
        RequestEnvelope::new(parsed)
            .validate()
            .expect("accept_lockdown=false should pass structural validation");

        // SessionSnapshot without new optional/defaulted fields
        let raw_snap = r#"{"status":"idle"}"#;
        let snap: SessionSnapshot = serde_json::from_str(raw_snap).unwrap();
        assert_eq!(snap, SessionSnapshot::idle(None));

        // ExamPublicInfo without new defaulted fields
        let raw_info = r#"{"exam_id":"EX-1","title":"Test","duration_seconds":3600,"status":"running"}"#;
        let info: ExamPublicInfo = serde_json::from_str(raw_info).unwrap();
        assert_eq!(info.language, "");
        assert_eq!(info.source_filename, "");
        assert_eq!(info.prompt_filename, "");
        assert!(!info.lockdown_active);
        assert!(info.packaging_order.is_empty());
    }
}
