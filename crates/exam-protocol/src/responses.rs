use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::version::{ProtocolVersion, CURRENT_PROTOCOL_VERSION};

/// Envelope wrapping every IPC response sent from `exam-service` to `exam-cli`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResponseEnvelope {
    pub version: ProtocolVersion,
    pub request_id: Uuid,
    pub payload: Response,
}

impl ResponseEnvelope {
    /// Creates a new response envelope stamped with [`CURRENT_PROTOCOL_VERSION`].
    pub fn new(request_id: Uuid, payload: Response) -> Self {
        Self {
            version: CURRENT_PROTOCOL_VERSION,
            request_id,
            payload,
        }
    }

    /// Convenience constructor for an error response envelope.
    pub fn error(
        request_id: Uuid,
        code: ProtocolErrorCode,
        message: impl Into<String>,
    ) -> Self {
        Self::new(
            request_id,
            Response::Error {
                code,
                message: message.into(),
            },
        )
    }
}

/// Wire DTO representing the lifecycle state of an exam session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionStatusDto {
    Idle,
    Pending,
    Running,
    Expired,
    Submitted,
    Finalized,
    Interrupted,
    Invalidated,
}

impl fmt::Display for SessionStatusDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            SessionStatusDto::Idle => "idle",
            SessionStatusDto::Pending => "pending",
            SessionStatusDto::Running => "running",
            SessionStatusDto::Expired => "expired",
            SessionStatusDto::Submitted => "submitted",
            SessionStatusDto::Finalized => "finalized",
            SessionStatusDto::Interrupted => "interrupted",
            SessionStatusDto::Invalidated => "invalidated",
        };
        f.write_str(label)
    }
}

/// Wire DTO representing whether a scheduled exam window is upcoming, active, or ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExamAvailabilityDto {
    Upcoming,
    Active,
    Ended,
}

impl fmt::Display for ExamAvailabilityDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            ExamAvailabilityDto::Upcoming => "upcoming",
            ExamAvailabilityDto::Active => "active",
            ExamAvailabilityDto::Ended => "ended",
        };
        f.write_str(label)
    }
}

/// Wire DTO describing a scheduled exam returned by [`crate::Request::ListExams`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledExamDto {
    pub exam_id: String,
    pub title: String,
    pub language: String,
    pub source_filename: String,
    pub prompt_filename: String,
    pub scheduled_start: DateTime<Utc>,
    pub scheduled_end: DateTime<Utc>,
    pub duration_secs: u64,
    pub availability: ExamAvailabilityDto,
}

/// Candidate-safe snapshot of an exam session returned by `exam-service`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSnapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exam_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exam_title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_id: Option<String>,
    pub status: SessionStatusDto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ends_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_path: Option<String>,
    #[serde(default)]
    pub allowed_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default)]
    pub language: String,
    #[serde(default)]
    pub source_filename: String,
    #[serde(default)]
    pub prompt_filename: String,
    #[serde(default)]
    pub lockdown_active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_code: Option<String>,
}

impl SessionSnapshot {
    /// Creates a snapshot representing an idle state with no active session.
    pub fn idle(message: Option<String>) -> Self {
        Self {
            session_id: None,
            exam_id: None,
            exam_title: None,
            candidate_id: None,
            status: SessionStatusDto::Idle,
            started_at: None,
            ends_at: None,
            remaining_seconds: None,
            workspace_path: None,
            allowed_files: Vec::new(),
            message,
            language: String::new(),
            source_filename: String::new(),
            prompt_filename: String::new(),
            lockdown_active: false,
            bundle_path: None,
            receipt_code: None,
        }
    }
}

/// Safe, candidate-visible exam metadata.
///
/// Intentionally excludes single-use tokens, encryption keys, internal paths,
/// and any information belonging to other sessions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExamPublicInfo {
    pub exam_id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub duration_seconds: u64,
    #[serde(default)]
    pub allowed_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instructions: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_path: Option<String>,
    pub status: SessionStatusDto,
    #[serde(default)]
    pub language: String,
    #[serde(default)]
    pub source_filename: String,
    #[serde(default)]
    pub prompt_filename: String,
    #[serde(default)]
    pub lockdown_active: bool,
    #[serde(default)]
    pub packaging_order: Vec<String>,
}

/// Machine-readable error codes returned by `exam-service` over IPC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolErrorCode {
    VersionMismatch,
    InvalidRequest,
    InvalidToken,
    TokenConsumed,
    SessionAlreadyActive,
    NoActiveSession,
    SessionInvalidated,
    Unauthorized,
    ServerUnreachable,
    InternalError,
    EnvironmentBlocked,
    LockdownNotAccepted,
    ExamNotOpenYet,
    ExamWindowClosed,
    LockdownFailed,
}

impl fmt::Display for ProtocolErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            ProtocolErrorCode::VersionMismatch => "version_mismatch",
            ProtocolErrorCode::InvalidRequest => "invalid_request",
            ProtocolErrorCode::InvalidToken => "invalid_token",
            ProtocolErrorCode::TokenConsumed => "token_consumed",
            ProtocolErrorCode::SessionAlreadyActive => "session_already_active",
            ProtocolErrorCode::NoActiveSession => "no_active_session",
            ProtocolErrorCode::SessionInvalidated => "session_invalidated",
            ProtocolErrorCode::Unauthorized => "unauthorized",
            ProtocolErrorCode::ServerUnreachable => "server_unreachable",
            ProtocolErrorCode::InternalError => "internal_error",
            ProtocolErrorCode::EnvironmentBlocked => "environment_blocked",
            ProtocolErrorCode::LockdownNotAccepted => "lockdown_not_accepted",
            ProtocolErrorCode::ExamNotOpenYet => "exam_not_open_yet",
            ProtocolErrorCode::ExamWindowClosed => "exam_window_closed",
            ProtocolErrorCode::LockdownFailed => "lockdown_failed",
        };
        f.write_str(label)
    }
}

/// Per-file verification status returned as part of [`WorkspaceCheckDto`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileCheckDto {
    pub relative_path: String,
    pub exists: bool,
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub non_empty: bool,
}

/// Offline pre-submission workspace verification report returned for [`crate::Request::Check`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceCheckDto {
    pub session_id: Uuid,
    pub exam_id: String,
    pub language: String,
    #[serde(default)]
    pub files: Vec<FileCheckDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub syntax_check_passed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub syntax_check_output: Option<String>,
    pub ready_to_submit: bool,
}

/// Graded exam result record returned for [`crate::Request::GetResults`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExamResultDto {
    pub result_id: Uuid,
    pub exam_id: String,
    pub exam_title: String,
    pub candidate_id: String,
    pub candidate_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_code: Option<String>,
    pub score: f64,
    pub max_score: f64,
    pub passed: bool,
    pub status_label: String,
    pub feedback: String,
    pub graded_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viewed_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub from_history: bool,
}

/// IPC response payloads returned by `exam-service`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum Response {
    /// List of scheduled exams returned for [`crate::Request::ListExams`].
    Exams(Vec<ScheduledExamDto>),
    /// Returned after a session is successfully started.
    Started(SessionSnapshot),
    /// Current session status snapshot.
    Status(SessionSnapshot),
    /// Public exam metadata for the current session.
    Info(ExamPublicInfo),
    /// Result of a session recovery attempt.
    Recovered {
        snapshot: SessionSnapshot,
        recovered: bool,
        detail: String,
    },
    /// Offline pre-submission workspace check report.
    CheckResult(WorkspaceCheckDto),
    /// Confirmation of manual or automatic exam submission.
    Submitted {
        session_id: Uuid,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bundle_hash: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bundle_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        receipt_code: Option<String>,
        message: String,
    },
    /// Graded exam results returned for [`crate::Request::GetResults`].
    Results(Vec<ExamResultDto>),
    /// Response to a [`crate::Request::Ping`] health check.
    Pong {
        service_version: String,
        uptime_secs: u64,
    },
    /// Structured protocol or domain error response.
    Error {
        code: ProtocolErrorCode,
        message: String,
    },
}
