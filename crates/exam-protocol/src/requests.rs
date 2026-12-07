use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::version::{ProtocolVersion, CURRENT_PROTOCOL_VERSION};
use crate::ProtocolError;

pub use crate::{
    decode_message, encode_message, read_framed_message, write_framed_message, FRAME_HEADER_LEN,
    MAX_MESSAGE_SIZE,
};

/// Maximum permitted length (in bytes) of an exam start token (supports signed payloads).
pub const MAX_TOKEN_LENGTH: usize = 8 * 1024;

/// Maximum permitted length (in bytes) of a candidate identifier.
pub const MAX_CANDIDATE_ID_LENGTH: usize = 128;

/// Envelope wrapping every IPC request sent from `exam-cli` to `exam-service`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestEnvelope {
    pub version: ProtocolVersion,
    pub request_id: Uuid,
    pub payload: Request,
}

impl RequestEnvelope {
    /// Creates a new request envelope stamped with [`CURRENT_PROTOCOL_VERSION`]
    /// and a freshly generated v4 [`Uuid`].
    pub fn new(payload: Request) -> Self {
        Self {
            version: CURRENT_PROTOCOL_VERSION,
            request_id: Uuid::new_v4(),
            payload,
        }
    }

    /// Creates a new request envelope with an explicit `request_id`.
    pub fn with_id(request_id: Uuid, payload: Request) -> Self {
        Self {
            version: CURRENT_PROTOCOL_VERSION,
            request_id,
            payload,
        }
    }

    /// Validates protocol version compatibility and payload constraints.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if !self.version.is_compatible_with(&CURRENT_PROTOCOL_VERSION) {
            return Err(ProtocolError::IncompatibleVersion {
                expected: CURRENT_PROTOCOL_VERSION,
                actual: self.version,
            });
        }

        self.payload.validate()
    }
}

/// IPC request payloads supported by `exam-service`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    /// Lists upcoming, active, and ended scheduled exams available to candidates.
    ListExams,
    /// Starts a new exam session using a single-use token.
    Start {
        token: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        candidate_id: Option<String>,
        #[serde(default)]
        accept_lockdown: bool,
    },
    /// Queries the current exam session status and remaining time.
    Status,
    /// Queries safe, candidate-visible exam metadata.
    Info,
    /// Attempts to recover or re-attach to an interrupted/existing exam session.
    Recover,
    /// Runs an offline pre-submission check on active workspace files and syntax.
    Check,
    /// Requests manual early submission of the active exam session.
    Submit,
    /// Queries graded exam results (optionally filtered or imported from a signed file).
    GetResults {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exam_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        receipt_code: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        import_path: Option<String>,
    },
    /// Health check to verify the background service is reachable.
    Ping,
}

impl Request {
    /// Validates payload-specific invariants.
    ///
    /// Note: `accept_lockdown == false` is intentionally permitted by structural
    /// validation so `exam-service` can return `ProtocolErrorCode::LockdownNotAccepted`.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        match self {
            Request::Start {
                token,
                candidate_id,
                accept_lockdown: _,
            } => {
                validate_token(token)?;
                if let Some(id) = candidate_id {
                    validate_candidate_id(id)?;
                }
                Ok(())
            }
            Request::ListExams
            | Request::Status
            | Request::Info
            | Request::Recover
            | Request::Check
            | Request::Submit
            | Request::GetResults { .. }
            | Request::Ping => Ok(()),
        }
    }
}

fn validate_token(token: &str) -> Result<(), ProtocolError> {
    if token.is_empty() || token.trim().is_empty() {
        return Err(ProtocolError::InvalidToken(
            "token must not be empty".to_string(),
        ));
    }
    if token.len() > MAX_TOKEN_LENGTH {
        return Err(ProtocolError::InvalidToken(format!(
            "token length {} exceeds maximum of {} bytes",
            token.len(),
            MAX_TOKEN_LENGTH
        )));
    }
    if token
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || !c.is_ascii())
    {
        return Err(ProtocolError::InvalidToken(
            "token must contain only printable non-whitespace ASCII characters".to_string(),
        ));
    }
    Ok(())
}

fn validate_candidate_id(candidate_id: &str) -> Result<(), ProtocolError> {
    if candidate_id.is_empty() || candidate_id.trim().is_empty() {
        return Err(ProtocolError::InvalidCandidateId(
            "candidate_id must not be empty".to_string(),
        ));
    }
    if candidate_id.len() > MAX_CANDIDATE_ID_LENGTH {
        return Err(ProtocolError::InvalidCandidateId(format!(
            "candidate_id length {} exceeds maximum of {} bytes",
            candidate_id.len(),
            MAX_CANDIDATE_ID_LENGTH
        )));
    }
    if candidate_id.contains("..") {
        return Err(ProtocolError::InvalidCandidateId(
            "candidate_id must not contain path traversal sequences".to_string(),
        ));
    }
    if !candidate_id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@'))
    {
        return Err(ProtocolError::InvalidCandidateId(
            "candidate_id contains disallowed characters; allowed: [A-Za-z0-9._@-]".to_string(),
        ));
    }
    Ok(())
}
