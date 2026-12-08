//! Core exam session entity, validated token wrapper, language/schedule models, and configuration types.

use std::fmt;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::errors::DomainError;
use crate::state::{AuditEvent, AuditEventKind, SessionState};

/// Minimum allowed length for a raw one-time exam token.
const MIN_TOKEN_LEN: usize = 8;
/// Maximum allowed length for a raw one-time exam token.
const MAX_TOKEN_LEN: usize = 256;
/// Maximum allowed exam duration (24 hours).
const MAX_DURATION_SECS: u64 = 24 * 60 * 60;

fn is_safe_identifier(value: &str) -> bool {
    !value.trim().is_empty()
        && !value
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '\\'))
}

fn is_safe_filename(name: &str) -> bool {
    !name.trim().is_empty()
        && !name.contains("..")
        && !name
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\'))
}

/// Programming language targeted by a language-agnostic exam.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExamLanguage {
    Python,
    CSharp,
    Cpp,
    Java,
    JavaScript,
    TypeScript,
    Rust,
    Go,
    Custom(String),
}

impl ExamLanguage {
    /// Returns the conventional default starter/solution filename for this language.
    pub fn default_source_filename(&self) -> &str {
        match self {
            Self::Python => "solution.py",
            Self::CSharp => "Exam.cs",
            Self::Cpp => "main.cpp",
            Self::Java => "Main.java",
            Self::JavaScript => "index.js",
            Self::TypeScript => "index.ts",
            Self::Rust => "main.rs",
            Self::Go => "main.go",
            Self::Custom(_) => "solution.txt",
        }
    }
}

impl fmt::Display for ExamLanguage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Python => f.write_str("python"),
            Self::CSharp => f.write_str("csharp"),
            Self::Cpp => f.write_str("cpp"),
            Self::Java => f.write_str("java"),
            Self::JavaScript => f.write_str("javascript"),
            Self::TypeScript => f.write_str("typescript"),
            Self::Rust => f.write_str("rust"),
            Self::Go => f.write_str("go"),
            Self::Custom(name) => f.write_str(name),
        }
    }
}

/// Availability window status of a scheduled exam at a given point in time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExamAvailability {
    /// Exam has not reached its `scheduled_start` yet.
    Upcoming,
    /// Exam is currently within `[scheduled_start, scheduled_end)`.
    Active,
    /// Exam has reached or passed its `scheduled_end`.
    Ended,
}

impl fmt::Display for ExamAvailability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Upcoming => "upcoming",
            Self::Active => "active",
            Self::Ended => "ended",
        };
        f.write_str(label)
    }
}

/// Metadata describing an upcoming, active, or ended scheduled exam.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledExam {
    pub exam_id: String,
    pub title: String,
    pub language: ExamLanguage,
    pub scheduled_start: DateTime<Utc>,
    pub scheduled_end: DateTime<Utc>,
    pub duration_secs: u64,
    pub source_filename: String,
    pub prompt_filename: String,
}

impl ScheduledExam {
    /// Evaluates whether this scheduled exam is `Upcoming`, `Active`, or `Ended` at `now`.
    pub fn availability_at(&self, now: DateTime<Utc>) -> ExamAvailability {
        if now < self.scheduled_start {
            ExamAvailability::Upcoming
        } else if now >= self.scheduled_end {
            ExamAvailability::Ended
        } else {
            ExamAvailability::Active
        }
    }
}

/// An offline dependency/resource bundled into the candidate workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExamDependency {
    /// Display name or package identifier of the dependency.
    pub name: String,
    /// Relative path inside the exam workspace where this dependency resides.
    pub relative_path: String,
    /// Optional expected SHA-256 hex digest for integrity verification.
    pub sha256: Option<String>,
}

/// Claims embedded inside a cryptographically signed one-time exam token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedTokenPayload {
    pub token_id: Uuid,
    pub exam_id: String,
    pub exam_title: String,
    pub language: ExamLanguage,
    pub candidate_id: String,
    pub candidate_name: String,
    pub source_filename: String,
    pub prompt_filename: String,
    pub duration_secs: u64,
    pub packaging_order: Vec<String>,
    pub dependencies: Vec<String>,
    pub scheduled_start: Option<DateTime<Utc>>,
    pub scheduled_end: Option<DateTime<Utc>>,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub allow_recovery: bool,
    /// Optional official build identifier required to run this exam token.
    #[serde(default)]
    pub required_build_id: Option<String>,
}

impl SignedTokenPayload {
    /// Validates payload invariants, token expiration, and optional scheduled exam window at `now`.
    pub fn validate_at(&self, now: DateTime<Utc>) -> Result<(), DomainError> {
        if !is_safe_identifier(&self.exam_id) {
            return Err(DomainError::InvalidConfig(
                "exam_id must be non-empty and contain no whitespace or path separators"
                    .to_string(),
            ));
        }
        if self.exam_title.trim().is_empty() {
            return Err(DomainError::InvalidConfig(
                "exam_title must not be empty".to_string(),
            ));
        }
        if let ExamLanguage::Custom(ref name) = self.language {
            if name.trim().is_empty() {
                return Err(DomainError::InvalidConfig(
                    "custom language name must not be empty".to_string(),
                ));
            }
        }
        if self.candidate_id.trim().is_empty()
            || self
                .candidate_id
                .chars()
                .any(|c| c.is_control() || matches!(c, '/' | '\\'))
        {
            return Err(DomainError::InvalidCandidateId(
                "candidate_id must be non-empty and contain no control or path characters"
                    .to_string(),
            ));
        }
        if self.candidate_name.trim().is_empty()
            || self.candidate_name.chars().any(char::is_control)
        {
            return Err(DomainError::InvalidCandidateId(
                "candidate_name must be non-empty and contain no control characters".to_string(),
            ));
        }
        if !is_safe_filename(&self.source_filename) {
            return Err(DomainError::InvalidConfig(
                "source_filename must be a non-empty relative filename without path separators"
                    .to_string(),
            ));
        }
        if !is_safe_filename(&self.prompt_filename) {
            return Err(DomainError::InvalidConfig(
                "prompt_filename must be a non-empty relative filename without path separators"
                    .to_string(),
            ));
        }
        if self.duration_secs == 0 || self.duration_secs > MAX_DURATION_SECS {
            return Err(DomainError::InvalidDuration {
                duration_secs: self.duration_secs,
            });
        }
        if self.expires_at <= self.issued_at {
            return Err(DomainError::InvalidTokenFormat(
                "token expires_at must be strictly after issued_at".to_string(),
            ));
        }
        if now >= self.expires_at {
            return Err(DomainError::TokenExpired);
        }
        if let (Some(start), Some(end)) = (self.scheduled_start, self.scheduled_end) {
            if end <= start {
                return Err(DomainError::InvalidConfig(
                    "scheduled_end must be strictly after scheduled_start".to_string(),
                ));
            }
        }
        if let Some(start) = self.scheduled_start {
            if now < start {
                return Err(DomainError::ExamNotOpenYet);
            }
        }
        if let Some(end) = self.scheduled_end {
            if now >= end {
                return Err(DomainError::ExamWindowClosed);
            }
        }
        Ok(())
    }
}

/// Formats a short human-readable delivery receipt code from a hex bundle hash
/// (`RCPT-<first 8 uppercase hex chars>`).
pub fn format_receipt_code(bundle_hash_hex: &str) -> String {
    let prefix: String = bundle_hash_hex
        .trim()
        .chars()
        .take(8)
        .map(|c| c.to_ascii_uppercase())
        .collect();
    format!("RCPT-{prefix}")
}

/// Graded exam result record delivered back to the candidate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExamResultRecord {
    pub result_id: Uuid,
    pub exam_id: String,
    pub exam_title: String,
    pub candidate_id: String,
    pub candidate_name: String,
    pub receipt_code: Option<String>,
    pub score: f64,
    pub max_score: f64,
    pub passed: bool,
    pub status_label: String,
    pub feedback: String,
    pub graded_at: DateTime<Utc>,
    pub viewed_at: Option<DateTime<Utc>>,
}

/// Cryptographically signed envelope wrapping an [`ExamResultRecord`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignedResultEnvelope {
    pub result: ExamResultRecord,
    pub signature_b64: String,
    pub algorithm: String,
}

/// Offline pre-submission verification status for a single workspace file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileCheckItem {
    pub relative_path: String,
    pub exists: bool,
    pub size_bytes: u64,
    pub sha256: Option<String>,
    pub non_empty: bool,
}

/// Offline pre-submission workspace verification report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceCheckReport {
    pub session_id: Uuid,
    pub exam_id: String,
    pub language: ExamLanguage,
    pub files: Vec<FileCheckItem>,
    pub syntax_check_passed: Option<bool>,
    pub syntax_check_output: Option<String>,
    pub ready_to_submit: bool,
}

/// Validated wrapper around a one-time exam token.
///
/// Both [`fmt::Display`] and [`fmt::Debug`] mask the underlying secret so raw tokens
/// cannot accidentally leak into logs, panic messages, or audit trails.
#[derive(Clone, PartialEq, Eq)]
pub struct ExamToken(String);

impl ExamToken {
    /// Validates and constructs an [`ExamToken`].
    ///
    /// Tokens must be 8..=256 characters long and contain only ASCII alphanumeric
    /// characters, `-`, `_`, or `.` (no whitespace or control characters).
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, DomainError> {
        let value = raw.as_ref();
        if value.is_empty() {
            return Err(DomainError::InvalidTokenFormat(
                "token must not be empty".to_string(),
            ));
        }
        if value.len() < MIN_TOKEN_LEN || value.len() > MAX_TOKEN_LEN {
            return Err(DomainError::InvalidTokenFormat(format!(
                "token length must be between {MIN_TOKEN_LEN} and {MAX_TOKEN_LEN} characters"
            )));
        }
        if !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(DomainError::InvalidTokenFormat(
                "token contains disallowed characters".to_string(),
            ));
        }
        Ok(Self(value.to_string()))
    }

    /// Returns the raw token string for explicit cryptographic hashing or API transmission.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns a redacted representation safe for display and logging.
    pub fn masked(&self) -> &'static str {
        "[REDACTED]"
    }
}

impl fmt::Display for ExamToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.masked())
    }
}

impl fmt::Debug for ExamToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ExamToken({})", self.masked())
    }
}

/// Static configuration for an exam retrieved from the central server, signed token, or local policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExamConfig {
    /// Unique identifier of the exam definition.
    pub exam_id: String,
    /// Human-readable title of the exam.
    pub title: String,
    /// Target programming language for this exam.
    pub language: ExamLanguage,
    /// Primary candidate source code filename (e.g. `solution.py`, `Exam.cs`, `main.cpp`).
    pub source_filename: String,
    /// Exam prompt/instructions filename (e.g. `PROMPT.md`, `README.txt`).
    pub prompt_filename: String,
    /// Total exam duration in seconds.
    pub duration_secs: u64,
    /// Relative paths of files permitted/expected inside the candidate workspace.
    pub allowed_files: Vec<String>,
    /// Offline dependencies provisioned into the workspace.
    pub dependencies: Vec<ExamDependency>,
    /// Deterministic ordered list of files/globs included when packaging the final bundle.
    pub packaging_order: Vec<String>,
    /// Root directory under which per-session isolated workspaces are created.
    pub workspace_root: String,
    /// Optional scheduled start time of the exam window.
    pub scheduled_start: Option<DateTime<Utc>>,
    /// Optional scheduled end time of the exam window.
    pub scheduled_end: Option<DateTime<Utc>>,
    /// Whether an unexpectedly interrupted session may be recovered if time remains.
    pub allow_recovery: bool,
    /// Whether hardware/network lockdown must be enforced while the exam is running.
    pub enforce_lockdown: bool,
    /// Whether Anti-VM / Anti-Sandbox / Anti-RDP checks must pass before starting.
    pub enforce_anti_vm: bool,
}

impl ExamConfig {
    /// Validates configuration invariants before creating a session.
    pub fn validate(&self) -> Result<(), DomainError> {
        if !is_safe_identifier(&self.exam_id) {
            return Err(DomainError::InvalidConfig(
                "exam_id must be non-empty and contain no whitespace or path separators"
                    .to_string(),
            ));
        }
        if self.title.trim().is_empty() {
            return Err(DomainError::InvalidConfig(
                "title must not be empty".to_string(),
            ));
        }
        if let ExamLanguage::Custom(ref name) = self.language {
            if name.trim().is_empty() {
                return Err(DomainError::InvalidConfig(
                    "custom language name must not be empty".to_string(),
                ));
            }
        }
        if !is_safe_filename(&self.source_filename) {
            return Err(DomainError::InvalidConfig(
                "source_filename must be a non-empty filename without path separators".to_string(),
            ));
        }
        if !is_safe_filename(&self.prompt_filename) {
            return Err(DomainError::InvalidConfig(
                "prompt_filename must be a non-empty filename without path separators".to_string(),
            ));
        }
        if self.duration_secs == 0 || self.duration_secs > MAX_DURATION_SECS {
            return Err(DomainError::InvalidDuration {
                duration_secs: self.duration_secs,
            });
        }
        if self.workspace_root.trim().is_empty() {
            return Err(DomainError::WorkspaceNotReady(
                "workspace_root must not be empty".to_string(),
            ));
        }
        if let (Some(start), Some(end)) = (self.scheduled_start, self.scheduled_end) {
            if end <= start {
                return Err(DomainError::InvalidConfig(
                    "scheduled_end must be strictly after scheduled_start".to_string(),
                ));
            }
        }
        Ok(())
    }
}

/// Aggregate root representing a single candidate's offline exam session.
///
/// All time-sensitive methods accept an explicit `now: DateTime<Utc>` parameter so
/// domain rules are deterministic and independent of wall-clock state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExamSession {
    /// Unique session identifier.
    pub id: Uuid,
    /// Identifier of the exam being taken.
    pub exam_id: String,
    /// Identifier of the candidate taking the exam.
    pub candidate_id: String,
    /// Cryptographic hash of the consumed exam token (never the raw token).
    pub token_hash: String,
    /// Target programming language of the exam.
    pub language: ExamLanguage,
    /// Primary candidate source filename inside the workspace.
    pub source_filename: String,
    /// Exam prompt filename inside the workspace.
    pub prompt_filename: String,
    /// Ordered list of workspace entries for deterministic bundle packaging.
    pub packaging_order: Vec<String>,
    /// Whether hardware/network lockdown is currently active for this session.
    pub lockdown_active: bool,
    /// Current lifecycle state.
    pub state: SessionState,
    /// Configured exam duration in seconds.
    pub duration_secs: u64,
    /// Whether recovery from `Interrupted` is permitted by exam policy.
    pub allow_recovery: bool,
    /// Timestamp when the session was created.
    pub created_at: DateTime<Utc>,
    /// Timestamp when the exam timer was started.
    pub started_at: Option<DateTime<Utc>>,
    /// Scheduled deadline when the exam expires.
    pub ends_at: Option<DateTime<Utc>>,
    /// Timestamp when the session ended (submitted, expired, finalized, or invalidated).
    pub ended_at: Option<DateTime<Utc>>,
    /// Isolated per-session workspace directory path.
    pub workspace_path: String,
    /// Ordered audit trail of lifecycle and security events.
    pub events: Vec<AuditEvent>,
    /// Reason populated if the session was invalidated.
    pub invalidation_reason: Option<String>,
    /// Delivery receipt code generated after finalizing and encrypting the submission bundle.
    #[serde(default)]
    pub receipt_code: Option<String>,
}

impl ExamSession {
    /// Creates a new exam session in the [`SessionState::Pending`] state.
    pub fn new(
        config: &ExamConfig,
        candidate_id: impl Into<String>,
        token_hash: impl Into<String>,
        workspace_path: impl Into<String>,
        now: DateTime<Utc>,
    ) -> Result<Self, DomainError> {
        Self::with_id(
            Uuid::new_v4(),
            config,
            candidate_id,
            token_hash,
            workspace_path,
            now,
        )
    }

    /// Creates a new exam session with an explicitly supplied [`Uuid`].
    pub fn with_id(
        id: Uuid,
        config: &ExamConfig,
        candidate_id: impl Into<String>,
        token_hash: impl Into<String>,
        workspace_path: impl Into<String>,
        now: DateTime<Utc>,
    ) -> Result<Self, DomainError> {
        config.validate()?;

        let candidate_id = candidate_id.into();
        if candidate_id.trim().is_empty()
            || candidate_id
                .chars()
                .any(|c| c.is_control() || matches!(c, '/' | '\\'))
        {
            return Err(DomainError::InvalidCandidateId(
                "candidate_id must be non-empty and contain no control or path characters"
                    .to_string(),
            ));
        }

        let token_hash = token_hash.into();
        if token_hash.trim().is_empty() || token_hash.chars().any(char::is_whitespace) {
            return Err(DomainError::InvalidTokenFormat(
                "token_hash must be non-empty and contain no whitespace".to_string(),
            ));
        }

        let workspace_path = workspace_path.into();
        if workspace_path.trim().is_empty() {
            return Err(DomainError::WorkspaceNotReady(
                "workspace_path must not be empty".to_string(),
            ));
        }

        let mut session = Self {
            id,
            exam_id: config.exam_id.clone(),
            candidate_id,
            token_hash,
            language: config.language.clone(),
            source_filename: config.source_filename.clone(),
            prompt_filename: config.prompt_filename.clone(),
            packaging_order: config.packaging_order.clone(),
            lockdown_active: false,
            state: SessionState::Pending,
            duration_secs: config.duration_secs,
            allow_recovery: config.allow_recovery,
            created_at: now,
            started_at: None,
            ends_at: None,
            ended_at: None,
            workspace_path,
            events: Vec::new(),
            invalidation_reason: None,
            receipt_code: None,
        };
        session.record_event(AuditEventKind::SessionCreated, None, now);
        Ok(session)
    }

    /// Returns the delivery receipt code if one has been recorded for this session.
    pub fn receipt_code(&self) -> Option<&str> {
        self.receipt_code.as_deref()
    }

    /// Sets the delivery receipt code for this session.
    pub fn set_receipt_code(&mut self, code: String) {
        self.receipt_code = Some(code);
    }

    /// Computes remaining seconds from a monotonic elapsed duration (immune to wall-clock tampering).
    pub fn remaining_seconds_from_elapsed(&self, elapsed_secs: u64) -> u64 {
        self.duration_secs.saturating_sub(elapsed_secs)
    }

    /// Returns `true` when monotonic elapsed seconds have reached or exceeded `duration_secs`.
    pub fn is_expired_by_elapsed(&self, elapsed_secs: u64) -> bool {
        elapsed_secs >= self.duration_secs
    }

    /// Returns whether hardware/network lockdown is currently active for this session.
    pub fn is_lockdown_active(&self) -> bool {
        self.lockdown_active
    }

    /// Updates the session's lockdown state and records a corresponding audit event.
    pub fn set_lockdown_active(&mut self, active: bool, now: DateTime<Utc>) {
        if self.lockdown_active == active {
            return;
        }
        self.lockdown_active = active;
        let kind = if active {
            AuditEventKind::LockdownEnabled
        } else {
            AuditEventKind::LockdownDisabled
        };
        self.record_event(kind, None, now);
    }

    /// Transitions the session from [`SessionState::Pending`] to [`SessionState::Running`]
    /// and computes `started_at` and `ends_at`.
    pub fn start(&mut self, now: DateTime<Utc>) -> Result<(), DomainError> {
        if self.state == SessionState::Running {
            return Err(DomainError::SessionAlreadyActive);
        }
        if self.state != SessionState::Pending {
            return Err(DomainError::InvalidTransition {
                from: self.state,
                to: SessionState::Running,
            });
        }

        let duration =
            Duration::try_seconds(self.duration_secs as i64).ok_or(DomainError::InvalidDuration {
                duration_secs: self.duration_secs,
            })?;

        self.state = SessionState::Running;
        self.started_at = Some(now);
        self.ends_at = Some(now + duration);
        self.record_event(AuditEventKind::SessionStarted, None, now);
        Ok(())
    }

    /// Returns the number of whole seconds remaining before the session expires at `now`.
    ///
    /// - In `Pending`, returns the configured `duration_secs`.
    /// - In `Running` or `Interrupted`, returns the clamped difference `ends_at - now` (or `0` once expired).
    /// - In `Expired`, `Submitted`, `Finalized`, or `Invalidated`, returns `0`.
    pub fn remaining_seconds(&self, now: DateTime<Utc>) -> u64 {
        match self.state {
            SessionState::Pending => self.duration_secs,
            SessionState::Running | SessionState::Interrupted => match self.ends_at {
                Some(ends_at) if now < ends_at => (ends_at - now).num_seconds().max(0) as u64,
                _ => 0,
            },
            SessionState::Expired
            | SessionState::Submitted
            | SessionState::Finalized
            | SessionState::Invalidated => 0,
        }
    }

    /// Returns `true` if the session is already in [`SessionState::Expired`] or if its
    /// deadline has been reached (`now >= ends_at`) while in `Running` or `Interrupted`.
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        match self.state {
            SessionState::Expired => true,
            SessionState::Running | SessionState::Interrupted => {
                self.ends_at.is_some_and(|ends_at| now >= ends_at)
            }
            SessionState::Pending
            | SessionState::Submitted
            | SessionState::Finalized
            | SessionState::Invalidated => false,
        }
    }

    /// Marks a `Running` or `Interrupted` session as [`SessionState::Expired`] once `now >= ends_at`.
    pub fn mark_expired(&mut self, now: DateTime<Utc>) -> Result<(), DomainError> {
        if !self.state.can_transition_to(&SessionState::Expired) {
            return Err(DomainError::InvalidTransition {
                from: self.state,
                to: SessionState::Expired,
            });
        }
        if !self.is_expired(now) {
            return Err(DomainError::InvalidTransition {
                from: self.state,
                to: SessionState::Expired,
            });
        }

        self.state = SessionState::Expired;
        self.ended_at = Some(now);
        self.record_event(AuditEventKind::SessionExpired, None, now);
        Ok(())
    }

    /// Submits an active session before its deadline.
    pub fn submit(&mut self, now: DateTime<Utc>) -> Result<(), DomainError> {
        if self.state == SessionState::Expired {
            return Err(DomainError::SessionExpired);
        }
        if self.state != SessionState::Running {
            return Err(DomainError::SessionNotActive {
                current: self.state,
            });
        }
        if self.is_expired(now) {
            return Err(DomainError::SessionExpired);
        }

        self.state = SessionState::Submitted;
        self.ended_at = Some(now);
        self.record_event(AuditEventKind::SessionSubmitted, None, now);
        Ok(())
    }

    /// Finalizes a `Submitted` or `Expired` session once its submission bundle has been sealed.
    pub fn finalize(&mut self, now: DateTime<Utc>) -> Result<(), DomainError> {
        if !self.state.can_transition_to(&SessionState::Finalized) {
            return Err(DomainError::InvalidTransition {
                from: self.state,
                to: SessionState::Finalized,
            });
        }

        self.state = SessionState::Finalized;
        self.ended_at.get_or_insert(now);
        self.record_event(AuditEventKind::SessionFinalized, None, now);
        Ok(())
    }

    /// Permanently invalidates a non-terminal session for a security or policy reason.
    pub fn invalidate(
        &mut self,
        reason: impl Into<String>,
        now: DateTime<Utc>,
    ) -> Result<(), DomainError> {
        if !self.state.can_transition_to(&SessionState::Invalidated) {
            return Err(DomainError::InvalidTransition {
                from: self.state,
                to: SessionState::Invalidated,
            });
        }

        let reason = reason.into();
        if reason.trim().is_empty() {
            return Err(DomainError::IntegrityViolation(
                "invalidation reason must not be empty".to_string(),
            ));
        }

        self.state = SessionState::Invalidated;
        self.ended_at.get_or_insert(now);
        self.invalidation_reason = Some(reason.clone());
        self.record_event(AuditEventKind::SessionInvalidated, Some(reason), now);
        Ok(())
    }

    /// Marks a `Pending` or `Running` session as [`SessionState::Interrupted`].
    pub fn mark_interrupted(
        &mut self,
        reason: impl Into<String>,
        now: DateTime<Utc>,
    ) -> Result<(), DomainError> {
        if !self.state.can_transition_to(&SessionState::Interrupted) {
            return Err(DomainError::InvalidTransition {
                from: self.state,
                to: SessionState::Interrupted,
            });
        }

        let reason = reason.into();
        let detail = if reason.trim().is_empty() {
            None
        } else {
            Some(reason)
        };

        self.state = SessionState::Interrupted;
        self.record_event(AuditEventKind::SessionInterrupted, detail, now);
        Ok(())
    }

    /// Returns `true` if the session is currently `Interrupted`, recovery is enabled by policy,
    /// the exam had already started, and time still remains (`now < ends_at`).
    pub fn can_recover(&self, now: DateTime<Utc>) -> bool {
        self.state == SessionState::Interrupted
            && self.allow_recovery
            && self.started_at.is_some()
            && self.ends_at.is_some_and(|ends_at| now < ends_at)
    }

    /// Recovers an [`SessionState::Interrupted`] session back to [`SessionState::Running`]
    /// if allowed by policy and time still remains.
    pub fn recover(&mut self, now: DateTime<Utc>) -> Result<(), DomainError> {
        if self.state != SessionState::Interrupted {
            return Err(DomainError::InvalidTransition {
                from: self.state,
                to: SessionState::Running,
            });
        }
        if self.is_expired(now) {
            return Err(DomainError::SessionExpired);
        }
        if !self.can_recover(now) {
            return Err(DomainError::InvalidTransition {
                from: self.state,
                to: SessionState::Running,
            });
        }

        self.state = SessionState::Running;
        self.record_event(AuditEventKind::SessionRecovered, None, now);
        Ok(())
    }

    /// Appends a custom audit event to the session's event log.
    pub fn record_event(
        &mut self,
        kind: AuditEventKind,
        detail: Option<String>,
        now: DateTime<Utc>,
    ) {
        self.events.push(AuditEvent::new(now, kind, detail));
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;
    use crate::errors::EnvironmentViolation;

    fn sample_time() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 6, 15, 9, 0, 0).unwrap()
    }

    fn sample_config(allow_recovery: bool) -> ExamConfig {
        ExamConfig {
            exam_id: "CS101-MIDTERM-2026".to_string(),
            title: "CS101 Midterm Exam".to_string(),
            language: ExamLanguage::Python,
            source_filename: "solution.py".to_string(),
            prompt_filename: "PROMPT.md".to_string(),
            duration_secs: 3600,
            allowed_files: vec!["solution.py".to_string(), "PROMPT.md".to_string()],
            dependencies: vec![ExamDependency {
                name: "helpers".to_string(),
                relative_path: "deps/helpers.py".to_string(),
                sha256: Some("abc123".to_string()),
            }],
            packaging_order: vec!["solution.py".to_string(), "deps/helpers.py".to_string()],
            workspace_root: r"C:\ProgramData\ExamCli\workspaces".to_string(),
            scheduled_start: None,
            scheduled_end: None,
            allow_recovery,
            enforce_lockdown: true,
            enforce_anti_vm: true,
        }
    }

    fn new_pending_session(allow_recovery: bool) -> ExamSession {
        let cfg = sample_config(allow_recovery);
        ExamSession::new(
            &cfg,
            "student-001",
            "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            r"C:\ProgramData\ExamCli\workspaces\session-1",
            sample_time(),
        )
        .expect("valid session")
    }

    fn sample_signed_payload(t0: DateTime<Utc>) -> SignedTokenPayload {
        SignedTokenPayload {
            token_id: Uuid::new_v4(),
            exam_id: "PY101-FINAL".to_string(),
            exam_title: "Python Algorithms Final".to_string(),
            language: ExamLanguage::Python,
            candidate_id: "student-042".to_string(),
            candidate_name: "Sara Ahmadi".to_string(),
            source_filename: "solution.py".to_string(),
            prompt_filename: "PROMPT.md".to_string(),
            duration_secs: 5400,
            packaging_order: vec!["solution.py".to_string()],
            dependencies: vec!["numpy-wheel".to_string()],
            scheduled_start: Some(t0),
            scheduled_end: Some(t0 + Duration::hours(3)),
            issued_at: t0 - Duration::hours(1),
            expires_at: t0 + Duration::hours(4),
            allow_recovery: true,
            required_build_id: None,
        }
    }

    // --- Language defaults & Display ---

    #[test]
    fn exam_language_default_filenames_display_and_serde() {
        let cases = [
            (ExamLanguage::Python, "solution.py", "python"),
            (ExamLanguage::CSharp, "Exam.cs", "csharp"),
            (ExamLanguage::Cpp, "main.cpp", "cpp"),
            (ExamLanguage::Java, "Main.java", "java"),
            (ExamLanguage::JavaScript, "index.js", "javascript"),
            (ExamLanguage::TypeScript, "index.ts", "typescript"),
            (ExamLanguage::Rust, "main.rs", "rust"),
            (ExamLanguage::Go, "main.go", "go"),
            (ExamLanguage::Custom("kotlin".into()), "solution.txt", "kotlin"),
        ];

        for (lang, expected_file, expected_display) in cases {
            assert_eq!(lang.default_source_filename(), expected_file);
            assert_eq!(lang.to_string(), expected_display);
            let json = serde_json::to_string(&lang).expect("serialize language");
            let back: ExamLanguage = serde_json::from_str(&json).expect("deserialize language");
            assert_eq!(lang, back);
        }
    }

    // --- ScheduledExam availability windows ---

    #[test]
    fn scheduled_exam_availability_boundaries() {
        let t_start = sample_time();
        let t_end = t_start + Duration::hours(2);
        let exam = ScheduledExam {
            exam_id: "CPP-2026".to_string(),
            title: "C++ Systems Exam".to_string(),
            language: ExamLanguage::Cpp,
            scheduled_start: t_start,
            scheduled_end: t_end,
            duration_secs: 3600,
            source_filename: "main.cpp".to_string(),
            prompt_filename: "PROMPT.md".to_string(),
        };

        assert_eq!(
            exam.availability_at(t_start - Duration::seconds(1)),
            ExamAvailability::Upcoming
        );
        assert_eq!(exam.availability_at(t_start), ExamAvailability::Active);
        assert_eq!(
            exam.availability_at(t_end - Duration::seconds(1)),
            ExamAvailability::Active
        );
        assert_eq!(exam.availability_at(t_end), ExamAvailability::Ended);
        assert_eq!(
            exam.availability_at(t_end + Duration::seconds(1)),
            ExamAvailability::Ended
        );
    }

    // --- SignedTokenPayload validation ---

    #[test]
    fn signed_token_payload_validation_rules() {
        let t0 = sample_time();
        let payload = sample_signed_payload(t0);

        // Inside schedule window & before token expiry -> valid
        assert!(payload.validate_at(t0).is_ok());
        assert!(payload.validate_at(t0 + Duration::hours(2)).is_ok());

        // Before scheduled_start -> ExamNotOpenYet
        assert_eq!(
            payload.validate_at(t0 - Duration::seconds(1)),
            Err(DomainError::ExamNotOpenYet)
        );

        // At/after scheduled_end -> ExamWindowClosed
        assert_eq!(
            payload.validate_at(t0 + Duration::hours(3)),
            Err(DomainError::ExamWindowClosed)
        );

        // At/after token expires_at -> TokenExpired
        assert_eq!(
            payload.validate_at(t0 + Duration::hours(4)),
            Err(DomainError::TokenExpired)
        );

        // Invalid source filename with path traversal
        let mut bad_file = sample_signed_payload(t0);
        bad_file.source_filename = "../evil.py".to_string();
        assert!(matches!(
            bad_file.validate_at(t0),
            Err(DomainError::InvalidConfig(_))
        ));

        // Invalid expires_at <= issued_at
        let mut bad_exp = sample_signed_payload(t0);
        bad_exp.expires_at = bad_exp.issued_at;
        assert!(matches!(
            bad_exp.validate_at(t0),
            Err(DomainError::InvalidTokenFormat(_))
        ));

        // Serde round-trip
        let json = serde_json::to_string(&payload).expect("serialize payload");
        let parsed: SignedTokenPayload = serde_json::from_str(&json).expect("deserialize payload");
        assert_eq!(payload, parsed);
    }

    // --- EnvironmentViolation display & serde ---

    #[test]
    fn environment_violation_display_and_serde() {
        let violations = [
            EnvironmentViolation::VirtualMachine("VMware BIOS detected".into()),
            EnvironmentViolation::WindowsSandbox("WDAGUtilityAccount".into()),
            EnvironmentViolation::RemoteDesktop("SM_REMOTESESSION=1".into()),
            EnvironmentViolation::RemoteControlTool("AnyDesk.exe".into()),
            EnvironmentViolation::LocalAi("ollama.exe listening on 127.0.0.1:11434".into()),
        ];

        for v in violations {
            assert!(!v.to_string().is_empty());
            let json = serde_json::to_string(&v).expect("serialize violation");
            let parsed: EnvironmentViolation =
                serde_json::from_str(&json).expect("deserialize violation");
            assert_eq!(v, parsed);
        }
    }

    // --- Token validation & masking ---

    #[test]
    fn token_parse_accepts_valid_tokens_and_masks_display_and_debug() {
        let raw = "EXM-2026_ABCD1234.xyz";
        let token = ExamToken::parse(raw).expect("valid token");
        assert_eq!(token.as_str(), raw);

        let display = format!("{token}");
        let debug = format!("{token:?}");
        assert!(!display.contains(raw));
        assert!(!display.contains("EXM"));
        assert!(!display.contains("xyz"));
        assert_eq!(display, "[REDACTED]");
        assert!(!debug.contains(raw));
        assert_eq!(debug, "ExamToken([REDACTED])");
    }

    #[test]
    fn token_parse_rejects_empty_short_long_and_malformed_tokens() {
        assert!(matches!(
            ExamToken::parse(""),
            Err(DomainError::InvalidTokenFormat(_))
        ));
        assert!(matches!(
            ExamToken::parse("short77"),
            Err(DomainError::InvalidTokenFormat(_))
        ));
        let too_long = "a".repeat(MAX_TOKEN_LEN + 1);
        assert!(matches!(
            ExamToken::parse(too_long),
            Err(DomainError::InvalidTokenFormat(_))
        ));
        assert!(matches!(
            ExamToken::parse("EXM 2026 TOKEN"),
            Err(DomainError::InvalidTokenFormat(_))
        ));
        assert!(matches!(
            ExamToken::parse("EXM-2026\nINJECT"),
            Err(DomainError::InvalidTokenFormat(_))
        ));
        assert!(matches!(
            ExamToken::parse("EXM-2026/slash"),
            Err(DomainError::InvalidTokenFormat(_))
        ));
    }

    // --- Config & session creation validation ---

    #[test]
    fn session_creation_validates_inputs() {
        let now = sample_time();
        let mut bad_duration = sample_config(false);
        bad_duration.duration_secs = 0;
        assert_eq!(
            ExamSession::new(&bad_duration, "cand-1", "hash1234", r"C:\ws", now),
            Err(DomainError::InvalidDuration { duration_secs: 0 })
        );

        let mut huge_duration = sample_config(false);
        huge_duration.duration_secs = MAX_DURATION_SECS + 1;
        assert_eq!(
            ExamSession::new(&huge_duration, "cand-1", "hash1234", r"C:\ws", now),
            Err(DomainError::InvalidDuration {
                duration_secs: MAX_DURATION_SECS + 1
            })
        );

        let mut bad_source = sample_config(false);
        bad_source.source_filename = "  ".to_string();
        assert!(matches!(
            ExamSession::new(&bad_source, "cand-1", "hash1234", r"C:\ws", now),
            Err(DomainError::InvalidConfig(_))
        ));

        let mut bad_prompt = sample_config(false);
        bad_prompt.prompt_filename = r"sub\PROMPT.md".to_string();
        assert!(matches!(
            ExamSession::new(&bad_prompt, "cand-1", "hash1234", r"C:\ws", now),
            Err(DomainError::InvalidConfig(_))
        ));

        let cfg = sample_config(false);
        assert!(matches!(
            ExamSession::new(&cfg, "  ", "hash1234", r"C:\ws", now),
            Err(DomainError::InvalidCandidateId(_))
        ));
        assert!(matches!(
            ExamSession::new(&cfg, "../escape", "hash1234", r"C:\ws", now),
            Err(DomainError::InvalidCandidateId(_))
        ));
        assert!(matches!(
            ExamSession::new(&cfg, "cand-1", "bad hash", r"C:\ws", now),
            Err(DomainError::InvalidTokenFormat(_))
        ));
        assert!(matches!(
            ExamSession::new(&cfg, "cand-1", "hash1234", "", now),
            Err(DomainError::WorkspaceNotReady(_))
        ));
    }

    // --- Lockdown flag & audit events ---

    #[test]
    fn session_lockdown_flag_transitions_and_audit_events() {
        let t0 = sample_time();
        let mut session = new_pending_session(true);
        assert_eq!(session.language, ExamLanguage::Python);
        assert_eq!(session.source_filename, "solution.py");
        assert_eq!(session.prompt_filename, "PROMPT.md");
        assert_eq!(
            session.packaging_order,
            vec!["solution.py".to_string(), "deps/helpers.py".to_string()]
        );
        assert!(!session.is_lockdown_active());

        // Enabling lockdown records LockdownEnabled
        session.set_lockdown_active(true, t0 + Duration::seconds(1));
        assert!(session.is_lockdown_active());
        assert_eq!(
            session.events.last().map(|e| e.kind),
            Some(AuditEventKind::LockdownEnabled)
        );
        let count_after_enable = session.events.len();

        // Idempotent repeat does not duplicate event
        session.set_lockdown_active(true, t0 + Duration::seconds(2));
        assert_eq!(session.events.len(), count_after_enable);

        // Disabling lockdown records LockdownDisabled
        session.set_lockdown_active(false, t0 + Duration::seconds(3));
        assert!(!session.is_lockdown_active());
        assert_eq!(
            session.events.last().map(|e| e.kind),
            Some(AuditEventKind::LockdownDisabled)
        );
    }

    // --- Happy-path lifecycle: Pending -> Running -> Submitted -> Finalized ---

    #[test]
    fn normal_submit_and_finalize_flow() {
        let t0 = sample_time();
        let mut session = new_pending_session(false);
        assert_eq!(session.state, SessionState::Pending);
        assert_eq!(session.remaining_seconds(t0), 3600);
        assert!(!session.is_expired(t0));
        assert_eq!(session.events.len(), 1);
        assert_eq!(session.events[0].kind, AuditEventKind::SessionCreated);

        let t_start = t0 + Duration::seconds(10);
        session.start(t_start).expect("start succeeds");
        assert_eq!(session.state, SessionState::Running);
        assert_eq!(session.started_at, Some(t_start));
        assert_eq!(session.ends_at, Some(t_start + Duration::seconds(3600)));

        // Starting again must fail with SessionAlreadyActive
        assert_eq!(
            session.start(t_start + Duration::seconds(1)),
            Err(DomainError::SessionAlreadyActive)
        );

        // Midway check
        let t_mid = t_start + Duration::seconds(1000);
        assert_eq!(session.remaining_seconds(t_mid), 2600);
        assert!(!session.is_expired(t_mid));

        // Cannot mark_expired before deadline
        assert_eq!(
            session.mark_expired(t_mid),
            Err(DomainError::InvalidTransition {
                from: SessionState::Running,
                to: SessionState::Expired,
            })
        );

        // Submit 1 second before deadline
        let t_submit = t_start + Duration::seconds(3599);
        assert_eq!(session.remaining_seconds(t_submit), 1);
        session.submit(t_submit).expect("submit succeeds");
        assert_eq!(session.state, SessionState::Submitted);
        assert_eq!(session.ended_at, Some(t_submit));
        assert_eq!(session.remaining_seconds(t_submit), 0);

        // Finalize
        let t_final = t_submit + Duration::seconds(5);
        session.finalize(t_final).expect("finalize succeeds");
        assert_eq!(session.state, SessionState::Finalized);
        assert!(session.state.is_terminal());

        // No further transitions allowed
        assert_eq!(
            session.invalidate("late attempt", t_final + Duration::seconds(1)),
            Err(DomainError::InvalidTransition {
                from: SessionState::Finalized,
                to: SessionState::Invalidated,
            })
        );
    }

    // --- Expiration boundary conditions ---

    #[test]
    fn expiration_boundary_conditions() {
        let t0 = sample_time();
        let mut session = new_pending_session(false);
        session.start(t0).unwrap();
        let deadline = t0 + Duration::seconds(3600);

        // 1 second before deadline: not expired
        let before = deadline - Duration::seconds(1);
        assert!(!session.is_expired(before));
        assert_eq!(session.remaining_seconds(before), 1);

        // Exactly at deadline: expired
        assert!(session.is_expired(deadline));
        assert_eq!(session.remaining_seconds(deadline), 0);

        // Submitting exactly at deadline must fail with SessionExpired
        assert_eq!(session.submit(deadline), Err(DomainError::SessionExpired));

        // 1 second after deadline: still expired
        let after = deadline + Duration::seconds(1);
        assert!(session.is_expired(after));
        assert_eq!(session.remaining_seconds(after), 0);

        // Mark expired succeeds at or after deadline
        session.mark_expired(deadline).expect("mark expired");
        assert_eq!(session.state, SessionState::Expired);
        assert_eq!(session.ended_at, Some(deadline));

        // Submitting an already Expired session returns SessionExpired
        assert_eq!(session.submit(after), Err(DomainError::SessionExpired));

        // Finalizing an Expired session succeeds
        session
            .finalize(after)
            .expect("finalize after expiry succeeds");
        assert_eq!(session.state, SessionState::Finalized);
    }

    // --- Interruption & recovery rules ---

    #[test]
    fn interruption_and_recovery_when_allowed_and_time_remains() {
        let t0 = sample_time();
        let mut session = new_pending_session(true);
        session.start(t0).unwrap();

        let t_crash = t0 + Duration::seconds(600);
        session
            .mark_interrupted("unexpected power loss", t_crash)
            .expect("mark interrupted");
        assert_eq!(session.state, SessionState::Interrupted);

        // Submitting while interrupted is rejected
        assert_eq!(
            session.submit(t_crash + Duration::seconds(10)),
            Err(DomainError::SessionNotActive {
                current: SessionState::Interrupted
            })
        );

        // Recovery before deadline is allowed
        let t_recover = t0 + Duration::seconds(900);
        assert!(session.can_recover(t_recover));
        assert_eq!(session.remaining_seconds(t_recover), 2700);

        session.recover(t_recover).expect("recover succeeds");
        assert_eq!(session.state, SessionState::Running);
        // Deadline is NOT extended by the outage
        assert_eq!(session.ends_at, Some(t0 + Duration::seconds(3600)));
        assert_eq!(
            session.events.last().map(|e| e.kind),
            Some(AuditEventKind::SessionRecovered)
        );
    }

    #[test]
    fn recovery_denied_when_policy_disallows_or_deadline_passed() {
        let t0 = sample_time();

        // Case 1: allow_recovery = false
        let mut no_rec = new_pending_session(false);
        no_rec.start(t0).unwrap();
        no_rec
            .mark_interrupted("service killed", t0 + Duration::seconds(100))
            .unwrap();
        assert!(!no_rec.can_recover(t0 + Duration::seconds(200)));
        assert_eq!(
            no_rec.recover(t0 + Duration::seconds(200)),
            Err(DomainError::InvalidTransition {
                from: SessionState::Interrupted,
                to: SessionState::Running,
            })
        );

        // Case 2: allow_recovery = true, but deadline elapsed during outage
        let mut expired_outage = new_pending_session(true);
        expired_outage.start(t0).unwrap();
        expired_outage
            .mark_interrupted("reboot", t0 + Duration::seconds(100))
            .unwrap();
        let after_deadline = t0 + Duration::seconds(3600);
        assert!(!expired_outage.can_recover(after_deadline));
        assert_eq!(
            expired_outage.recover(after_deadline),
            Err(DomainError::SessionExpired)
        );
        // Can transition Interrupted -> Expired
        expired_outage
            .mark_expired(after_deadline)
            .expect("expire interrupted session");
        assert_eq!(expired_outage.state, SessionState::Expired);

        // Case 3: Interrupted while Pending (never started)
        let mut pending_int = new_pending_session(true);
        pending_int
            .mark_interrupted("setup interrupted", t0 + Duration::seconds(5))
            .unwrap();
        assert!(!pending_int.can_recover(t0 + Duration::seconds(10)));
    }

    // --- Invalidation & audit logging ---

    #[test]
    fn invalidation_records_reason_and_blocks_further_actions() {
        let t0 = sample_time();
        let mut session = new_pending_session(true);
        session.start(t0).unwrap();

        // Empty reason is rejected
        assert!(matches!(
            session.invalidate("   ", t0 + Duration::seconds(10)),
            Err(DomainError::IntegrityViolation(_))
        ));
        assert_eq!(session.state, SessionState::Running);

        // Valid invalidation
        let t_inv = t0 + Duration::seconds(20);
        session
            .invalidate("tampered workspace ACL detected", t_inv)
            .expect("invalidate succeeds");
        assert_eq!(session.state, SessionState::Invalidated);
        assert!(session.state.is_terminal());
        assert_eq!(
            session.invalidation_reason.as_deref(),
            Some("tampered workspace ACL detected")
        );
        assert_eq!(session.ended_at, Some(t_inv));
        assert_eq!(session.remaining_seconds(t_inv), 0);

        // Subsequent operations fail
        assert_eq!(
            session.submit(t_inv + Duration::seconds(1)),
            Err(DomainError::SessionNotActive {
                current: SessionState::Invalidated
            })
        );
        assert_eq!(
            session.finalize(t_inv + Duration::seconds(1)),
            Err(DomainError::InvalidTransition {
                from: SessionState::Invalidated,
                to: SessionState::Finalized,
            })
        );
    }

    #[test]
    fn custom_audit_events_and_serde_roundtrip() {
        let t0 = sample_time();
        let mut session = new_pending_session(true);
        session.record_event(
            AuditEventKind::WorkspacePrepared,
            Some("ACL verified".to_string()),
            t0 + Duration::seconds(2),
        );
        session.record_event(
            AuditEventKind::BundleExported,
            Some("bundle.exambundle".to_string()),
            t0 + Duration::seconds(3),
        );
        session.record_event(
            AuditEventKind::BundleVerified,
            Some("sha256 verified".to_string()),
            t0 + Duration::seconds(4),
        );

        let json = serde_json::to_string(&session).expect("serialize session");
        let restored: ExamSession = serde_json::from_str(&json).expect("deserialize session");
        assert_eq!(session, restored);
        assert_eq!(restored.events.len(), 4);
        assert_eq!(restored.events[1].kind, AuditEventKind::WorkspacePrepared);
        assert_eq!(restored.events[2].kind, AuditEventKind::BundleExported);
        assert_eq!(restored.events[3].kind, AuditEventKind::BundleVerified);
    }

    #[test]
    fn monotonic_elapsed_helpers_and_receipt_code() {
        let mut session = new_pending_session(true);
        assert_eq!(session.remaining_seconds_from_elapsed(0), 3600);
        assert_eq!(session.remaining_seconds_from_elapsed(1000), 2600);
        assert_eq!(session.remaining_seconds_from_elapsed(3599), 1);
        assert!(!session.is_expired_by_elapsed(3599));

        assert_eq!(session.remaining_seconds_from_elapsed(3600), 0);
        assert!(session.is_expired_by_elapsed(3600));
        assert_eq!(session.remaining_seconds_from_elapsed(9999), 0);
        assert!(session.is_expired_by_elapsed(9999));

        assert_eq!(session.receipt_code(), None);
        let code = format_receipt_code("a1b2c3d4e5f60718293a");
        assert_eq!(code, "RCPT-A1B2C3D4");
        session.set_receipt_code(code.clone());
        assert_eq!(session.receipt_code(), Some("RCPT-A1B2C3D4"));

        // Verify new AuditEventKind variants serialize cleanly
        let t0 = sample_time();
        session.record_event(AuditEventKind::ClockTamperingDetected, None, t0);
        session.record_event(AuditEventKind::ClipboardCleared, None, t0);
        session.record_event(AuditEventKind::ResultRecorded, Some(code), t0);
        let json = serde_json::to_string(&session).expect("serialize session with receipt");
        let parsed: ExamSession = serde_json::from_str(&json).expect("deserialize session");
        assert_eq!(parsed.receipt_code(), Some("RCPT-A1B2C3D4"));
    }

    #[test]
    fn exam_result_record_and_signed_envelope_roundtrip() {
        let t0 = sample_time();
        let record = ExamResultRecord {
            result_id: Uuid::new_v4(),
            exam_id: "PY-101".to_string(),
            exam_title: "Python Algorithms".to_string(),
            candidate_id: "stu-42".to_string(),
            candidate_name: "Sara".to_string(),
            receipt_code: Some("RCPT-A1B2C3D4".to_string()),
            score: 92.5,
            max_score: 100.0,
            passed: true,
            status_label: "PASSED".to_string(),
            feedback: "Clean O(n log n) solution.".to_string(),
            graded_at: t0,
            viewed_at: Some(t0 + Duration::minutes(5)),
        };
        let envelope = SignedResultEnvelope {
            result: record.clone(),
            signature_b64: "dGVzdC1zaWduYXR1cmU".to_string(),
            algorithm: "HMAC-SHA256".to_string(),
        };

        let json = serde_json::to_string(&envelope).expect("serialize result envelope");
        let parsed: SignedResultEnvelope =
            serde_json::from_str(&json).expect("deserialize result envelope");
        assert_eq!(envelope, parsed);
        assert_eq!(parsed.result, record);
    }

    #[test]
    fn workspace_check_report_roundtrip() {
        let report = WorkspaceCheckReport {
            session_id: Uuid::new_v4(),
            exam_id: "PY-101".to_string(),
            language: ExamLanguage::Python,
            files: vec![
                FileCheckItem {
                    relative_path: "solution.py".to_string(),
                    exists: true,
                    size_bytes: 128,
                    sha256: Some("deadbeef".to_string()),
                    non_empty: true,
                },
                FileCheckItem {
                    relative_path: "QUESTIONS.md".to_string(),
                    exists: true,
                    size_bytes: 512,
                    sha256: Some("cafebabe".to_string()),
                    non_empty: true,
                },
            ],
            syntax_check_passed: Some(true),
            syntax_check_output: Some("OK".to_string()),
            ready_to_submit: true,
        };

        let json = serde_json::to_string(&report).expect("serialize workspace check report");
        let parsed: WorkspaceCheckReport =
            serde_json::from_str(&json).expect("deserialize workspace check report");
        assert_eq!(report, parsed);
    }

    #[test]
    fn anti_cheat_audit_events_build_mismatch_and_required_build_id_compat() {
        let t0 = sample_time();

        // Backward compatibility: JSON without `required_build_id` deserializes cleanly to None
        let mut payload = sample_signed_payload(t0);
        let mut value = serde_json::to_value(&payload).expect("to_value");
        value
            .as_object_mut()
            .expect("json object")
            .remove("required_build_id");
        let legacy_parsed: SignedTokenPayload =
            serde_json::from_value(value).expect("deserialize legacy payload");
        assert_eq!(legacy_parsed.required_build_id, None);

        // Explicit `required_build_id` round-trips cleanly
        payload.required_build_id = Some("OFFICIAL-v1.2.0-deadbeef".to_string());
        let json = serde_json::to_string(&payload).expect("serialize with required_build_id");
        let parsed: SignedTokenPayload =
            serde_json::from_str(&json).expect("deserialize with required_build_id");
        assert_eq!(
            parsed.required_build_id.as_deref(),
            Some("OFFICIAL-v1.2.0-deadbeef")
        );

        // BuildVersionMismatch formatting
        let err = DomainError::BuildVersionMismatch {
            expected: "OFFICIAL-v1.2.0".to_string(),
            actual: "DEV-LOCAL".to_string(),
        };
        assert_eq!(
            err.to_string(),
            "build version mismatch: expected OFFICIAL-v1.2.0, actual DEV-LOCAL"
        );

        // New anti-cheat AuditEventKind variants serialize & round-trip
        let mut session = new_pending_session(false);
        for kind in [
            AuditEventKind::LocalAiDetected,
            AuditEventKind::GpuAnomalyWarning,
            AuditEventKind::GpuAnomalyDetected,
            AuditEventKind::ClipboardBlocked,
        ] {
            session.record_event(kind, Some("anti-cheat check".to_string()), t0);
        }
        let s_json = serde_json::to_string(&session).expect("serialize session");
        let s_back: ExamSession = serde_json::from_str(&s_json).expect("deserialize session");
        assert_eq!(s_back.events.len(), 5);
        assert_eq!(s_back.events[1].kind, AuditEventKind::LocalAiDetected);
        assert_eq!(s_back.events[2].kind, AuditEventKind::GpuAnomalyWarning);
        assert_eq!(s_back.events[3].kind, AuditEventKind::GpuAnomalyDetected);
        assert_eq!(s_back.events[4].kind, AuditEventKind::ClipboardBlocked);
    }
}
