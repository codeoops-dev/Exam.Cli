//! Domain-level error definitions for Exam.Cli.

use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::state::SessionState;

/// Specific prohibited runtime environments detected by Anti-VM / Anti-Sandbox / Anti-RDP checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvironmentViolation {
    /// Execution inside a virtual machine hypervisor (VMware, VirtualBox, Hyper-V guest, QEMU, etc.).
    VirtualMachine(String),
    /// Execution inside Windows Sandbox (`WDAGUtilityAccount` / sandbox container).
    WindowsSandbox(String),
    /// Active Remote Desktop Protocol (RDP) session detected.
    RemoteDesktop(String),
    /// Prohibited remote control or screen-sharing tool detected (AnyDesk, TeamViewer, etc.).
    RemoteControlTool(String),
    /// Prohibited local AI runtime or LLM server detected (Ollama, LM Studio, llama.cpp, etc.).
    LocalAi(String),
}

impl fmt::Display for EnvironmentViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::VirtualMachine(detail) => write!(f, "virtual machine detected: {detail}"),
            Self::WindowsSandbox(detail) => write!(f, "windows sandbox detected: {detail}"),
            Self::RemoteDesktop(detail) => write!(f, "remote desktop session detected: {detail}"),
            Self::RemoteControlTool(detail) => {
                write!(f, "remote control tool detected: {detail}")
            }
            Self::LocalAi(detail) => write!(f, "local AI runtime detected: {detail}"),
        }
    }
}

/// Errors raised when domain invariants or lifecycle rules are violated.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DomainError {
    /// Attempted a state transition that is not permitted by the session state machine.
    #[error("invalid session state transition from {from} to {to}")]
    InvalidTransition {
        from: SessionState,
        to: SessionState,
    },

    /// The supplied one-time exam token has already been consumed.
    #[error("exam token has already been consumed")]
    TokenAlreadyConsumed,

    /// The supplied token or token hash failed format validation.
    #[error("invalid token format: {0}")]
    InvalidTokenFormat(String),

    /// The signed exam token has passed its expiration timestamp.
    #[error("exam token has expired")]
    TokenExpired,

    /// Attempted to start a session that is already active.
    #[error("exam session is already active")]
    SessionAlreadyActive,

    /// Operation cannot proceed because the session has already expired.
    #[error("exam session has expired")]
    SessionExpired,

    /// Operation requires an active (`Running`) session.
    #[error("exam session is not active (current state: {current})")]
    SessionNotActive { current: SessionState },

    /// Configured exam duration is zero or exceeds supported bounds.
    #[error("invalid exam duration: {duration_secs} seconds")]
    InvalidDuration { duration_secs: u64 },

    /// Candidate identifier is empty or contains disallowed characters.
    #[error("invalid candidate identifier: {0}")]
    InvalidCandidateId(String),

    /// Exam identifier or configuration field is invalid.
    #[error("invalid exam configuration: {0}")]
    InvalidConfig(String),

    /// Exam workspace path is missing or not ready for execution.
    #[error("workspace is not ready: {0}")]
    WorkspaceNotReady(String),

    /// Security or integrity invariant was violated.
    #[error("integrity violation: {0}")]
    IntegrityViolation(String),

    /// Host environment is blocked by Anti-VM / Anti-Sandbox / Anti-RDP policy.
    #[error("environment blocked: {0}")]
    EnvironmentBlocked(String),

    /// Attempted to start an exam before its scheduled start window.
    #[error("exam is not open yet")]
    ExamNotOpenYet,

    /// Attempted to start an exam after its scheduled window has closed.
    #[error("exam window has closed")]
    ExamWindowClosed,

    /// Encrypted exam bundle verification failed.
    #[error("bundle verification failed: {0}")]
    BundleVerificationFailed(String),

    /// Running binary build ID does not match the official build required by the exam token.
    #[error("build version mismatch: expected {expected}, actual {actual}")]
    BuildVersionMismatch { expected: String, actual: String },
}
