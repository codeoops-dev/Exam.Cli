//! Core OS-independent domain model for **Exam.Cli**.
//!
//! This crate encapsulates:
//! - [`SessionState`], [`AuditEventKind`], and [`AuditEvent`] for the exam lifecycle state machine
//! - [`ExamToken`], [`ExamConfig`], and [`ExamSession`] for validated domain entities and pure,
//!   deterministic time-based exam rules
//! - [`DomainError`] for strongly typed invariant violations

pub mod errors;
pub mod session;
pub mod state;

pub use errors::{DomainError, EnvironmentViolation};
pub use session::{
    format_receipt_code, ExamAvailability, ExamConfig, ExamDependency, ExamLanguage,
    ExamResultRecord, ExamSession, ExamToken, FileCheckItem, ScheduledExam, SignedResultEnvelope,
    SignedTokenPayload, WorkspaceCheckReport,
};
pub use state::{AuditEvent, AuditEventKind, SessionState};
