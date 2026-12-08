//! Session lifecycle state machine and audit event types.

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Lifecycle state of an offline exam session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    /// Session created after token validation; workspace is being prepared.
    Pending,
    /// Exam is actively running and the service-managed timer is ticking.
    Running,
    /// Exam timer elapsed; awaiting bundle finalization.
    Expired,
    /// Candidate or system submitted the exam before expiry; awaiting finalization.
    Submitted,
    /// Final encrypted bundle has been sealed and archived (terminal).
    Finalized,
    /// Session was invalidated due to a security or policy violation (terminal).
    Invalidated,
    /// Session was interrupted unexpectedly (e.g. crash, power loss, OS restart).
    Interrupted,
}

impl SessionState {
    /// Returns `true` if transitioning from `self` to `next` is permitted by the lifecycle rules.
    ///
    /// Valid transitions:
    /// - `Pending` -> `Running`, `Interrupted`, `Invalidated`
    /// - `Running` -> `Submitted`, `Expired`, `Interrupted`, `Invalidated`
    /// - `Submitted` -> `Finalized`, `Invalidated`
    /// - `Expired` -> `Finalized`, `Invalidated`
    /// - `Interrupted` -> `Running`, `Expired`, `Invalidated`
    /// - `Finalized` -> none (terminal)
    /// - `Invalidated` -> none (terminal)
    pub const fn can_transition_to(&self, next: &SessionState) -> bool {
        matches!(
            (self, next),
            (
                Self::Pending,
                Self::Running | Self::Interrupted | Self::Invalidated
            ) | (
                Self::Running,
                Self::Submitted | Self::Expired | Self::Interrupted | Self::Invalidated
            ) | (Self::Submitted, Self::Finalized | Self::Invalidated)
                | (Self::Expired, Self::Finalized | Self::Invalidated)
                | (
                    Self::Interrupted,
                    Self::Running | Self::Expired | Self::Invalidated
                )
        )
    }

    /// Returns `true` if the state is terminal and no further transitions are allowed.
    pub const fn is_terminal(&self) -> bool {
        matches!(self, Self::Finalized | Self::Invalidated)
    }

    /// Returns `true` if the exam session is currently running.
    pub const fn is_active(&self) -> bool {
        matches!(self, Self::Running)
    }
}

impl fmt::Display for SessionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Expired => "expired",
            Self::Submitted => "submitted",
            Self::Finalized => "finalized",
            Self::Invalidated => "invalidated",
            Self::Interrupted => "interrupted",
        };
        f.write_str(label)
    }
}

/// Categories of lifecycle and security events recorded in a session's audit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditEventKind {
    /// Session record was initialized.
    SessionCreated,
    /// One-time exam token was validated and consumed.
    TokenValidated,
    /// Isolated workspace directory and ACLs were prepared.
    WorkspacePrepared,
    /// Exam timer started and session entered `Running`.
    SessionStarted,
    /// Exam was submitted before expiry.
    SessionSubmitted,
    /// Exam timer reached zero and session entered `Expired`.
    SessionExpired,
    /// Final submission bundle was sealed and verified.
    SessionFinalized,
    /// Unexpected interruption (crash/restart/power loss) was detected.
    SessionInterrupted,
    /// Interrupted session was lawfully recovered and resumed.
    SessionRecovered,
    /// Session was invalidated due to policy or security violation.
    SessionInvalidated,
    /// Integrity verification failed (hash mismatch, tampered state, etc.).
    IntegrityCheckFailed,
    /// General security-relevant alert recorded during the session.
    SecurityAlert,
    /// Hardware/network lockdown controls were enabled for the exam.
    LockdownEnabled,
    /// Hardware/network lockdown controls were disabled/restored after the exam.
    LockdownDisabled,
    /// A prohibited runtime environment (VM, Sandbox, RDP, remote control) was detected.
    EnvironmentViolationDetected,
    /// Candidate workspace ACLs were locked down to read-only after submission/expiry.
    WorkspaceLockedReadOnly,
    /// Final encrypted submission bundle was exported to disk.
    BundleExported,
    /// Exported submission bundle passed cryptographic and manifest verification.
    BundleVerified,
    /// System wall-clock jump or tampering was detected against the monotonic timer.
    ClockTamperingDetected,
    /// System clipboard was cleared as part of exam security policy.
    ClipboardCleared,
    /// Verified exam grading result was recorded for the candidate.
    ResultRecorded,
    /// Local AI inference engine or model server (e.g. Ollama, LM Studio, llama.cpp) was detected.
    LocalAiDetected,
    /// Sustained anomalous GPU compute/VRAM activity was detected during the exam.
    GpuAnomalyDetected,
    /// Initial anomalous GPU compute/VRAM warning was recorded during the exam.
    GpuAnomalyWarning,
    /// Clipboard operation was blocked or purged under anti-cheat policy.
    ClipboardBlocked,
}

/// A timestamped audit log entry attached to an [`crate::ExamSession`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    /// UTC timestamp when the event occurred.
    pub timestamp: DateTime<Utc>,
    /// Classification of the event.
    pub kind: AuditEventKind,
    /// Optional human-readable context (must never contain raw secrets/tokens).
    pub detail: Option<String>,
}

impl AuditEvent {
    /// Creates a new audit event.
    pub fn new(timestamp: DateTime<Utc>, kind: AuditEventKind, detail: Option<String>) -> Self {
        Self {
            timestamp,
            kind,
            detail,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL_STATES: [SessionState; 7] = [
        SessionState::Pending,
        SessionState::Running,
        SessionState::Expired,
        SessionState::Submitted,
        SessionState::Finalized,
        SessionState::Invalidated,
        SessionState::Interrupted,
    ];

    #[test]
    fn terminal_states_have_no_outgoing_transitions() {
        for terminal in [SessionState::Finalized, SessionState::Invalidated] {
            assert!(terminal.is_terminal());
            for next in ALL_STATES {
                assert!(
                    !terminal.can_transition_to(&next),
                    "{terminal} must not transition to {next}"
                );
            }
        }
    }

    #[test]
    fn non_terminal_states_report_not_terminal() {
        for state in [
            SessionState::Pending,
            SessionState::Running,
            SessionState::Expired,
            SessionState::Submitted,
            SessionState::Interrupted,
        ] {
            assert!(!state.is_terminal());
        }
    }

    #[test]
    fn self_transitions_are_never_allowed() {
        for state in ALL_STATES {
            assert!(
                !state.can_transition_to(&state),
                "{state} must not transition to itself"
            );
        }
    }

    #[test]
    fn exhaustive_transition_matrix() {
        let expected_valid: &[(SessionState, SessionState)] = &[
            (SessionState::Pending, SessionState::Running),
            (SessionState::Pending, SessionState::Interrupted),
            (SessionState::Pending, SessionState::Invalidated),
            (SessionState::Running, SessionState::Submitted),
            (SessionState::Running, SessionState::Expired),
            (SessionState::Running, SessionState::Interrupted),
            (SessionState::Running, SessionState::Invalidated),
            (SessionState::Submitted, SessionState::Finalized),
            (SessionState::Submitted, SessionState::Invalidated),
            (SessionState::Expired, SessionState::Finalized),
            (SessionState::Expired, SessionState::Invalidated),
            (SessionState::Interrupted, SessionState::Running),
            (SessionState::Interrupted, SessionState::Expired),
            (SessionState::Interrupted, SessionState::Invalidated),
        ];

        for from in ALL_STATES {
            for to in ALL_STATES {
                let should_be_valid = expected_valid.contains(&(from, to));
                assert_eq!(
                    from.can_transition_to(&to),
                    should_be_valid,
                    "unexpected transition result for {from} -> {to}"
                );
            }
        }
    }

    #[test]
    fn state_display_and_serde_roundtrip() {
        for state in ALL_STATES {
            let json = serde_json::to_string(&state).expect("serialize state");
            let parsed: SessionState = serde_json::from_str(&json).expect("deserialize state");
            assert_eq!(state, parsed);
            assert_eq!(json, format!("\"{state}\""));
        }
    }
}
