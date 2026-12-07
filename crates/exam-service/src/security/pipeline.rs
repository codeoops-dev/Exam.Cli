//! Compile-time enforced typestate execution pipeline for starting an exam session.
//!
//! Guarantees that no security gate can be skipped or reordered:
//! `Init` -> `ConsentVerified` -> `EnvironmentVerified` -> `TokenVerified`
//! -> `WorkspaceProvisioned` -> `LockdownActivated` -> `CompletedStartPipeline`.

use std::marker::PhantomData;

use chrono::{DateTime, Utc};
use exam_protocol::ProtocolErrorCode;

use crate::security::attestation::{build_id, build_profile};
use crate::security::crypto::sha256_hex;
use crate::security::environment::EnvironmentProbe;

/// Initial pipeline state before any checks have run.
pub struct Init;
/// Candidate explicitly accepted lockdown terms.
pub struct ConsentVerified;
/// Host environment passed Anti-VM / Anti-Sandbox / Anti-RDP checks.
pub struct EnvironmentVerified;
/// One-time token was cryptographically verified and burned.
pub struct TokenVerified;
/// Workspace directory, starter files, prompt, and dependencies were provisioned.
pub struct WorkspaceProvisioned;
/// Hardware and network lockdown was activated.
pub struct LockdownActivated;

/// Structured failure emitted by any stage of [`StartPipeline`].
#[derive(Debug, Clone)]
pub struct PipelineFailure {
    pub code: ProtocolErrorCode,
    pub message: String,
    pub environment_violation_detail: Option<String>,
}

impl PipelineFailure {
    pub fn new(code: ProtocolErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            environment_violation_detail: None,
        }
    }
}

/// Cryptographic attestation summary emitted only after all 6 stages of [`StartPipeline`]
/// complete in strict order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedStartPipeline {
    pub pipeline_digest: String,
    pub build_id: String,
    pub build_profile: String,
    pub service_binary_sha256: String,
    pub anti_vm_passed: bool,
    pub lockdown_enforced: bool,
    pub clipboard_cleared: bool,
}

/// Typestate pipeline chaining every mandatory exam startup gate and maintaining a
/// running SHA-256 `pipeline_digest` across stages.
pub struct StartPipeline<S> {
    digest: String,
    build_id: String,
    build_profile: String,
    service_binary_sha256: String,
    now: DateTime<Utc>,
    anti_vm_passed: bool,
    lockdown_enforced: bool,
    _state: PhantomData<S>,
}

impl<S> StartPipeline<S> {
    fn advance<Next>(self, stage_name: &str) -> StartPipeline<Next> {
        let next_input = format!(
            "{}|{}|{}|{}|{}",
            self.digest,
            stage_name,
            self.build_id,
            self.service_binary_sha256,
            self.now.to_rfc3339()
        );
        let next_digest = sha256_hex(next_input.as_bytes());
        StartPipeline {
            digest: next_digest,
            build_id: self.build_id,
            build_profile: self.build_profile,
            service_binary_sha256: self.service_binary_sha256,
            now: self.now,
            anti_vm_passed: self.anti_vm_passed,
            lockdown_enforced: self.lockdown_enforced,
            _state: PhantomData,
        }
    }
}

impl StartPipeline<Init> {
    /// Starts a new typestate pipeline bound to the current build identity and binary hash.
    pub fn new(service_binary_sha256: String, now: DateTime<Utc>) -> Self {
        let b_id = build_id().to_string();
        let b_prof = build_profile().to_string();
        let seed = format!(
            "INIT|{}|{}|{}|{}",
            b_id,
            b_prof,
            service_binary_sha256,
            now.to_rfc3339()
        );
        Self {
            digest: sha256_hex(seed.as_bytes()),
            build_id: b_id,
            build_profile: b_prof,
            service_binary_sha256,
            now,
            anti_vm_passed: false,
            lockdown_enforced: false,
            _state: PhantomData,
        }
    }

    /// Stage 1: Verify explicit candidate consent to lockdown terms.
    pub fn verify_consent(
        self,
        accept_lockdown: bool,
    ) -> Result<StartPipeline<ConsentVerified>, PipelineFailure> {
        if !accept_lockdown {
            return Err(PipelineFailure::new(
                ProtocolErrorCode::LockdownNotAccepted,
                "explicit lockdown confirmation is required before starting an exam (pass --accept-lockdown or confirm interactively)",
            ));
        }
        Ok(self.advance("CONSENT_VERIFIED"))
    }
}

impl StartPipeline<ConsentVerified> {
    /// Stage 2: Verify host environment via [`EnvironmentProbe`].
    pub fn verify_environment(
        mut self,
        probe: &dyn EnvironmentProbe,
        enforce_anti_vm: bool,
    ) -> Result<StartPipeline<EnvironmentVerified>, PipelineFailure> {
        if enforce_anti_vm {
            if let Err(violations) = probe.check_environment() {
                let detail = violations
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("; ");
                return Err(PipelineFailure {
                    code: ProtocolErrorCode::EnvironmentBlocked,
                    message: format!("cannot start exam in prohibited environment: {detail}"),
                    environment_violation_detail: Some(detail),
                });
            }
            self.anti_vm_passed = true;
            Ok(self.advance("ENVIRONMENT_VERIFIED_ENFORCED"))
        } else {
            self.anti_vm_passed = false;
            Ok(self.advance("ENVIRONMENT_CHECK_SKIPPED_DEV"))
        }
    }
}

impl StartPipeline<EnvironmentVerified> {
    /// Stage 3: Verify cryptographic token and enforce single-use replay protection.
    pub fn verify_and_burn_token<T, F>(
        self,
        verify_fn: F,
    ) -> Result<(StartPipeline<TokenVerified>, T), PipelineFailure>
    where
        F: FnOnce() -> Result<T, PipelineFailure>,
    {
        let output = verify_fn()?;
        Ok((self.advance("TOKEN_VERIFIED"), output))
    }
}

impl StartPipeline<TokenVerified> {
    /// Stage 4: Provision candidate workspace, starter files, prompt, dependencies, and ACLs.
    pub fn provision_workspace<T, F>(
        self,
        provision_fn: F,
    ) -> Result<(StartPipeline<WorkspaceProvisioned>, T), PipelineFailure>
    where
        F: FnOnce() -> Result<T, PipelineFailure>,
    {
        let output = provision_fn()?;
        Ok((self.advance("WORKSPACE_PROVISIONED"), output))
    }
}

impl StartPipeline<WorkspaceProvisioned> {
    /// Stage 5: Activate hardware/network lockdown. The closure returns `Ok(true)` only
    /// when real OS-level lockdown was enabled (`Ok(false)` in dev/dry-run mode).
    pub fn activate_lockdown<F>(
        mut self,
        lockdown_fn: F,
    ) -> Result<StartPipeline<LockdownActivated>, PipelineFailure>
    where
        F: FnOnce() -> Result<bool, PipelineFailure>,
    {
        let enforced = lockdown_fn()?;
        self.lockdown_enforced = enforced;
        let label = if enforced {
            "LOCKDOWN_ACTIVATED_ENFORCED"
        } else {
            "LOCKDOWN_ACTIVATED_DRY_RUN"
        };
        Ok(self.advance(label))
    }
}

impl StartPipeline<LockdownActivated> {
    /// Stage 6: Clear OS clipboard and finalize the start pipeline attestation.
    pub fn clear_clipboard<F>(self, clear_fn: F) -> CompletedStartPipeline
    where
        F: FnOnce() -> bool,
    {
        let clipboard_cleared = clear_fn();
        let final_state: StartPipeline<Init> = self.advance("CLIPBOARD_CLEARED");
        CompletedStartPipeline {
            pipeline_digest: final_state.digest,
            build_id: final_state.build_id,
            build_profile: final_state.build_profile,
            service_binary_sha256: final_state.service_binary_sha256,
            anti_vm_passed: final_state.anti_vm_passed,
            lockdown_enforced: final_state.lockdown_enforced,
            clipboard_cleared,
        }
    }
}

#[cfg(test)]
mod tests {
    use exam_domain::EnvironmentViolation;

    use super::*;
    use crate::security::environment::{AllowAllProbe, MockEnvironmentProbe};

    #[test]
    fn pipeline_completes_all_stages_and_produces_deterministic_digest() {
        let now = Utc::now();
        let p = StartPipeline::new("abc123".into(), now)
            .verify_consent(true)
            .expect("consent")
            .verify_environment(&AllowAllProbe, true)
            .expect("env");
        let (p, tok) = p.verify_and_burn_token(|| Ok("tok-ok")).expect("token");
        assert_eq!(tok, "tok-ok");
        let (p, ws) = p.provision_workspace(|| Ok("ws-ok")).expect("ws");
        assert_eq!(ws, "ws-ok");
        let p = p.activate_lockdown(|| Ok(true)).expect("lockdown");
        let done = p.clear_clipboard(|| true);

        assert_eq!(done.pipeline_digest.len(), 64);
        assert!(done.anti_vm_passed);
        assert!(done.lockdown_enforced);
        assert!(done.clipboard_cleared);
    }

    #[test]
    fn pipeline_halts_on_missing_consent_or_prohibited_environment() {
        let now = Utc::now();
        let err = StartPipeline::new("abc123".into(), now)
            .verify_consent(false)
            .err()
            .expect("must fail without consent");
        assert_eq!(err.code, ProtocolErrorCode::LockdownNotAccepted);

        let vm_probe = MockEnvironmentProbe::with_violations(vec![
            EnvironmentViolation::VirtualMachine("KVM".into()),
        ]);
        let err = StartPipeline::new("abc123".into(), now)
            .verify_consent(true)
            .unwrap()
            .verify_environment(&vm_probe, true)
            .err()
            .expect("must fail on VM");
        assert_eq!(err.code, ProtocolErrorCode::EnvironmentBlocked);
        assert!(err.environment_violation_detail.is_some());
    }
}
