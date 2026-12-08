//! Authoritative exam session coordinator, offline server adapter, signed-token
//! verification (`EXAM1.*` HMAC & `EXAM2.*` Ed25519), X25519 hybrid v2 encryption,
//! monotonic anti-clock-tampering timer, Anti-VM/RDP enforcement, hardware/network
//! lockdown orchestration, offline workspace check, in-app result history, and
//! startup recovery.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use chrono::{DateTime, Utc};
use exam_domain::{
    format_receipt_code, AuditEventKind, DomainError, EnvironmentViolation, ExamAvailability,
    ExamConfig, ExamDependency, ExamLanguage, ExamSession, ExamToken, ScheduledExam, SessionState,
    SignedResultEnvelope, SignedTokenPayload,
};
use exam_protocol::{
    ExamAvailabilityDto, ExamPublicInfo, ExamResultDto, FileCheckDto, ProtocolError,
    ProtocolErrorCode, Request, RequestEnvelope, Response, ResponseEnvelope, ScheduledExamDto,
    SessionSnapshot, SessionStatusDto, WorkspaceCheckDto,
};
use thiserror::Error;
use tokio::sync::{watch, Mutex};
use tracing::{error, info, warn};
use uuid::Uuid;

use crate::platform::{
    apply_workspace_acl, clear_clipboard, current_machine_info, DryRunLockdownProvider,
    LockdownProvider,
};
use crate::security::{
    build_id, build_profile, compute_self_binary_sha256, decode_key_base64, encode_key_base64,
    encrypt_bundle, encrypt_bundle_x25519, ensure_path_within, generate_key, hash_token,
    is_ed25519_token, is_signed_token, sha256_hex, sync_server_time, verify_signed_result,
    verify_signed_token, verify_signed_token_ed25519, AllowAllProbe, CryptoError, EnvironmentProbe,
    GpuAnomalyTracker, GpuMonitorAction, GpuProbe, NoopGpuProbe, PipelineFailure, StartPipeline,
    TokenError, AES256_KEY_LEN, DEFAULT_DEMO_SIGNING_KEY, DEFAULT_GPU_SUSTAINED_LIMIT_SECS,
    X25519_KEY_LEN,
};
use crate::storage::{
    atomic_write_bytes, create_workspace_bundle, freeze_workspace_readonly, AuditLog,
    ConsumedTokenRecord, ConsumedTokensFile, PersistedSession, SessionAttestation, StateStore,
    StorageError,
};

/// Maximum tolerated drift (in seconds) between wall-clock elapsed time and monotonic
/// elapsed time before recording `AuditEventKind::ClockTamperingDetected`.
const CLOCK_DRIFT_THRESHOLD_SECS: i64 = 30;

/// Maximum permitted size of a single workspace file inspected during `Request::Check` (16 MiB).
const MAX_CHECK_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum permitted size of an imported `.examresult` JSON file (256 KiB).
const MAX_RESULT_FILE_BYTES: u64 = 256 * 1024;

/// Errors produced internally by the coordinator or server client.
#[derive(Debug, Error)]
pub enum CoordinatorError {
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),

    #[error("crypto/security error: {0}")]
    Crypto(#[from] CryptoError),

    #[error("domain error: {0}")]
    Domain(#[from] DomainError),

    #[error("token error: {0}")]
    Token(#[from] TokenError),

    #[error("token rejected by exam server: {0}")]
    TokenRejected(String),

    #[error("exam server unreachable: {0}")]
    ServerUnreachable(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Starter files and configuration provisioned by an [`ExamServerClient`] upon token validation.
#[derive(Debug, Clone)]
pub struct ProvisionedExam {
    pub config: ExamConfig,
    pub description: Option<String>,
    pub instructions: Option<String>,
    pub starter_files: Vec<(String, Vec<u8>)>,
}

/// Abstraction over the central exam server (or local offline demo server) responsible
/// for validating plain tokens and provisioning exam configurations and starter files.
pub trait ExamServerClient: Send + Sync {
    fn validate_and_provision(
        &self,
        token: &ExamToken,
        candidate_id: &str,
        workspace_root: &Path,
    ) -> Result<ProvisionedExam, CoordinatorError>;
}

/// Built-in offline/demo implementation of [`ExamServerClient`].
///
/// Validates token format (rejecting tokens prefixed with `INVALID-`) and provisions
/// a language-agnostic exam workspace (defaulting to Python `solution.py` + `QUESTIONS.md`).
#[derive(Debug, Clone)]
pub struct LocalOfflineServer {
    pub exam_id: String,
    pub title: String,
    pub language: ExamLanguage,
    pub source_filename: String,
    pub prompt_filename: String,
    pub default_duration_secs: u64,
    pub allow_recovery: bool,
}

impl Default for LocalOfflineServer {
    fn default() -> Self {
        Self {
            exam_id: "PY101-OFFLINE-2026".to_string(),
            title: "Offline Practical Programming Exam (Python)".to_string(),
            language: ExamLanguage::Python,
            source_filename: "solution.py".to_string(),
            prompt_filename: "QUESTIONS.md".to_string(),
            default_duration_secs: 3600,
            allow_recovery: true,
        }
    }
}

impl LocalOfflineServer {
    /// Creates a customized local offline server (useful for tests and demo setups).
    pub fn new(default_duration_secs: u64, allow_recovery: bool) -> Self {
        Self {
            default_duration_secs,
            allow_recovery,
            ..Self::default()
        }
    }
}

impl ExamServerClient for LocalOfflineServer {
    fn validate_and_provision(
        &self,
        token: &ExamToken,
        candidate_id: &str,
        workspace_root: &Path,
    ) -> Result<ProvisionedExam, CoordinatorError> {
        let raw = token.as_str();
        if raw.starts_with("INVALID-") {
            return Err(CoordinatorError::TokenRejected(
                "token is not recognized by the exam server".to_string(),
            ));
        }

        let starter_source = starter_source_for_language(
            &self.language,
            &self.title,
            &self.exam_id,
            candidate_id,
        );
        let prompt_md = default_prompt_markdown(
            &self.title,
            &self.exam_id,
            &self.language,
            &self.source_filename,
            self.default_duration_secs,
        );

        let packaging_order = vec![self.source_filename.clone(), self.prompt_filename.clone()];
        let allowed_files = packaging_order.clone();

        let config = ExamConfig {
            exam_id: self.exam_id.clone(),
            title: self.title.clone(),
            language: self.language.clone(),
            source_filename: self.source_filename.clone(),
            prompt_filename: self.prompt_filename.clone(),
            duration_secs: self.default_duration_secs,
            allowed_files,
            dependencies: Vec::new(),
            packaging_order,
            workspace_root: workspace_root.to_string_lossy().into_owned(),
            scheduled_start: None,
            scheduled_end: None,
            allow_recovery: self.allow_recovery,
            enforce_lockdown: true,
            enforce_anti_vm: true,
        };

        Ok(ProvisionedExam {
            config,
            description: Some(format!(
                "Closed-book offline {} exam managed by exam-service.",
                self.language
            )),
            instructions: Some(format!(
                "Implement your solution in {} inside the provisioned workspace directory. Use `exam-cli submit` when finished.",
                self.source_filename
            )),
            starter_files: vec![
                (self.source_filename.clone(), starter_source.into_bytes()),
                (self.prompt_filename.clone(), prompt_md.into_bytes()),
            ],
        })
    }
}

/// Configuration options passed to [`SessionCoordinator::with_options`].
#[derive(Debug, Clone)]
pub struct CoordinatorOptions {
    pub workspace_root: Option<PathBuf>,
    pub server_url: Option<String>,
    pub bundle_key_base64: Option<String>,
    pub bundle_public_key_base64: Option<String>,
    pub token_signing_key_base64: Option<String>,
    pub token_verifying_key_base64: Option<String>,
    pub offline_demo_mode: bool,
    pub enforce_lockdown: bool,
    pub enforce_anti_vm: bool,
    pub auto_open_source_file: bool,
    pub clear_clipboard_on_start: bool,
    pub block_clipboard_during_exam: bool,
    pub gpu_sustained_limit_secs: u64,
    pub scheduled_exams: Vec<ScheduledExam>,
}

impl Default for CoordinatorOptions {
    fn default() -> Self {
        Self {
            workspace_root: None,
            server_url: None,
            bundle_key_base64: None,
            bundle_public_key_base64: None,
            token_signing_key_base64: None,
            token_verifying_key_base64: None,
            offline_demo_mode: true,
            enforce_lockdown: false,
            enforce_anti_vm: false,
            auto_open_source_file: false,
            clear_clipboard_on_start: false,
            block_clipboard_during_exam: false,
            gpu_sustained_limit_secs: DEFAULT_GPU_SUSTAINED_LIMIT_SECS,
            scheduled_exams: Vec::new(),
        }
    }
}

struct CoordinatorInner {
    store: StateStore,
    audit: AuditLog,
    bundle_key: [u8; AES256_KEY_LEN],
    bundle_public_key: Option<[u8; X25519_KEY_LEN]>,
    signing_key: Vec<u8>,
    token_verifying_key: Option<[u8; 32]>,
    current: Option<PersistedSession>,
    started_instant: Option<Instant>,
    started_utc: Option<DateTime<Utc>>,
    clock_tamper_logged: bool,
    consumed_tokens: ConsumedTokensFile,
    server: Arc<dyn ExamServerClient>,
    env_probe: Arc<dyn EnvironmentProbe>,
    lockdown: Arc<dyn LockdownProvider>,
    gpu_probe: Arc<dyn GpuProbe>,
    gpu_tracker: GpuAnomalyTracker,
    last_gpu_sample: Option<Instant>,
    enforce_lockdown: bool,
    enforce_anti_vm: bool,
    offline_demo_mode: bool,
    auto_open_source_file: bool,
    clear_clipboard_on_start: bool,
    block_clipboard_during_exam: bool,
    last_clipboard_clear: Option<Instant>,
    clipboard_blocked_logged: bool,
    scheduled_exams: Vec<ScheduledExam>,
    server_url: Option<String>,
    service_binary_sha256: String,
}

/// Thread-safe coordinator owning exam session state, monotonic timer, persistence,
/// audit logging, signed token verification, Anti-VM/RDP enforcement, lockdown controls,
/// offline workspace check, in-app result history, and bundle encryption.
pub struct SessionCoordinator {
    inner: Mutex<CoordinatorInner>,
    started_at: Instant,
}

impl SessionCoordinator {
    /// Initializes a coordinator with test/offline defaults (permissive probe, dry-run lockdown).
    pub fn new(
        data_dir: impl Into<PathBuf>,
        bundle_key_base64: Option<&str>,
        server: Arc<dyn ExamServerClient>,
    ) -> Result<Self, CoordinatorError> {
        let options = CoordinatorOptions {
            bundle_key_base64: bundle_key_base64.map(ToOwned::to_owned),
            ..CoordinatorOptions::default()
        };
        Self::with_options(
            data_dir,
            options,
            server,
            Arc::new(AllowAllProbe),
            Arc::new(DryRunLockdownProvider::new()),
        )
    }

    /// Initializes the coordinator with full security options, environment probe, and lockdown provider
    /// (uses `NoopGpuProbe`).
    pub fn with_options(
        data_dir: impl Into<PathBuf>,
        options: CoordinatorOptions,
        server: Arc<dyn ExamServerClient>,
        env_probe: Arc<dyn EnvironmentProbe>,
        lockdown: Arc<dyn LockdownProvider>,
    ) -> Result<Self, CoordinatorError> {
        Self::with_all_providers(
            data_dir,
            options,
            server,
            env_probe,
            lockdown,
            Arc::new(NoopGpuProbe),
        )
    }

    /// Initializes the coordinator with all platform providers (including [`GpuProbe`]).
    pub fn with_all_providers(
        data_dir: impl Into<PathBuf>,
        options: CoordinatorOptions,
        server: Arc<dyn ExamServerClient>,
        env_probe: Arc<dyn EnvironmentProbe>,
        lockdown: Arc<dyn LockdownProvider>,
        gpu_probe: Arc<dyn GpuProbe>,
    ) -> Result<Self, CoordinatorError> {
        let store = StateStore::with_workspace_root(data_dir, options.workspace_root)?;
        let mut audit = AuditLog::open(store.audit_log_path())?;
        let bundle_key = resolve_bundle_key(&store, options.bundle_key_base64.as_deref())?;
        let bundle_public_key = match options.bundle_public_key_base64.as_deref() {
            Some(encoded) => Some(decode_key_base64(encoded)?),
            None => None,
        };
        let signing_key = resolve_signing_key(
            options.token_signing_key_base64.as_deref(),
            options.offline_demo_mode,
        )?;
        let token_verifying_key = match options.token_verifying_key_base64.as_deref() {
            Some(encoded) => Some(decode_key_base64(encoded)?),
            None => None,
        };
        let consumed_tokens = store.load_consumed_tokens()?;
        let mut current = store.load_current_session()?;

        let scheduled_exams = if options.scheduled_exams.is_empty() && options.offline_demo_mode {
            default_demo_scheduled_exams(Utc::now())
        } else {
            options.scheduled_exams
        };

        // Startup recovery: detect sessions left Running/Pending across an unexpected shutdown.
        if let Some(record) = current.as_mut() {
            let now = Utc::now();
            if matches!(
                record.session.state,
                SessionState::Running | SessionState::Pending
            ) {
                let session_id = record.session.id;
                warn!(
                    %session_id,
                    previous_state = %record.session.state,
                    allow_recovery = record.session.allow_recovery,
                    "Detected active session across service restart; running startup recovery"
                );
                let _ = record
                    .session
                    .mark_interrupted("service restarted while session was active", now);
                audit.append(
                    now,
                    Some(session_id),
                    AuditEventKind::SessionInterrupted,
                    Some("service restarted while session was active".to_string()),
                )?;

                if !record.session.allow_recovery || record.session.is_expired(now) {
                    let reason = if !record.session.allow_recovery {
                        "service terminated unexpectedly; recovery is disallowed by exam policy"
                    } else {
                        "session deadline elapsed during service outage"
                    };
                    let _ = record.session.invalidate(reason, now);
                    audit.append(
                        now,
                        Some(session_id),
                        AuditEventKind::SessionInvalidated,
                        Some(reason.to_string()),
                    )?;

                    if record.session.is_lockdown_active() {
                        if let Err(err) = lockdown.disable_lockdown(store.state_dir()) {
                            warn!(error = %err, "Failed to disable leftover lockdown on startup recovery");
                        }
                        record.session.set_lockdown_active(false, now);
                        audit.append(
                            now,
                            Some(session_id),
                            AuditEventKind::LockdownDisabled,
                            Some("lockdown released after invalidation on restart".to_string()),
                        )?;
                    }
                }

                store.save_current_session(record)?;
            }
        }

        let service_binary_sha256 =
            compute_self_binary_sha256().unwrap_or_else(|_| "unavailable".to_string());

        let host = current_machine_info();
        info!(
            hostname = %host.hostname,
            os = %host.os,
            arch = %host.arch,
            build_id = build_id(),
            build_profile = build_profile(),
            binary_sha256 = %service_binary_sha256,
            data_dir = %store.data_dir().display(),
            workspaces_dir = %store.workspaces_dir().display(),
            enforce_lockdown = options.enforce_lockdown,
            enforce_anti_vm = options.enforce_anti_vm,
            asymmetric_tokens = token_verifying_key.is_some(),
            asymmetric_bundles = bundle_public_key.is_some(),
            "SessionCoordinator initialized"
        );

        Ok(Self {
            inner: Mutex::new(CoordinatorInner {
                store,
                audit,
                bundle_key,
                bundle_public_key,
                signing_key,
                token_verifying_key,
                current,
                started_instant: None,
                started_utc: None,
                clock_tamper_logged: false,
                consumed_tokens,
                server,
                env_probe,
                lockdown,
                gpu_probe,
                gpu_tracker: GpuAnomalyTracker::new(options.gpu_sustained_limit_secs),
                last_gpu_sample: None,
                enforce_lockdown: options.enforce_lockdown,
                enforce_anti_vm: options.enforce_anti_vm,
                offline_demo_mode: options.offline_demo_mode,
                auto_open_source_file: options.auto_open_source_file,
                clear_clipboard_on_start: options.clear_clipboard_on_start,
                block_clipboard_during_exam: options.block_clipboard_during_exam,
                last_clipboard_clear: None,
                clipboard_blocked_logged: false,
                scheduled_exams,
                server_url: options.server_url,
                service_binary_sha256,
            }),
            started_at: Instant::now(),
        })
    }

    /// Returns a copy of the v1 symmetric AES-256 bundle encryption key.
    pub async fn bundle_key(&self) -> [u8; AES256_KEY_LEN] {
        self.inner.lock().await.bundle_key
    }

    /// Returns the filesystem path to the hash-chained audit log.
    pub async fn audit_log_path(&self) -> PathBuf {
        self.inner.lock().await.store.audit_log_path().to_path_buf()
    }

    /// Returns the current persisted session record, if any.
    pub async fn current_session(&self) -> Option<PersistedSession> {
        self.inner.lock().await.current.clone()
    }

    /// Spawns the independent background timer loop that monitors monotonic session
    /// expiration, wall-clock tampering drift, and runtime environment integrity.
    pub fn spawn_expiration_monitor(
        self: &Arc<Self>,
        tick_interval: Duration,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        let coordinator = Arc::clone(self);
        let tick = tick_interval.max(Duration::from_millis(50));

        tokio::spawn(async move {
            let mut interval = tokio::time::interval(tick);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        if let Err(err) = coordinator.check_clock_tampering().await {
                            error!(error = %err, "Error during clock tampering check");
                        }
                        if let Err(err) = coordinator.check_and_finalize_expired().await {
                            error!(error = %err, "Error during background expiration check");
                        }
                        if let Err(err) = coordinator.check_runtime_environment().await {
                            error!(error = %err, "Error during background environment check");
                        }
                        if let Err(err) = coordinator.check_gpu_anomaly().await {
                            error!(error = %err, "Error during background GPU anomaly check");
                        }
                        if let Err(err) = coordinator.check_continuous_clipboard_block().await {
                            error!(error = %err, "Error during continuous clipboard blocking");
                        }
                    }
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            info!("Background expiration monitor shutting down");
                            break;
                        }
                    }
                }
            }
        })
    }

    /// Compares wall-clock elapsed time against monotonic elapsed time for an active
    /// `Running` session; if drift exceeds `30` seconds, logs `ClockTamperingDetected`.
    pub async fn check_clock_tampering(&self) -> Result<bool, CoordinatorError> {
        let mut guard = self.inner.lock().await;
        if guard.clock_tamper_logged {
            return Ok(false);
        }
        let Some(started_instant) = guard.started_instant else {
            return Ok(false);
        };
        let Some(started_utc) = guard.started_utc else {
            return Ok(false);
        };
        let Some(session_id) = guard
            .current
            .as_ref()
            .filter(|r| r.session.state == SessionState::Running)
            .map(|r| r.session.id)
        else {
            return Ok(false);
        };

        let now = Utc::now();
        let wall_elapsed = (now - started_utc).num_seconds();
        let mono_elapsed = started_instant.elapsed().as_secs() as i64;
        let drift = (wall_elapsed - mono_elapsed).abs();

        if drift > CLOCK_DRIFT_THRESHOLD_SECS {
            guard.clock_tamper_logged = true;
            let detail = format!(
                "wall_elapsed={wall_elapsed}s monotonic_elapsed={mono_elapsed}s drift={drift}s"
            );
            warn!(%session_id, %detail, "OS clock tampering detected");
            if let Some(rec) = guard.current.as_mut() {
                rec.session.record_event(
                    AuditEventKind::ClockTamperingDetected,
                    Some(detail.clone()),
                    now,
                );
                if let Some(att) = rec.attestation.as_mut() {
                    att.clock_tampering_detected = true;
                }
            }
            guard.audit.append(
                now,
                Some(session_id),
                AuditEventKind::ClockTamperingDetected,
                Some(detail),
            )?;
            return Ok(true);
        }

        Ok(false)
    }

    /// Checks whether the active `Running` session has expired (using monotonic elapsed time
    /// when available); if so, marks it `Expired`, freezes the workspace read-only, bundles
    /// and encrypts the workspace, writes a delivery receipt, disables lockdown, and finalizes.
    pub async fn check_and_finalize_expired(&self) -> Result<bool, CoordinatorError> {
        let mut guard = self.inner.lock().await;
        let now = Utc::now();
        let should_expire = is_current_running_expired(&guard, now);

        if !should_expire {
            return Ok(false);
        }

        let session_id = guard.current.as_ref().unwrap().session.id;
        info!(%session_id, "Active session expired; auto-finalizing workspace bundle");
        finalize_expired_locked(&mut guard, now)?;
        Ok(true)
    }

    /// Periodically verifies that no prohibited remote-control tool or RDP session was
    /// opened mid-exam. If a violation is detected while `Running`, invalidates the session
    /// immediately and releases lockdown.
    pub async fn check_runtime_environment(&self) -> Result<bool, CoordinatorError> {
        let mut guard = self.inner.lock().await;
        if !guard.enforce_anti_vm {
            return Ok(false);
        }
        let is_running = guard
            .current
            .as_ref()
            .is_some_and(|r| r.session.state == SessionState::Running);
        if !is_running {
            return Ok(false);
        }

        if let Err(violations) = guard.env_probe.check_environment() {
            let now = Utc::now();
            let detail = violations
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ");
            let has_local_ai = violations
                .iter()
                .any(|v| matches!(v, EnvironmentViolation::LocalAi(_)));
            let session_id = guard.current.as_ref().unwrap().session.id;
            warn!(%session_id, %detail, has_local_ai, "Prohibited runtime environment detected mid-exam; invalidating session");

            guard.audit.append(
                now,
                Some(session_id),
                AuditEventKind::EnvironmentViolationDetected,
                Some(detail.clone()),
            )?;
            if has_local_ai {
                guard.audit.append(
                    now,
                    Some(session_id),
                    AuditEventKind::LocalAiDetected,
                    Some(detail.clone()),
                )?;
            }

            let reason = format!("prohibited environment detected during exam: {detail}");
            {
                let rec = guard.current.as_mut().unwrap();
                let _ = rec.session.invalidate(reason.clone(), now);
                if let Some(att) = rec.attestation.as_mut() {
                    att.environment_violations_detected = true;
                    if has_local_ai {
                        att.local_ai_detected = true;
                    }
                }
            }
            guard.started_instant = None;
            guard.started_utc = None;

            guard.audit.append(
                now,
                Some(session_id),
                AuditEventKind::SessionInvalidated,
                Some(reason),
            )?;

            disable_lockdown_if_active(
                &mut guard,
                now,
                "lockdown released after environment violation",
            )?;
            let rec_clone = guard.current.as_ref().unwrap().clone();
            guard.store.save_current_session(&rec_clone)?;
            return Ok(true);
        }

        Ok(false)
    }

    /// Periodically clears the OS clipboard (~every 1s) while an exam is `Running` with
    /// real OS lockdown enforced and `block_clipboard_during_exam == true`.
    pub async fn check_continuous_clipboard_block(&self) -> Result<bool, CoordinatorError> {
        let mut guard = self.inner.lock().await;
        if !guard.block_clipboard_during_exam
            || !guard.enforce_lockdown
            || !guard.lockdown.is_enforced()
        {
            return Ok(false);
        }
        let Some(session_id) = guard
            .current
            .as_ref()
            .filter(|r| r.session.state == SessionState::Running)
            .map(|r| r.session.id)
        else {
            return Ok(false);
        };

        let due = guard
            .last_clipboard_clear
            .is_none_or(|last| last.elapsed() >= Duration::from_secs(1));
        if !due {
            return Ok(false);
        }

        let _ = clear_clipboard();
        guard.last_clipboard_clear = Some(Instant::now());

        if !guard.clipboard_blocked_logged {
            guard.clipboard_blocked_logged = true;
            let now = Utc::now();
            if let Some(rec) = guard.current.as_mut() {
                rec.session.record_event(
                    AuditEventKind::ClipboardBlocked,
                    Some("continuous clipboard blocking active during exam".to_string()),
                    now,
                );
            }
            guard.audit.append(
                now,
                Some(session_id),
                AuditEventKind::ClipboardBlocked,
                Some("continuous clipboard blocking active during exam".to_string()),
            )?;
        }

        Ok(true)
    }

    /// Samples GPU telemetry via [`GpuProbe`] and evaluates sustained high-GPU + high-VRAM
    /// usage via [`GpuAnomalyTracker`]: warns at 50% and terminates the exam at 100%.
    pub async fn check_gpu_anomaly(&self) -> Result<GpuMonitorAction, CoordinatorError> {
        let mut guard = self.inner.lock().await;
        let Some(session_id) = guard
            .current
            .as_ref()
            .filter(|r| r.session.state == SessionState::Running)
            .map(|r| r.session.id)
        else {
            return Ok(GpuMonitorAction::None);
        };

        let Some(sample) = guard.gpu_probe.sample() else {
            return Ok(GpuMonitorAction::None);
        };

        let now_instant = Instant::now();
        let elapsed_secs = guard
            .last_gpu_sample
            .map(|prev| now_instant.saturating_duration_since(prev).as_secs().max(1))
            .unwrap_or(1);
        guard.last_gpu_sample = Some(now_instant);

        let action = guard.gpu_tracker.record_sample(&sample, elapsed_secs);
        let now = Utc::now();

        match &action {
            GpuMonitorAction::None => {}
            GpuMonitorAction::Warning(detail) => {
                warn!(%session_id, %detail, "Sustained GPU+VRAM anomaly warning (50% threshold)");
                if let Some(rec) = guard.current.as_mut() {
                    rec.session.record_event(
                        AuditEventKind::GpuAnomalyWarning,
                        Some(detail.clone()),
                        now,
                    );
                }
                guard.audit.append(
                    now,
                    Some(session_id),
                    AuditEventKind::GpuAnomalyWarning,
                    Some(detail.clone()),
                )?;
            }
            GpuMonitorAction::Terminate(detail) => {
                warn!(%session_id, %detail, "Sustained GPU+VRAM anomaly exceeded limit; invalidating session");
                guard.audit.append(
                    now,
                    Some(session_id),
                    AuditEventKind::GpuAnomalyDetected,
                    Some(detail.clone()),
                )?;

                let reason = format!(
                    "sustained anomalous GPU/VRAM compute detected during exam: {detail}"
                );
                {
                    let rec = guard.current.as_mut().unwrap();
                    let _ = rec.session.invalidate(reason.clone(), now);
                    if let Some(att) = rec.attestation.as_mut() {
                        att.gpu_anomaly_detected = true;
                        att.environment_violations_detected = true;
                    }
                }
                guard.started_instant = None;
                guard.started_utc = None;

                guard.audit.append(
                    now,
                    Some(session_id),
                    AuditEventKind::SessionInvalidated,
                    Some(reason),
                )?;
                disable_lockdown_if_active(
                    &mut guard,
                    now,
                    "lockdown released after GPU anomaly invalidation",
                )?;
                let rec_clone = guard.current.as_ref().unwrap().clone();
                guard.store.save_current_session(&rec_clone)?;
            }
        }

        Ok(action)
    }

    /// Validates and processes a single IPC [`RequestEnvelope`], always returning a
    /// matching [`ResponseEnvelope`].
    pub async fn handle_request(&self, envelope: RequestEnvelope) -> ResponseEnvelope {
        let request_id = envelope.request_id;

        if let Err(err) = envelope.validate() {
            let code = match err {
                ProtocolError::IncompatibleVersion { .. } => ProtocolErrorCode::VersionMismatch,
                ProtocolError::InvalidToken(_) => ProtocolErrorCode::InvalidToken,
                ProtocolError::InvalidCandidateId(_)
                | ProtocolError::MessageTooLarge { .. }
                | ProtocolError::InvalidFrame(_)
                | ProtocolError::Serialization(_)
                | ProtocolError::Io(_) => ProtocolErrorCode::InvalidRequest,
            };
            return ResponseEnvelope::error(request_id, code, err.to_string());
        }

        match envelope.payload {
            Request::ListExams => self.handle_list_exams(request_id).await,
            Request::Ping => ResponseEnvelope::new(
                request_id,
                Response::Pong {
                    service_version: env!("CARGO_PKG_VERSION").to_string(),
                    uptime_secs: self.started_at.elapsed().as_secs(),
                },
            ),
            Request::Start {
                token,
                candidate_id,
                accept_lockdown,
            } => {
                self.handle_start(request_id, token, candidate_id, accept_lockdown)
                    .await
            }
            Request::Status => self.handle_status(request_id).await,
            Request::Info => self.handle_info(request_id).await,
            Request::Check => self.handle_check(request_id).await,
            Request::GetResults {
                exam_id,
                receipt_code,
                import_path,
            } => {
                self.handle_get_results(request_id, exam_id, receipt_code, import_path)
                    .await
            }
            Request::Recover => self.handle_recover(request_id).await,
            Request::Submit => self.handle_submit(request_id).await,
        }
    }

    async fn handle_list_exams(&self, request_id: Uuid) -> ResponseEnvelope {
        let guard = self.inner.lock().await;
        let now = Utc::now();
        let dtos = guard
            .scheduled_exams
            .iter()
            .map(|exam| ScheduledExamDto {
                exam_id: exam.exam_id.clone(),
                title: exam.title.clone(),
                language: exam.language.to_string(),
                source_filename: exam.source_filename.clone(),
                prompt_filename: exam.prompt_filename.clone(),
                scheduled_start: exam.scheduled_start,
                scheduled_end: exam.scheduled_end,
                duration_secs: exam.duration_secs,
                availability: map_availability(exam.availability_at(now)),
            })
            .collect();
        ResponseEnvelope::new(request_id, Response::Exams(dtos))
    }

    async fn handle_start(
        &self,
        request_id: Uuid,
        raw_token: String,
        candidate_id: Option<String>,
        accept_lockdown: bool,
    ) -> ResponseEnvelope {
        // Pre-start authoritative server clock sync (if `server_url` is configured) BEFORE
        // acquiring the coordinator lock, validating token windows, or enabling lockdown.
        let configured_server_url = {
            let guard = self.inner.lock().await;
            guard.server_url.clone()
        };

        let (now, initial_clock_drift_detail) = if let Some(ref url) = configured_server_url {
            match sync_server_time(url).await {
                Ok(server_utc) => {
                    let local_utc = Utc::now();
                    let offset_secs = (server_utc - local_utc).num_seconds();
                    let drift_detail = if offset_secs.abs() > CLOCK_DRIFT_THRESHOLD_SECS {
                        Some(format!(
                            "pre-start server clock drift detected: server={} local={} offset={}s",
                            server_utc.to_rfc3339(),
                            local_utc.to_rfc3339(),
                            offset_secs
                        ))
                    } else {
                        None
                    };
                    (server_utc, drift_detail)
                }
                Err(err) => {
                    return ResponseEnvelope::error(
                        request_id,
                        ProtocolErrorCode::ServerUnreachable,
                        format!("authoritative server clock sync failed before start: {err}"),
                    );
                }
            }
        } else {
            (Utc::now(), None)
        };

        let mut guard = self.inner.lock().await;

        if let Some(ref detail) = initial_clock_drift_detail {
            warn!(%detail, "Pre-start OS clock drift exceeds threshold");
            let _ = guard.audit.append(
                now,
                None,
                AuditEventKind::ClockTamperingDetected,
                Some(detail.clone()),
            );
        }

        // Compile-time enforced sequential typestate startup pipeline:
        // Init -> ConsentVerified -> EnvironmentVerified -> TokenVerified
        // -> WorkspaceProvisioned -> LockdownActivated -> CompletedStartPipeline
        let pipeline = match StartPipeline::new(guard.service_binary_sha256.clone(), now)
            .verify_consent(accept_lockdown)
        {
            Ok(p) => p,
            Err(fail) => return ResponseEnvelope::error(request_id, fail.code, fail.message),
        };

        let pipeline = match pipeline.verify_environment(guard.env_probe.as_ref(), guard.enforce_anti_vm)
        {
            Ok(p) => p,
            Err(fail) => {
                if let Some(detail) = fail.environment_violation_detail {
                    let _ = guard.audit.append(
                        now,
                        None,
                        AuditEventKind::EnvironmentViolationDetected,
                        Some(detail),
                    );
                }
                return ResponseEnvelope::error(request_id, fail.code, fail.message);
            }
        };

        if is_current_running_expired(&guard, now) {
            if let Err(err) = finalize_expired_locked(&mut guard, now) {
                error!(error = %err, "Failed to finalize expired session before start");
            }
        }

        if let Some(existing) = &guard.current {
            if !existing.session.state.is_terminal() {
                return ResponseEnvelope::error(
                    request_id,
                    ProtocolErrorCode::SessionAlreadyActive,
                    format!(
                        "an exam session ({}) is already in state '{}'",
                        existing.session.id, existing.session.state
                    ),
                );
            }
        }

        let token_hash = hash_token(&raw_token);
        if guard.consumed_tokens.tokens.contains_key(&token_hash) {
            let _ = guard.audit.append(
                now,
                None,
                AuditEventKind::SecurityAlert,
                Some("attempted replay of an already-consumed exam token".to_string()),
            );
            return ResponseEnvelope::error(
                request_id,
                ProtocolErrorCode::TokenConsumed,
                "this one-time exam token has already been consumed",
            );
        }

        let workspaces_dir = guard.store.workspaces_dir().to_path_buf();

        // Stage 3: Verify signed `EXAM2.*` (Ed25519), `EXAM1.*` (HMAC), OR plain demo token.
        let (pipeline, (provisioned, resolved_candidate)) =
            match pipeline.verify_and_burn_token(|| {
                if is_ed25519_token(&raw_token) {
                    let Some(verifying_key) = guard.token_verifying_key else {
                        return Err(PipelineFailure::new(
                            ProtocolErrorCode::InvalidToken,
                            "service is not configured with an Ed25519 token_verifying_key_base64",
                        ));
                    };
                    match verify_signed_token_ed25519(&raw_token, &verifying_key, now) {
                        Ok(payload) => {
                            if let Some(ref expected) = payload.required_build_id {
                                let actual = build_id();
                                if expected != actual {
                                    return Err(PipelineFailure::new(
                                        ProtocolErrorCode::VersionMismatch,
                                        format!(
                                            "official build mismatch: this exam requires build '{expected}', but exam-service is '{actual}'. Please run 'exam-cli update' to install the official release."
                                        ),
                                    ));
                                }
                            }
                            let cand = payload.candidate_id.clone();
                            let prov = provision_from_signed_payload(
                                &payload,
                                &workspaces_dir,
                                guard.enforce_lockdown,
                                guard.enforce_anti_vm,
                            );
                            Ok((prov, cand))
                        }
                        Err(TokenError::Domain(DomainError::ExamNotOpenYet)) => {
                            Err(PipelineFailure::new(
                                ProtocolErrorCode::ExamNotOpenYet,
                                "this exam has not reached its scheduled start time yet",
                            ))
                        }
                        Err(TokenError::Domain(DomainError::ExamWindowClosed)) => {
                            Err(PipelineFailure::new(
                                ProtocolErrorCode::ExamWindowClosed,
                                "this exam's scheduled window has already closed",
                            ))
                        }
                        Err(err) => Err(PipelineFailure::new(
                            ProtocolErrorCode::InvalidToken,
                            err.to_string(),
                        )),
                    }
                } else if is_signed_token(&raw_token) {
                    match verify_signed_token(&raw_token, &guard.signing_key, now) {
                        Ok(payload) => {
                            if let Some(ref expected) = payload.required_build_id {
                                let actual = build_id();
                                if expected != actual {
                                    return Err(PipelineFailure::new(
                                        ProtocolErrorCode::VersionMismatch,
                                        format!(
                                            "official build mismatch: this exam requires build '{expected}', but exam-service is '{actual}'. Please run 'exam-cli update' to install the official release."
                                        ),
                                    ));
                                }
                            }
                            let cand = payload.candidate_id.clone();
                            let prov = provision_from_signed_payload(
                                &payload,
                                &workspaces_dir,
                                guard.enforce_lockdown,
                                guard.enforce_anti_vm,
                            );
                            Ok((prov, cand))
                        }
                        Err(TokenError::Domain(DomainError::ExamNotOpenYet)) => {
                            Err(PipelineFailure::new(
                                ProtocolErrorCode::ExamNotOpenYet,
                                "this exam has not reached its scheduled start time yet",
                            ))
                        }
                        Err(TokenError::Domain(DomainError::ExamWindowClosed)) => {
                            Err(PipelineFailure::new(
                                ProtocolErrorCode::ExamWindowClosed,
                                "this exam's scheduled window has already closed",
                            ))
                        }
                        Err(err) => Err(PipelineFailure::new(
                            ProtocolErrorCode::InvalidToken,
                            err.to_string(),
                        )),
                    }
                } else {
                    let token = ExamToken::parse(&raw_token).map_err(|err| {
                        PipelineFailure::new(ProtocolErrorCode::InvalidToken, err.to_string())
                    })?;

                    let resolved_candidate = candidate_id
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| current_machine_info().username);

                    let provisioned = guard
                        .server
                        .validate_and_provision(&token, &resolved_candidate, &workspaces_dir)
                        .map_err(|err| match err {
                            CoordinatorError::TokenRejected(msg) => {
                                PipelineFailure::new(ProtocolErrorCode::InvalidToken, msg)
                            }
                            CoordinatorError::ServerUnreachable(msg) => {
                                PipelineFailure::new(ProtocolErrorCode::ServerUnreachable, msg)
                            }
                            other => PipelineFailure::new(
                                ProtocolErrorCode::InternalError,
                                other.to_string(),
                            ),
                        })?;
                    Ok((provisioned, resolved_candidate))
                }
            }) {
                Ok(res) => res,
                Err(fail) => return ResponseEnvelope::error(request_id, fail.code, fail.message),
            };

        let session_id = Uuid::new_v4();
        let short_id = &session_id.simple().to_string()[..8];
        let folder_name = format!("{}_{}", provisioned.config.exam_id, short_id);
        let workspace_dir = workspaces_dir.join(folder_name);

        // Stage 4: Provision workspace, starter files, dependencies, and ACLs.
        let deps_root = guard.store.data_dir().join("deps");
        let (pipeline, acl_report) = match pipeline.provision_workspace(|| {
            ensure_path_within(&workspaces_dir, &workspace_dir).map_err(|err| {
                PipelineFailure::new(ProtocolErrorCode::InternalError, err.to_string())
            })?;
            fs::create_dir_all(&workspace_dir).map_err(|err| {
                PipelineFailure::new(
                    ProtocolErrorCode::InternalError,
                    format!("failed to create workspace directory: {err}"),
                )
            })?;

            for (rel_path, content) in &provisioned.starter_files {
                let target =
                    ensure_path_within(&workspace_dir, Path::new(rel_path)).map_err(|err| {
                        PipelineFailure::new(
                            ProtocolErrorCode::InternalError,
                            format!("starter file path rejected: {err}"),
                        )
                    })?;
                if let Some(parent) = target.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                fs::write(&target, content).map_err(|err| {
                    PipelineFailure::new(
                        ProtocolErrorCode::InternalError,
                        format!("failed to write starter file '{rel_path}': {err}"),
                    )
                })?;
            }

            for dep in &provisioned.config.dependencies {
                if let Ok(src) = ensure_path_within(&deps_root, Path::new(&dep.relative_path)) {
                    let is_safe_src = fs::symlink_metadata(&src)
                        .map(|m| m.file_type().is_file() && !m.file_type().is_symlink())
                        .unwrap_or(false);
                    if is_safe_src {
                        if let Ok(dst) =
                            ensure_path_within(&workspace_dir, Path::new(&dep.relative_path))
                        {
                            if let Some(parent) = dst.parent() {
                                let _ = fs::create_dir_all(parent);
                            }
                            let _ = fs::copy(&src, &dst);
                        }
                    }
                }
            }

            Ok(apply_workspace_acl(&workspace_dir))
        }) {
            Ok(res) => res,
            Err(fail) => return ResponseEnvelope::error(request_id, fail.code, fail.message),
        };

        let mut session = match ExamSession::with_id(
            session_id,
            &provisioned.config,
            resolved_candidate,
            token_hash.clone(),
            workspace_dir.to_string_lossy().into_owned(),
            now,
        ) {
            Ok(s) => s,
            Err(err) => {
                return ResponseEnvelope::error(
                    request_id,
                    ProtocolErrorCode::InvalidRequest,
                    err.to_string(),
                );
            }
        };

        session.record_event(AuditEventKind::TokenValidated, None, now);
        session.record_event(
            AuditEventKind::WorkspacePrepared,
            Some(acl_report.detail.clone()),
            now,
        );
        if let Err(err) = session.start(now) {
            return ResponseEnvelope::error(
                request_id,
                ProtocolErrorCode::InternalError,
                err.to_string(),
            );
        }

        // Stage 5: Activate hardware/network lockdown AFTER provisioning.
        let state_dir = guard.store.state_dir().to_path_buf();
        let enforce_lockdown = guard.enforce_lockdown;
        let pipeline = match pipeline.activate_lockdown(|| {
            if enforce_lockdown {
                guard
                    .lockdown
                    .enable_lockdown(session_id, &state_dir)
                    .map_err(|err| {
                        PipelineFailure::new(
                            ProtocolErrorCode::LockdownFailed,
                            format!("failed to activate exam lockdown: {err}"),
                        )
                    })?;
                session.set_lockdown_active(true, now);
                Ok(guard.lockdown.is_enforced())
            } else {
                Ok(false)
            }
        }) {
            Ok(p) => p,
            Err(fail) => return ResponseEnvelope::error(request_id, fail.code, fail.message),
        };

        // Stage 6: Clear OS clipboard and complete the typestate pipeline.
        let clear_cb = guard.clear_clipboard_on_start;
        let completed = pipeline.clear_clipboard(|| if clear_cb { clear_clipboard() } else { false });

        session.record_event(
            AuditEventKind::ClipboardCleared,
            Some(if completed.clipboard_cleared {
                "os clipboard cleared".to_string()
            } else {
                "clipboard clear skipped/unavailable".to_string()
            }),
            now,
        );

        // Burn token permanently on disk before returning Started.
        guard.consumed_tokens.tokens.insert(
            token_hash,
            ConsumedTokenRecord {
                session_id,
                consumed_at: now,
            },
        );
        if let Err(err) = guard.store.save_consumed_tokens(&guard.consumed_tokens) {
            return ResponseEnvelope::error(
                request_id,
                ProtocolErrorCode::InternalError,
                format!("failed to persist consumed token: {err}"),
            );
        }

        let attestation = SessionAttestation {
            build_id: completed.build_id,
            build_profile: completed.build_profile,
            service_binary_sha256: completed.service_binary_sha256,
            pipeline_digest: completed.pipeline_digest,
            lockdown_enforced: completed.lockdown_enforced,
            anti_vm_passed: completed.anti_vm_passed,
            clock_tampering_detected: initial_clock_drift_detail.is_some(),
            environment_violations_detected: false,
            local_ai_detected: false,
            gpu_anomaly_detected: false,
        };

        let persisted = PersistedSession {
            session,
            exam_title: provisioned.config.title.clone(),
            description: provisioned.description,
            instructions: provisioned.instructions,
            allowed_files: provisioned.config.allowed_files.clone(),
            bundle_hash: None,
            bundle_path: None,
            attestation: Some(attestation),
        };

        if let Err(err) = guard.store.save_current_session(&persisted) {
            return ResponseEnvelope::error(
                request_id,
                ProtocolErrorCode::InternalError,
                format!("failed to persist session state: {err}"),
            );
        }

        let _ = guard.audit.append(
            now,
            Some(session_id),
            AuditEventKind::SessionCreated,
            Some(format!(
                "exam_id={} language={}",
                persisted.session.exam_id, persisted.session.language
            )),
        );
        let _ = guard
            .audit
            .append(now, Some(session_id), AuditEventKind::TokenValidated, None);
        let _ = guard.audit.append(
            now,
            Some(session_id),
            AuditEventKind::WorkspacePrepared,
            Some(acl_report.detail),
        );
        if persisted.session.is_lockdown_active() {
            let _ = guard
                .audit
                .append(now, Some(session_id), AuditEventKind::LockdownEnabled, None);
        }
        let _ = guard.audit.append(
            now,
            Some(session_id),
            AuditEventKind::ClipboardCleared,
            None,
        );
        let _ = guard
            .audit
            .append(now, Some(session_id), AuditEventKind::SessionStarted, None);

        if guard.auto_open_source_file {
            let source_path = workspace_dir.join(&persisted.session.source_filename);
            open_source_file_nonblocking(&workspace_dir, &source_path);
        }

        guard.started_instant = Some(Instant::now());
        guard.started_utc = Some(now);
        guard.clock_tamper_logged = false;
        guard.gpu_tracker.reset();
        guard.last_gpu_sample = None;
        guard.last_clipboard_clear = None;
        guard.clipboard_blocked_logged = false;

        let remaining = compute_remaining_seconds(&guard, &persisted, now);
        let snapshot = build_snapshot(
            &persisted,
            remaining,
            Some("Exam session started".to_string()),
        );
        guard.current = Some(persisted);

        info!(%session_id, "Exam session started");
        ResponseEnvelope::new(request_id, Response::Started(snapshot))
    }

    async fn handle_status(&self, request_id: Uuid) -> ResponseEnvelope {
        let mut guard = self.inner.lock().await;
        let now = Utc::now();

        if is_current_running_expired(&guard, now) {
            if let Err(err) = finalize_expired_locked(&mut guard, now) {
                error!(error = %err, "Failed to finalize expired session during status check");
            }
        }

        match &guard.current {
            None => ResponseEnvelope::new(
                request_id,
                Response::Status(SessionSnapshot::idle(Some(
                    "No active exam session".to_string(),
                ))),
            ),
            Some(record) => {
                let msg = record.session.invalidation_reason.clone();
                let remaining = compute_remaining_seconds(&guard, record, now);
                let snapshot = build_snapshot(record, remaining, msg);
                ResponseEnvelope::new(request_id, Response::Status(snapshot))
            }
        }
    }

    async fn handle_info(&self, request_id: Uuid) -> ResponseEnvelope {
        let mut guard = self.inner.lock().await;
        let now = Utc::now();

        if is_current_running_expired(&guard, now) {
            let _ = finalize_expired_locked(&mut guard, now);
        }

        let Some(record) = &guard.current else {
            return ResponseEnvelope::error(
                request_id,
                ProtocolErrorCode::NoActiveSession,
                "no exam session has been started on this machine",
            );
        };

        let info = ExamPublicInfo {
            exam_id: record.session.exam_id.clone(),
            title: record.exam_title.clone(),
            description: record.description.clone(),
            duration_seconds: record.session.duration_secs,
            allowed_files: record.allowed_files.clone(),
            instructions: record.instructions.clone(),
            workspace_path: Some(record.session.workspace_path.clone()),
            status: map_state(record.session.state),
            language: record.session.language.to_string(),
            source_filename: record.session.source_filename.clone(),
            prompt_filename: record.session.prompt_filename.clone(),
            lockdown_active: record.session.is_lockdown_active(),
            packaging_order: record.session.packaging_order.clone(),
        };
        ResponseEnvelope::new(request_id, Response::Info(info))
    }

    async fn handle_check(&self, request_id: Uuid) -> ResponseEnvelope {
        let mut guard = self.inner.lock().await;
        let now = Utc::now();

        if is_current_running_expired(&guard, now) {
            let _ = finalize_expired_locked(&mut guard, now);
        }

        let Some(record) = &guard.current else {
            return ResponseEnvelope::error(
                request_id,
                ProtocolErrorCode::NoActiveSession,
                "no active exam session to check",
            );
        };

        let workspace_dir = PathBuf::from(&record.session.workspace_path);
        let mut to_check: Vec<String> = record.session.packaging_order.clone();
        if !to_check.contains(&record.session.source_filename) {
            to_check.insert(0, record.session.source_filename.clone());
        }

        let mut files = Vec::with_capacity(to_check.len());
        let mut all_files_ok = true;

        for rel in &to_check {
            let safe_path = match ensure_path_within(&workspace_dir, Path::new(rel)) {
                Ok(p) => p,
                Err(_) => {
                    all_files_ok = false;
                    files.push(FileCheckDto {
                        relative_path: rel.clone(),
                        exists: false,
                        size_bytes: 0,
                        sha256: None,
                        non_empty: false,
                    });
                    continue;
                }
            };

            let sym_meta = match fs::symlink_metadata(&safe_path) {
                Ok(m)
                    if m.file_type().is_file()
                        && !m.file_type().is_symlink()
                        && m.len() <= MAX_CHECK_FILE_BYTES =>
                {
                    m
                }
                _ => {
                    all_files_ok = false;
                    files.push(FileCheckDto {
                        relative_path: rel.clone(),
                        exists: false,
                        size_bytes: 0,
                        sha256: None,
                        non_empty: false,
                    });
                    continue;
                }
            };

            match fs::read(&safe_path) {
                Ok(bytes) => {
                    let size_bytes = sym_meta.len();
                    let non_empty = !bytes.iter().all(|b| b.is_ascii_whitespace());
                    if !non_empty {
                        all_files_ok = false;
                    }
                    files.push(FileCheckDto {
                        relative_path: rel.clone(),
                        exists: true,
                        size_bytes,
                        sha256: Some(sha256_hex(&bytes)),
                        non_empty,
                    });
                }
                Err(_) => {
                    all_files_ok = false;
                    files.push(FileCheckDto {
                        relative_path: rel.clone(),
                        exists: false,
                        size_bytes: 0,
                        sha256: None,
                        non_empty: false,
                    });
                }
            }
        }

        let (syntax_check_passed, syntax_check_output) =
            if record.session.language == ExamLanguage::Python {
                let source_path = workspace_dir.join(&record.session.source_filename);
                run_offline_python_syntax_check(&workspace_dir, &source_path)
            } else {
                (None, None)
            };

        let ready_to_submit = all_files_ok && syntax_check_passed != Some(false);

        ResponseEnvelope::new(
            request_id,
            Response::CheckResult(WorkspaceCheckDto {
                session_id: record.session.id,
                exam_id: record.session.exam_id.clone(),
                language: record.session.language.to_string(),
                files,
                syntax_check_passed,
                syntax_check_output,
                ready_to_submit,
            }),
        )
    }

    async fn handle_get_results(
        &self,
        request_id: Uuid,
        exam_id_filter: Option<String>,
        receipt_code_filter: Option<String>,
        import_path: Option<String>,
    ) -> ResponseEnvelope {
        let mut guard = self.inner.lock().await;
        let now = Utc::now();

        let mut history = match guard.store.load_result_history() {
            Ok(h) => h,
            Err(err) => {
                return ResponseEnvelope::error(
                    request_id,
                    ProtocolErrorCode::InternalError,
                    format!("failed to load result history: {err}"),
                );
            }
        };

        let mut existing_ids: HashSet<Uuid> = history.iter().map(|r| r.result_id).collect();
        let mut newly_added_ids: HashSet<Uuid> = HashSet::new();

        // Collect candidate `.examresult` files from `data_dir/results/` plus optional `import_path`.
        let mut files_to_scan: Vec<(PathBuf, bool)> = Vec::new();
        if let Ok(entries) = fs::read_dir(guard.store.results_dir()) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("examresult"))
                {
                    files_to_scan.push((path, false));
                }
            }
        }
        if let Some(import_str) = import_path {
            let p = PathBuf::from(&import_str);
            let has_ext = p
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("examresult"));
            if !has_ext {
                return ResponseEnvelope::error(
                    request_id,
                    ProtocolErrorCode::InvalidRequest,
                    "imported result file must have the '.examresult' extension",
                );
            }
            let sym_meta = match fs::symlink_metadata(&p) {
                Ok(m) if m.file_type().is_file() && !m.file_type().is_symlink() => m,
                _ => {
                    return ResponseEnvelope::error(
                        request_id,
                        ProtocolErrorCode::InvalidRequest,
                        format!("result file not found or not a regular file: {import_str}"),
                    );
                }
            };
            if sym_meta.len() > MAX_RESULT_FILE_BYTES {
                return ResponseEnvelope::error(
                    request_id,
                    ProtocolErrorCode::InvalidRequest,
                    format!(
                        "result file exceeds maximum allowed size of {} bytes",
                        MAX_RESULT_FILE_BYTES
                    ),
                );
            }
            files_to_scan.push((p, true));
        }

        let mut history_dirty = false;
        for (path, is_explicit_import) in files_to_scan {
            let sym_meta = match fs::symlink_metadata(&path) {
                Ok(m)
                    if m.file_type().is_file()
                        && !m.file_type().is_symlink()
                        && m.len() <= MAX_RESULT_FILE_BYTES =>
                {
                    m
                }
                _ => continue,
            };
            let _ = sym_meta;

            let raw = match fs::read(&path) {
                Ok(b) => b,
                Err(err) => {
                    if is_explicit_import {
                        return ResponseEnvelope::error(
                            request_id,
                            ProtocolErrorCode::InvalidRequest,
                            format!("failed to read result file '{}': {err}", path.display()),
                        );
                    }
                    continue;
                }
            };

            let envelope: SignedResultEnvelope = match serde_json::from_slice(&raw) {
                Ok(env) => env,
                Err(err) => {
                    if is_explicit_import {
                        return ResponseEnvelope::error(
                            request_id,
                            ProtocolErrorCode::InvalidRequest,
                            format!("invalid .examresult JSON in '{}': {err}", path.display()),
                        );
                    }
                    warn!(path = %path.display(), error = %err, "Skipping malformed .examresult file");
                    continue;
                }
            };

            if let Some(verifying_key) = guard.token_verifying_key {
                if let Err(err) = verify_signed_result(&envelope, &verifying_key) {
                    if is_explicit_import {
                        return ResponseEnvelope::error(
                            request_id,
                            ProtocolErrorCode::InvalidRequest,
                            format!(
                                "result signature verification failed for '{}': {err}",
                                path.display()
                            ),
                        );
                    }
                    warn!(path = %path.display(), error = %err, "Rejected tampered .examresult file");
                    continue;
                }
            } else if !guard.offline_demo_mode {
                if is_explicit_import {
                    return ResponseEnvelope::error(
                        request_id,
                        ProtocolErrorCode::InvalidRequest,
                        "cannot import result: service has no Ed25519 verifying key configured",
                    );
                }
                warn!(path = %path.display(), "Skipping unverified .examresult file (no verifying key configured)");
                continue;
            }

            if !existing_ids.contains(&envelope.result.result_id) {
                let mut record = envelope.result;
                record.viewed_at = Some(now);
                let result_id = record.result_id;
                let exam_id = record.exam_id.clone();
                let candidate_id = record.candidate_id.clone();

                existing_ids.insert(result_id);
                newly_added_ids.insert(result_id);
                history.push(record);
                history_dirty = true;

                let _ = guard.audit.append(
                    now,
                    None,
                    AuditEventKind::ResultRecorded,
                    Some(format!(
                        "result_id={result_id} exam_id={exam_id} candidate_id={candidate_id}"
                    )),
                );
            }
        }

        if history_dirty {
            if let Err(err) = guard.store.save_result_history(&history) {
                return ResponseEnvelope::error(
                    request_id,
                    ProtocolErrorCode::InternalError,
                    format!("failed to persist result history: {err}"),
                );
            }
        }

        let filtered: Vec<ExamResultDto> = history
            .into_iter()
            .filter(|rec| {
                if let Some(ref exam_filter) = exam_id_filter {
                    if !rec.exam_id.eq_ignore_ascii_case(exam_filter) {
                        return false;
                    }
                }
                if let Some(ref rcpt_filter) = receipt_code_filter {
                    let matches = rec
                        .receipt_code
                        .as_deref()
                        .is_some_and(|c| c.eq_ignore_ascii_case(rcpt_filter));
                    if !matches {
                        return false;
                    }
                }
                true
            })
            .map(|rec| {
                let from_history = !newly_added_ids.contains(&rec.result_id);
                ExamResultDto {
                    result_id: rec.result_id,
                    exam_id: rec.exam_id,
                    exam_title: rec.exam_title,
                    candidate_id: rec.candidate_id,
                    candidate_name: rec.candidate_name,
                    receipt_code: rec.receipt_code,
                    score: rec.score,
                    max_score: rec.max_score,
                    passed: rec.passed,
                    status_label: rec.status_label,
                    feedback: rec.feedback,
                    graded_at: rec.graded_at,
                    viewed_at: rec.viewed_at,
                    from_history,
                }
            })
            .collect();

        ResponseEnvelope::new(request_id, Response::Results(filtered))
    }

    async fn handle_recover(&self, request_id: Uuid) -> ResponseEnvelope {
        let mut guard = self.inner.lock().await;
        let now = Utc::now();

        let Some(record) = guard.current.as_ref() else {
            return ResponseEnvelope::error(
                request_id,
                ProtocolErrorCode::NoActiveSession,
                "no exam session exists to recover",
            );
        };

        match record.session.state {
            SessionState::Running => {
                if is_current_running_expired(&guard, now) {
                    if let Err(err) = finalize_expired_locked(&mut guard, now) {
                        return ResponseEnvelope::error(
                            request_id,
                            ProtocolErrorCode::InternalError,
                            err.to_string(),
                        );
                    }
                    let rec = guard.current.as_ref().unwrap();
                    let snapshot = build_snapshot(
                        rec,
                        0,
                        Some("Session expired and was finalized".to_string()),
                    );
                    return ResponseEnvelope::new(
                        request_id,
                        Response::Recovered {
                            snapshot,
                            recovered: false,
                            detail: "Session deadline already elapsed; final bundle sealed"
                                .to_string(),
                        },
                    );
                }

                let remaining = compute_remaining_seconds(&guard, record, now);
                let snapshot = build_snapshot(
                    record,
                    remaining,
                    Some("Attached to active running session".to_string()),
                );
                ResponseEnvelope::new(
                    request_id,
                    Response::Recovered {
                        snapshot,
                        recovered: true,
                        detail: "Attached to active running session".to_string(),
                    },
                )
            }
            SessionState::Interrupted => {
                let can_recover = record.session.can_recover(now);
                let is_expired = record.session.is_expired(now);
                let session_id = record.session.id;

                if can_recover {
                    let rec = guard.current.as_mut().unwrap();
                    if let Err(err) = rec.session.recover(now) {
                        return ResponseEnvelope::error(
                            request_id,
                            ProtocolErrorCode::InternalError,
                            err.to_string(),
                        );
                    }
                    let rec_clone = rec.clone();
                    if let Err(err) = guard.store.save_current_session(&rec_clone) {
                        return ResponseEnvelope::error(
                            request_id,
                            ProtocolErrorCode::InternalError,
                            err.to_string(),
                        );
                    }
                    let _ = guard.audit.append(
                        now,
                        Some(session_id),
                        AuditEventKind::SessionRecovered,
                        Some("interrupted session resumed by candidate".to_string()),
                    );
                    let remaining = rec_clone.session.remaining_seconds(now);
                    let snapshot = build_snapshot(
                        &rec_clone,
                        remaining,
                        Some("Interrupted session recovered".to_string()),
                    );
                    ResponseEnvelope::new(
                        request_id,
                        Response::Recovered {
                            snapshot,
                            recovered: true,
                            detail: "Interrupted session recovered and resumed".to_string(),
                        },
                    )
                } else if is_expired {
                    if let Err(err) = finalize_expired_locked(&mut guard, now) {
                        return ResponseEnvelope::error(
                            request_id,
                            ProtocolErrorCode::InternalError,
                            err.to_string(),
                        );
                    }
                    let rec = guard.current.as_ref().unwrap();
                    let snapshot = build_snapshot(
                        rec,
                        0,
                        Some("Session expired during interruption".to_string()),
                    );
                    ResponseEnvelope::new(
                        request_id,
                        Response::Recovered {
                            snapshot,
                            recovered: false,
                            detail: "Session expired while interrupted and has been finalized"
                                .to_string(),
                        },
                    )
                } else {
                    let rec = guard.current.as_mut().unwrap();
                    let _ = rec
                        .session
                        .invalidate("recovery disallowed by exam policy", now);
                    let _ = disable_lockdown_if_active(
                        &mut guard,
                        now,
                        "lockdown released after invalidation",
                    );
                    let rec_clone = guard.current.as_ref().unwrap().clone();
                    let _ = guard.store.save_current_session(&rec_clone);
                    let _ = guard.audit.append(
                        now,
                        Some(session_id),
                        AuditEventKind::SessionInvalidated,
                        Some("recovery disallowed by exam policy".to_string()),
                    );
                    ResponseEnvelope::error(
                        request_id,
                        ProtocolErrorCode::SessionInvalidated,
                        "recovery is disallowed by exam policy; session has been invalidated",
                    )
                }
            }
            SessionState::Invalidated => ResponseEnvelope::error(
                request_id,
                ProtocolErrorCode::SessionInvalidated,
                record
                    .session
                    .invalidation_reason
                    .clone()
                    .unwrap_or_else(|| "session has been invalidated".to_string()),
            ),
            other => {
                let remaining = compute_remaining_seconds(&guard, record, now);
                let snapshot = build_snapshot(record, remaining, None);
                ResponseEnvelope::new(
                    request_id,
                    Response::Recovered {
                        snapshot,
                        recovered: false,
                        detail: format!("Session is in state '{other}' and cannot be resumed"),
                    },
                )
            }
        }
    }

    async fn handle_submit(&self, request_id: Uuid) -> ResponseEnvelope {
        let mut guard = self.inner.lock().await;
        let now = Utc::now();

        let Some(record) = guard.current.as_ref() else {
            return ResponseEnvelope::error(
                request_id,
                ProtocolErrorCode::NoActiveSession,
                "no active exam session to submit",
            );
        };

        if record.session.state == SessionState::Invalidated {
            return ResponseEnvelope::error(
                request_id,
                ProtocolErrorCode::SessionInvalidated,
                record
                    .session
                    .invalidation_reason
                    .clone()
                    .unwrap_or_else(|| "session has been invalidated".to_string()),
            );
        }

        if record.session.state != SessionState::Running {
            return ResponseEnvelope::error(
                request_id,
                ProtocolErrorCode::NoActiveSession,
                format!("cannot submit session in state '{}'", record.session.state),
            );
        }

        let session_id = record.session.id;

        if is_current_running_expired(&guard, now) {
            return match finalize_expired_locked(&mut guard, now) {
                Ok(sealed) => ResponseEnvelope::new(
                    request_id,
                    Response::Submitted {
                        session_id,
                        bundle_hash: Some(sealed.bundle_hash),
                        bundle_path: Some(sealed.bundle_path),
                        receipt_code: Some(sealed.receipt_code),
                        message: "Exam deadline elapsed; final encrypted bundle has been sealed"
                            .to_string(),
                    },
                ),
                Err(err) => ResponseEnvelope::error(
                    request_id,
                    ProtocolErrorCode::InternalError,
                    err.to_string(),
                ),
            };
        }

        {
            let rec = guard.current.as_mut().unwrap();
            if let Err(err) = rec.session.submit(now) {
                return ResponseEnvelope::error(
                    request_id,
                    ProtocolErrorCode::InternalError,
                    err.to_string(),
                );
            }
        }
        let _ = guard.audit.append(
            now,
            Some(session_id),
            AuditEventKind::SessionSubmitted,
            Some("candidate submitted exam".to_string()),
        );

        match seal_and_finalize_locked(&mut guard, now) {
            Ok(sealed) => {
                info!(
                    %session_id,
                    bundle_hash = %sealed.bundle_hash,
                    receipt = %sealed.receipt_code,
                    "Exam session submitted and finalized"
                );
                ResponseEnvelope::new(
                    request_id,
                    Response::Submitted {
                        session_id,
                        bundle_hash: Some(sealed.bundle_hash),
                        bundle_path: Some(sealed.bundle_path),
                        receipt_code: Some(sealed.receipt_code),
                        message: "Exam submitted, workspace locked read-only, and encrypted bundle finalized".to_string(),
                    },
                )
            }
            Err(err) => ResponseEnvelope::error(
                request_id,
                ProtocolErrorCode::InternalError,
                err.to_string(),
            ),
        }
    }
}

/// Computes the deterministic Additional Authenticated Data (AAD) bound to a session's
/// encrypted submission bundle: `"{session_id}:{exam_id}:{candidate_id}"`.
pub fn bundle_aad(session: &ExamSession) -> Vec<u8> {
    format!("{}:{}:{}", session.id, session.exam_id, session.candidate_id).into_bytes()
}

struct SealedOutcome {
    bundle_hash: String,
    bundle_path: String,
    receipt_code: String,
}

fn is_current_running_expired(guard: &CoordinatorInner, now: DateTime<Utc>) -> bool {
    let Some(record) = guard.current.as_ref() else {
        return false;
    };
    if record.session.state != SessionState::Running {
        return false;
    }
    if let Some(started_instant) = guard.started_instant {
        record
            .session
            .is_expired_by_elapsed(started_instant.elapsed().as_secs())
    } else {
        record.session.is_expired(now)
    }
}

fn compute_remaining_seconds(
    guard: &CoordinatorInner,
    record: &PersistedSession,
    now: DateTime<Utc>,
) -> u64 {
    if record.session.state == SessionState::Running {
        if let Some(started_instant) = guard.started_instant {
            return record
                .session
                .remaining_seconds_from_elapsed(started_instant.elapsed().as_secs());
        }
    }
    record.session.remaining_seconds(now)
}

fn run_offline_python_syntax_check(
    workspace_dir: &Path,
    source_path: &Path,
) -> (Option<bool>, Option<String>) {
    let Ok(safe_path) = ensure_path_within(workspace_dir, source_path) else {
        return (
            Some(false),
            Some("source file failed workspace containment check".to_string()),
        );
    };
    let Ok(sym_meta) = fs::symlink_metadata(&safe_path) else {
        return (
            Some(false),
            Some(format!("source file missing: {}", source_path.display())),
        );
    };
    if sym_meta.file_type().is_symlink() || !sym_meta.file_type().is_file() {
        return (
            Some(false),
            Some("symlinks and non-regular files are not permitted".to_string()),
        );
    }
    if sym_meta.len() > MAX_CHECK_FILE_BYTES {
        return (
            Some(false),
            Some(format!(
                "source file exceeds maximum check size of {} bytes",
                MAX_CHECK_FILE_BYTES
            )),
        );
    }

    for candidate in ["python", "python3"] {
        // `-I` (isolated mode) + `-B` (no .pyc writes) prevents environment/PYTHONPATH hijacking.
        match std::process::Command::new(candidate)
            .args(["-I", "-B", "-m", "py_compile"])
            .arg(&safe_path)
            .output()
        {
            Ok(out) => {
                if out.status.success() {
                    return (
                        Some(true),
                        Some(format!("{candidate} -I -B -m py_compile: syntax OK")),
                    );
                } else {
                    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    let msg = if !stderr.is_empty() { stderr } else { stdout };
                    return (Some(false), Some(msg));
                }
            }
            Err(_) => continue,
        }
    }

    (
        None,
        Some("python interpreter not installed; skipped offline syntax check".to_string()),
    )
}

fn provision_from_signed_payload(
    payload: &SignedTokenPayload,
    workspace_root: &Path,
    enforce_lockdown: bool,
    enforce_anti_vm: bool,
) -> ProvisionedExam {
    let starter_source = starter_source_for_language(
        &payload.language,
        &payload.exam_title,
        &payload.exam_id,
        &payload.candidate_id,
    );
    let prompt_md = default_prompt_markdown(
        &payload.exam_title,
        &payload.exam_id,
        &payload.language,
        &payload.source_filename,
        payload.duration_secs,
    );

    let packaging_order = if payload.packaging_order.is_empty() {
        vec![
            payload.source_filename.clone(),
            payload.prompt_filename.clone(),
        ]
    } else {
        payload.packaging_order.clone()
    };

    let dependencies: Vec<ExamDependency> = payload
        .dependencies
        .iter()
        .map(|rel| ExamDependency {
            name: rel.clone(),
            relative_path: rel.clone(),
            sha256: None,
        })
        .collect();

    let mut allowed_files = packaging_order.clone();
    if !allowed_files.contains(&payload.source_filename) {
        allowed_files.push(payload.source_filename.clone());
    }
    if !allowed_files.contains(&payload.prompt_filename) {
        allowed_files.push(payload.prompt_filename.clone());
    }

    let config = ExamConfig {
        exam_id: payload.exam_id.clone(),
        title: payload.exam_title.clone(),
        language: payload.language.clone(),
        source_filename: payload.source_filename.clone(),
        prompt_filename: payload.prompt_filename.clone(),
        duration_secs: payload.duration_secs,
        allowed_files,
        dependencies,
        packaging_order,
        workspace_root: workspace_root.to_string_lossy().into_owned(),
        scheduled_start: payload.scheduled_start,
        scheduled_end: payload.scheduled_end,
        allow_recovery: payload.allow_recovery,
        enforce_lockdown,
        enforce_anti_vm,
    };

    ProvisionedExam {
        config,
        description: Some(format!(
            "Signed {} exam for {} ({}).",
            payload.language, payload.candidate_name, payload.candidate_id
        )),
        instructions: Some(format!(
            "Write your solution in {} inside your workspace. Do not close the ExamCliService process.",
            payload.source_filename
        )),
        starter_files: vec![
            (payload.source_filename.clone(), starter_source.into_bytes()),
            (payload.prompt_filename.clone(), prompt_md.into_bytes()),
        ],
    }
}

fn starter_source_for_language(
    language: &ExamLanguage,
    title: &str,
    exam_id: &str,
    candidate_id: &str,
) -> String {
    match language {
        ExamLanguage::Python => format!(
            "# Exam: {title} ({exam_id})\n# Candidate: {candidate_id}\n# Edit this file and submit before the timer expires.\n\n\ndef solve() -> None:\n    pass\n\n\nif __name__ == \"__main__\":\n    solve()\n"
        ),
        ExamLanguage::CSharp => format!(
            "// Exam: {title} ({exam_id})\n// Candidate: {candidate_id}\n\nusing System;\n\npublic static class Exam\n{{\n    public static void Main(string[] args)\n    {{\n        Console.WriteLine(\"Ready\");\n    }}\n}}\n"
        ),
        ExamLanguage::Cpp => format!(
            "// Exam: {title} ({exam_id})\n// Candidate: {candidate_id}\n\n#include <iostream>\n\nint main() {{\n    return 0;\n}}\n"
        ),
        ExamLanguage::Java => format!(
            "// Exam: {title} ({exam_id})\n// Candidate: {candidate_id}\n\npublic class Main {{\n    public static void main(String[] args) {{\n    }}\n}}\n"
        ),
        ExamLanguage::JavaScript | ExamLanguage::TypeScript => format!(
            "// Exam: {title} ({exam_id})\n// Candidate: {candidate_id}\n\nfunction solve() {{\n}}\n\nsolve();\n"
        ),
        ExamLanguage::Rust => format!(
            "// Exam: {title} ({exam_id})\n// Candidate: {candidate_id}\n\nfn main() {{\n}}\n"
        ),
        ExamLanguage::Go => format!(
            "// Exam: {title} ({exam_id})\n// Candidate: {candidate_id}\n\npackage main\n\nfunc main() {{\n}}\n"
        ),
        ExamLanguage::Custom(lang) => format!(
            "// Exam: {title} ({exam_id}) [{lang}]\n// Candidate: {candidate_id}\n"
        ),
    }
}

fn default_prompt_markdown(
    title: &str,
    exam_id: &str,
    language: &ExamLanguage,
    source_filename: &str,
    duration_secs: u64,
) -> String {
    format!(
        "# {title}\n\n- **Exam ID**: `{exam_id}`\n- **Language**: `{language}`\n- **Primary Source File**: `{source_filename}`\n- **Duration**: `{duration_secs}` seconds\n\n## Instructions\n\n1. Write your solution in `{source_filename}` inside this workspace directory.\n2. Do not attempt to terminate `ExamCliService` or connect external devices.\n3. Run `exam-cli check` to verify files offline, and `exam-cli submit` when finished.\n"
    )
}

/// Generates realistic demo scheduled exams when `offline_demo_mode == true` and no
/// custom `scheduled_exams` were configured.
pub fn default_demo_scheduled_exams(now: DateTime<Utc>) -> Vec<ScheduledExam> {
    use chrono::Duration as ChronoDuration;

    vec![
        ScheduledExam {
            exam_id: "PY101-OFFLINE-2026".to_string(),
            title: "Python Algorithms Practical".to_string(),
            language: ExamLanguage::Python,
            scheduled_start: now - ChronoDuration::minutes(15),
            scheduled_end: now + ChronoDuration::hours(4),
            duration_secs: 3600,
            source_filename: "solution.py".to_string(),
            prompt_filename: "QUESTIONS.md".to_string(),
        },
        ScheduledExam {
            exam_id: "CS201-OFFLINE-2026".to_string(),
            title: "C# Systems Programming Midterm".to_string(),
            language: ExamLanguage::CSharp,
            scheduled_start: now + ChronoDuration::hours(2),
            scheduled_end: now + ChronoDuration::hours(5),
            duration_secs: 5400,
            source_filename: "Exam.cs".to_string(),
            prompt_filename: "QUESTIONS.md".to_string(),
        },
    ]
}

fn finalize_expired_locked(
    guard: &mut CoordinatorInner,
    now: DateTime<Utc>,
) -> Result<SealedOutcome, CoordinatorError> {
    let session_id = {
        let rec = guard
            .current
            .as_mut()
            .expect("current session present for expiration");
        // If monotonic timer triggered expiry while wall clock was rolled back, use `ends_at`
        // so `ExamSession::mark_expired` succeeds deterministically.
        let effective_now = match rec.session.ends_at {
            Some(ends_at) if now < ends_at => ends_at,
            _ => now,
        };
        rec.session.mark_expired(effective_now)?;
        rec.session.id
    };
    guard.audit.append(
        now,
        Some(session_id),
        AuditEventKind::SessionExpired,
        Some("exam timer expired".to_string()),
    )?;
    seal_and_finalize_locked(guard, now)
}

fn seal_and_finalize_locked(
    guard: &mut CoordinatorInner,
    now: DateTime<Utc>,
) -> Result<SealedOutcome, CoordinatorError> {
    let (session_snapshot, workspace_path, attestation) = {
        let rec = guard
            .current
            .as_ref()
            .expect("current session present for sealing");
        (
            rec.session.clone(),
            PathBuf::from(&rec.session.workspace_path),
            rec.attestation.clone(),
        )
    };

    // 1. Freeze workspace files read-only.
    let frozen_count = freeze_workspace_readonly(&workspace_path)?;
    guard.audit.append(
        now,
        Some(session_snapshot.id),
        AuditEventKind::WorkspaceLockedReadOnly,
        Some(format!("frozen_files={frozen_count}")),
    )?;

    // 2. Package files in `packaging_order` + `audit.jsonl` + security attestation into
    //    `manifest.json`, then encrypt (v2 X25519 hybrid when `bundle_public_key` is
    //    configured, else v1 symmetric AES-256-GCM).
    let audit_path = guard.store.audit_log_path().to_path_buf();
    let archive = create_workspace_bundle(
        &workspace_path,
        &session_snapshot,
        Some(&audit_path),
        attestation.as_ref(),
        now,
    )?;
    let aad = bundle_aad(&session_snapshot);
    let encrypted = if let Some(pub_key) = guard.bundle_public_key {
        encrypt_bundle_x25519(&pub_key, &archive.zip_bytes, &aad)?
    } else {
        encrypt_bundle(&guard.bundle_key, &archive.zip_bytes, &aad)?
    };
    let encrypted_hash = sha256_hex(&encrypted);
    let receipt_code = format_receipt_code(&encrypted_hash);

    let bundle_path = guard.store.write_encrypted_bundle(
        &session_snapshot.candidate_id,
        &session_snapshot.exam_id,
        session_snapshot.id,
        &encrypted,
    )?;
    let bundle_path_str = bundle_path.to_string_lossy().into_owned();

    // 3. Write human-readable delivery receipt file in workspace root.
    let receipt_text = format!(
        "Exam.Cli Delivery Receipt\n\
         =========================\n\
         Receipt Code : {receipt_code}\n\
         Exam ID      : {}\n\
         Candidate ID : {}\n\
         Session ID   : {}\n\
         Language     : {}\n\
         Bundle File  : {bundle_path_str}\n\
         Bundle SHA256: {encrypted_hash}\n\
         Finalized At : {}\n",
        session_snapshot.exam_id,
        session_snapshot.candidate_id,
        session_snapshot.id,
        session_snapshot.language,
        now.to_rfc3339()
    );
    let _ = guard
        .store
        .write_receipt_file(&session_snapshot.exam_id, &receipt_text);

    guard.audit.append(
        now,
        Some(session_snapshot.id),
        AuditEventKind::BundleExported,
        Some(format!(
            "receipt={receipt_code} path={bundle_path_str} files={} encrypted_sha256={encrypted_hash}",
            archive.manifest.files.len()
        )),
    )?;

    // 4. Release hardware/network lockdown.
    disable_lockdown_if_active(guard, now, "lockdown released after bundle export")?;

    // 5. Finalize session and clear monotonic tracking.
    guard.started_instant = None;
    guard.started_utc = None;
    guard.clock_tamper_logged = false;

    let rec = guard.current.as_mut().unwrap();
    rec.bundle_hash = Some(encrypted_hash.clone());
    rec.bundle_path = Some(bundle_path_str.clone());
    rec.session.set_receipt_code(receipt_code.clone());
    rec.session.finalize(now)?;
    let rec_clone = rec.clone();

    guard.store.save_current_session(&rec_clone)?;
    guard.audit.append(
        now,
        Some(session_snapshot.id),
        AuditEventKind::SessionFinalized,
        Some(format!(
            "receipt={receipt_code} files={} encrypted_sha256={encrypted_hash}",
            archive.manifest.files.len()
        )),
    )?;

    Ok(SealedOutcome {
        bundle_hash: encrypted_hash,
        bundle_path: bundle_path_str,
        receipt_code,
    })
}

fn disable_lockdown_if_active(
    guard: &mut CoordinatorInner,
    now: DateTime<Utc>,
    detail: &str,
) -> Result<(), CoordinatorError> {
    let was_active = guard
        .current
        .as_ref()
        .is_some_and(|r| r.session.is_lockdown_active());
    if !was_active {
        return Ok(());
    }

    let state_dir = guard.store.state_dir().to_path_buf();
    if let Err(err) = guard.lockdown.disable_lockdown(&state_dir) {
        warn!(error = %err, "Failed to disable lockdown cleanly");
    }

    let session_id = {
        let rec = guard.current.as_mut().unwrap();
        rec.session.set_lockdown_active(false, now);
        rec.session.id
    };
    guard.audit.append(
        now,
        Some(session_id),
        AuditEventKind::LockdownDisabled,
        Some(detail.to_string()),
    )?;
    Ok(())
}

fn open_source_file_nonblocking(workspace_dir: &Path, path: &Path) {
    let Ok(safe_path) = ensure_path_within(workspace_dir, path) else {
        return;
    };
    let is_regular = fs::symlink_metadata(&safe_path)
        .map(|m| m.file_type().is_file() && !m.file_type().is_symlink())
        .unwrap_or(false);
    if !is_regular {
        return;
    }

    #[cfg(windows)]
    {
        // Invoke `explorer.exe` directly with the canonical path as a single OS argument
        // (never via `cmd /C` shell interpolation).
        let _ = std::process::Command::new("explorer.exe")
            .arg(&safe_path)
            .spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open")
            .arg("--")
            .arg(&safe_path)
            .spawn();
    }
    #[cfg(target_os = "linux")]
    {
        let _ = std::process::Command::new("xdg-open")
            .arg("--")
            .arg(&safe_path)
            .spawn();
    }
}

fn resolve_bundle_key(
    store: &StateStore,
    configured_base64: Option<&str>,
) -> Result<[u8; AES256_KEY_LEN], CoordinatorError> {
    if let Some(encoded) = configured_base64 {
        return Ok(decode_key_base64(encoded)?);
    }

    let key_path = store.bundle_key_path();
    if key_path.exists() {
        let content = fs::read_to_string(key_path)?;
        return Ok(decode_key_base64(&content)?);
    }

    let key = generate_key();
    let encoded = encode_key_base64(&key);
    atomic_write_bytes(key_path, encoded.as_bytes())?;
    Ok(key)
}

fn resolve_signing_key(
    configured_base64: Option<&str>,
    offline_demo_mode: bool,
) -> Result<Vec<u8>, CoordinatorError> {
    if let Some(encoded) = configured_base64 {
        let decoded = BASE64_STANDARD
            .decode(encoded.trim())
            .map_err(CryptoError::InvalidBase64Key)?;
        if decoded.is_empty() {
            return Err(CoordinatorError::Token(TokenError::InvalidKey));
        }
        return Ok(decoded);
    }

    if offline_demo_mode {
        return Ok(DEFAULT_DEMO_SIGNING_KEY.to_vec());
    }

    Ok(generate_key().to_vec())
}

fn map_state(state: SessionState) -> SessionStatusDto {
    match state {
        SessionState::Pending => SessionStatusDto::Pending,
        SessionState::Running => SessionStatusDto::Running,
        SessionState::Expired => SessionStatusDto::Expired,
        SessionState::Submitted => SessionStatusDto::Submitted,
        SessionState::Finalized => SessionStatusDto::Finalized,
        SessionState::Invalidated => SessionStatusDto::Invalidated,
        SessionState::Interrupted => SessionStatusDto::Interrupted,
    }
}

fn map_availability(avail: ExamAvailability) -> ExamAvailabilityDto {
    match avail {
        ExamAvailability::Upcoming => ExamAvailabilityDto::Upcoming,
        ExamAvailability::Active => ExamAvailabilityDto::Active,
        ExamAvailability::Ended => ExamAvailabilityDto::Ended,
    }
}

fn build_snapshot(
    record: &PersistedSession,
    remaining_seconds: u64,
    message: Option<String>,
) -> SessionSnapshot {
    SessionSnapshot {
        session_id: Some(record.session.id),
        exam_id: Some(record.session.exam_id.clone()),
        exam_title: Some(record.exam_title.clone()),
        candidate_id: Some(record.session.candidate_id.clone()),
        status: map_state(record.session.state),
        started_at: record.session.started_at,
        ends_at: record.session.ends_at,
        remaining_seconds: Some(remaining_seconds),
        workspace_path: Some(record.session.workspace_path.clone()),
        allowed_files: record.allowed_files.clone(),
        message,
        language: record.session.language.to_string(),
        source_filename: record.session.source_filename.clone(),
        prompt_filename: record.session.prompt_filename.clone(),
        lockdown_active: record.session.is_lockdown_active(),
        bundle_path: record.bundle_path.clone(),
        receipt_code: record.session.receipt_code().map(ToOwned::to_owned),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use chrono::Duration as ChronoDuration;
    use ed25519_dalek::SigningKey;
    use exam_domain::ExamResultRecord;
    use rand::rngs::OsRng;
    use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
    use zip::ZipArchive;

    use super::*;
    use crate::security::{
        decrypt_bundle, decrypt_bundle_x25519, sign_result_ed25519, sign_token, sign_token_ed25519,
        GpuSample, MockEnvironmentProbe, MockGpuProbe, BUNDLE_FORMAT_VERSION_V2,
    };
    use crate::storage::BundleManifest;

    #[allow(clippy::permissions_set_readonly_false)]
    fn clear_readonly_recursive(dir: &Path) {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    clear_readonly_recursive(&p);
                } else if let Ok(meta) = fs::metadata(&p) {
                    let mut perms = meta.permissions();
                    if perms.readonly() {
                        perms.set_readonly(false);
                        let _ = fs::set_permissions(&p, perms);
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn start_requires_lockdown_acceptance_and_blocks_prohibited_environment() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let server = Arc::new(LocalOfflineServer::default());
        let probe = Arc::new(MockEnvironmentProbe::with_violations(vec![
            EnvironmentViolation::VirtualMachine("VMware detected".into()),
        ]));
        let lockdown = Arc::new(DryRunLockdownProvider::new());
        let opts = CoordinatorOptions {
            enforce_lockdown: true,
            enforce_anti_vm: true,
            ..CoordinatorOptions::default()
        };
        let coord = SessionCoordinator::with_options(
            tmp.path(),
            opts,
            server,
            probe.clone(),
            lockdown.clone(),
        )
        .expect("coord");

        let resp = coord
            .handle_request(RequestEnvelope::new(Request::Start {
                token: "DEMO-TOKEN-0001".into(),
                candidate_id: Some("student-1".into()),
                accept_lockdown: false,
            }))
            .await;
        assert!(matches!(
            resp.payload,
            Response::Error {
                code: ProtocolErrorCode::LockdownNotAccepted,
                ..
            }
        ));

        let resp = coord
            .handle_request(RequestEnvelope::new(Request::Start {
                token: "DEMO-TOKEN-0001".into(),
                candidate_id: Some("student-1".into()),
                accept_lockdown: true,
            }))
            .await;
        assert!(matches!(
            resp.payload,
            Response::Error {
                code: ProtocolErrorCode::EnvironmentBlocked,
                ..
            }
        ));
        assert_eq!(lockdown.enable_count(), 0);

        probe.set_violations(vec![]);
        let resp = coord
            .handle_request(RequestEnvelope::new(Request::Start {
                token: "DEMO-TOKEN-0001".into(),
                candidate_id: Some("student-1".into()),
                accept_lockdown: true,
            }))
            .await;
        match resp.payload {
            Response::Started(snap) => {
                assert_eq!(snap.language, "python");
                assert_eq!(snap.source_filename, "solution.py");
                assert_eq!(snap.prompt_filename, "QUESTIONS.md");
                assert!(snap.lockdown_active);
            }
            other => panic!("expected Started, got {other:?}"),
        }
        assert_eq!(lockdown.enable_count(), 1);
        assert!(lockdown.is_active());

        probe.set_violations(vec![EnvironmentViolation::RemoteControlTool(
            "AnyDesk.exe".into(),
        )]);
        let invalidated = coord.check_runtime_environment().await.expect("check env");
        assert!(invalidated);
        assert!(!lockdown.is_active());
        assert_eq!(lockdown.disable_count(), 1);
        let state = coord.current_session().await.unwrap().session.state;
        assert_eq!(state, SessionState::Invalidated);
    }

    #[tokio::test]
    async fn asymmetric_exam2_token_and_x25519_v2_bundle_with_receipt_and_check() {
        let tmp = tempfile::tempdir().expect("tempdir");

        // Organizer generates Ed25519 signing keypair + X25519 bundle keypair
        let ed_signing = SigningKey::generate(&mut OsRng);
        let ed_verifying_b64 = encode_key_base64(ed_signing.verifying_key().as_bytes());

        let x_secret = X25519StaticSecret::random_from_rng(OsRng);
        let x_pub = X25519PublicKey::from(&x_secret);
        let x_pub_b64 = encode_key_base64(x_pub.as_bytes());

        let lockdown = Arc::new(DryRunLockdownProvider::new());
        let opts = CoordinatorOptions {
            bundle_public_key_base64: Some(x_pub_b64),
            token_verifying_key_base64: Some(ed_verifying_b64),
            enforce_lockdown: true,
            enforce_anti_vm: false,
            ..CoordinatorOptions::default()
        };
        let coord = SessionCoordinator::with_options(
            tmp.path(),
            opts,
            Arc::new(LocalOfflineServer::default()),
            Arc::new(AllowAllProbe),
            lockdown.clone(),
        )
        .expect("coord");

        let now = Utc::now();
        let payload = SignedTokenPayload {
            token_id: Uuid::new_v4(),
            exam_id: "PY301-ASYM".into(),
            exam_title: "Asymmetric Python Exam".into(),
            language: ExamLanguage::Python,
            candidate_id: "sara-42".into(),
            candidate_name: "Sara".into(),
            source_filename: "solution.py".into(),
            prompt_filename: "QUESTIONS.md".into(),
            duration_secs: 1800,
            packaging_order: vec!["solution.py".into(), "QUESTIONS.md".into()],
            dependencies: vec![],
            scheduled_start: Some(now - ChronoDuration::minutes(5)),
            scheduled_end: Some(now + ChronoDuration::hours(2)),
            issued_at: now - ChronoDuration::minutes(10),
            expires_at: now + ChronoDuration::hours(1),
            allow_recovery: false,
            required_build_id: None,
        };
        let exam2_token =
            sign_token_ed25519(&payload, &ed_signing.to_bytes()).expect("sign EXAM2 token");

        let start_resp = coord
            .handle_request(RequestEnvelope::new(Request::Start {
                token: exam2_token,
                candidate_id: None,
                accept_lockdown: true,
            }))
            .await;
        let ws = match start_resp.payload {
            Response::Started(snap) => PathBuf::from(snap.workspace_path.unwrap()),
            other => panic!("expected Started, got {other:?}"),
        };

        fs::write(ws.join("solution.py"), b"print('asymmetric ok')\n").expect("write solution");

        // Offline pre-submission Check
        let check_resp = coord
            .handle_request(RequestEnvelope::new(Request::Check))
            .await;
        match check_resp.payload {
            Response::CheckResult(report) => {
                assert_eq!(report.exam_id, "PY301-ASYM");
                assert_eq!(report.files.len(), 2);
                assert!(report.files.iter().all(|f| f.exists && f.non_empty));
                assert!(report.ready_to_submit);
            }
            other => panic!("expected CheckResult, got {other:?}"),
        }

        // Submit produces v2 X25519 bundle + receipt code + receipt file
        let submit_resp = coord
            .handle_request(RequestEnvelope::new(Request::Submit))
            .await;
        let (bundle_path, receipt_code) = match submit_resp.payload {
            Response::Submitted {
                bundle_path,
                receipt_code,
                ..
            } => (
                PathBuf::from(bundle_path.expect("bundle_path")),
                receipt_code.expect("receipt_code"),
            ),
            other => panic!("expected Submitted, got {other:?}"),
        };
        assert!(receipt_code.starts_with("RCPT-"));
        assert!(tmp
            .path()
            .join("workspaces")
            .join("receipt_PY301-ASYM.txt")
            .exists());

        // Verify v2 hybrid decryption with organizer's X25519 private key
        let persisted = coord.current_session().await.unwrap();
        assert_eq!(persisted.session.receipt_code(), Some(receipt_code.as_str()));
        let encrypted = fs::read(&bundle_path).expect("read bundle");
        assert_eq!(encrypted[0], BUNDLE_FORMAT_VERSION_V2);
        let zip_bytes = decrypt_bundle_x25519(
            &x_secret.to_bytes(),
            &encrypted,
            &bundle_aad(&persisted.session),
        )
        .expect("v2 decrypt");
        let mut zip = ZipArchive::new(Cursor::new(zip_bytes)).unwrap();
        let manifest: BundleManifest =
            serde_json::from_reader(zip.by_name("manifest.json").unwrap()).unwrap();
        assert_eq!(manifest.candidate_id, "sara-42");
        assert_eq!(manifest.files[0].relative_path, "solution.py");
        assert!(!manifest.build_id.is_empty());
        assert_eq!(manifest.service_binary_sha256.len(), 64);
        assert_eq!(manifest.pipeline_digest.len(), 64);
        assert!(manifest.audit_log_included);
        assert!(manifest.audit_log_sha256.is_some());
        assert!(zip.by_name("audit.jsonl").is_ok());

        clear_readonly_recursive(&ws);
    }

    #[tokio::test]
    async fn get_results_verifies_ed25519_caches_history_and_filters() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let ed_signing = SigningKey::generate(&mut OsRng);
        let ed_verifying_b64 = encode_key_base64(ed_signing.verifying_key().as_bytes());

        let opts = CoordinatorOptions {
            token_verifying_key_base64: Some(ed_verifying_b64),
            ..CoordinatorOptions::default()
        };
        let coord = SessionCoordinator::with_options(
            tmp.path(),
            opts,
            Arc::new(LocalOfflineServer::default()),
            Arc::new(AllowAllProbe),
            Arc::new(DryRunLockdownProvider::new()),
        )
        .expect("coord");

        let rec = ExamResultRecord {
            result_id: Uuid::new_v4(),
            exam_id: "PY101".into(),
            exam_title: "Python Midterm".into(),
            candidate_id: "stu-42".into(),
            candidate_name: "Sara".into(),
            receipt_code: Some("RCPT-ABCD1234".into()),
            score: 95.0,
            max_score: 100.0,
            passed: true,
            status_label: "PASSED".into(),
            feedback: "Great work!".into(),
            graded_at: Utc::now(),
            viewed_at: None,
        };
        let signed = sign_result_ed25519(&rec, &ed_signing.to_bytes()).expect("sign result");
        let import_file = tmp.path().join("stu-42_PY101.examresult");
        fs::write(&import_file, serde_json::to_vec_pretty(&signed).unwrap()).unwrap();

        // First call imports, verifies signature, persists to history, returns from_history == false
        let r1 = coord
            .handle_request(RequestEnvelope::new(Request::GetResults {
                exam_id: None,
                receipt_code: None,
                import_path: Some(import_file.to_string_lossy().into_owned()),
            }))
            .await;
        match r1.payload {
            Response::Results(list) => {
                assert_eq!(list.len(), 1);
                assert!(!list[0].from_history);
                assert!(list[0].viewed_at.is_some());
                assert_eq!(list[0].score, 95.0);
            }
            other => panic!("expected Results, got {other:?}"),
        }

        // Remove original import file; second call serves from persistent local history!
        fs::remove_file(&import_file).unwrap();
        let r2 = coord
            .handle_request(RequestEnvelope::new(Request::GetResults {
                exam_id: Some("PY101".into()),
                receipt_code: Some("rcpt-abcd1234".into()),
                import_path: None,
            }))
            .await;
        match r2.payload {
            Response::Results(list) => {
                assert_eq!(list.len(), 1);
                assert!(list[0].from_history);
            }
            other => panic!("expected cached Results, got {other:?}"),
        }

        // Non-matching filter returns empty list
        let r3 = coord
            .handle_request(RequestEnvelope::new(Request::GetResults {
                exam_id: Some("OTHER-EXAM".into()),
                receipt_code: None,
                import_path: None,
            }))
            .await;
        match r3.payload {
            Response::Results(list) => assert!(list.is_empty()),
            other => panic!("expected empty Results, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn signed_hmac_token_provisions_language_agnostic_workspace_and_ordered_bundle() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let signing_key = generate_key();
        let signing_key_b64 = encode_key_base64(&signing_key);
        let bundle_key = generate_key();
        let bundle_key_b64 = encode_key_base64(&bundle_key);

        let lockdown = Arc::new(DryRunLockdownProvider::new());
        let opts = CoordinatorOptions {
            bundle_key_base64: Some(bundle_key_b64),
            token_signing_key_base64: Some(signing_key_b64),
            enforce_lockdown: true,
            enforce_anti_vm: false,
            ..CoordinatorOptions::default()
        };
        let coord = SessionCoordinator::with_options(
            tmp.path(),
            opts,
            Arc::new(LocalOfflineServer::default()),
            Arc::new(AllowAllProbe),
            lockdown.clone(),
        )
        .expect("coord");

        let exams_resp = coord
            .handle_request(RequestEnvelope::new(Request::ListExams))
            .await;
        match exams_resp.payload {
            Response::Exams(list) => assert!(!list.is_empty()),
            other => panic!("expected Exams, got {other:?}"),
        }

        let now = Utc::now();
        let payload = SignedTokenPayload {
            token_id: Uuid::new_v4(),
            exam_id: "PY202-FINAL".into(),
            exam_title: "Python Data Science Final".into(),
            language: ExamLanguage::Python,
            candidate_id: "alice-99".into(),
            candidate_name: "Alice".into(),
            source_filename: "solution.py".into(),
            prompt_filename: "QUESTIONS.md".into(),
            duration_secs: 1800,
            packaging_order: vec!["solution.py".into(), "QUESTIONS.md".into()],
            dependencies: vec![],
            scheduled_start: Some(now - ChronoDuration::minutes(5)),
            scheduled_end: Some(now + ChronoDuration::hours(2)),
            issued_at: now - ChronoDuration::minutes(10),
            expires_at: now + ChronoDuration::hours(1),
            allow_recovery: false,
            required_build_id: None,
        };
        let signed = sign_token(&payload, &signing_key).expect("sign");

        let start_resp = coord
            .handle_request(RequestEnvelope::new(Request::Start {
                token: signed,
                candidate_id: None,
                accept_lockdown: true,
            }))
            .await;
        let ws = match start_resp.payload {
            Response::Started(snap) => {
                assert_eq!(snap.candidate_id.as_deref(), Some("alice-99"));
                assert_eq!(snap.language, "python");
                assert!(snap.lockdown_active);
                PathBuf::from(snap.workspace_path.unwrap())
            }
            other => panic!("expected Started, got {other:?}"),
        };

        fs::write(ws.join("solution.py"), b"print(42)\n").expect("write solution");

        let submit_resp = coord
            .handle_request(RequestEnvelope::new(Request::Submit))
            .await;
        let bundle_path = match submit_resp.payload {
            Response::Submitted {
                bundle_path,
                bundle_hash,
                receipt_code,
                ..
            } => {
                assert!(bundle_hash.is_some());
                assert!(receipt_code.as_deref().unwrap().starts_with("RCPT-"));
                PathBuf::from(bundle_path.expect("bundle_path"))
            }
            other => panic!("expected Submitted, got {other:?}"),
        };

        assert!(!lockdown.is_active());
        assert_eq!(lockdown.disable_count(), 1);
        assert!(bundle_path.to_string_lossy().ends_with(".exambundle"));

        let persisted = coord.current_session().await.unwrap();
        let encrypted = fs::read(&bundle_path).expect("read bundle");
        let zip_bytes =
            decrypt_bundle(&bundle_key, &encrypted, &bundle_aad(&persisted.session)).unwrap();
        let mut zip = ZipArchive::new(Cursor::new(zip_bytes)).unwrap();
        let manifest: BundleManifest =
            serde_json::from_reader(zip.by_name("manifest.json").unwrap()).unwrap();
        assert_eq!(manifest.candidate_id, "alice-99");
        assert_eq!(manifest.language, "python");
        assert_eq!(manifest.files[0].relative_path, "solution.py");
        assert_eq!(manifest.files[1].relative_path, "QUESTIONS.md");

        clear_readonly_recursive(&ws);
    }

    #[tokio::test]
    async fn startup_recovery_invalidates_and_unlocks_when_recovery_disallowed() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let lockdown = Arc::new(DryRunLockdownProvider::new());
        let server = Arc::new(LocalOfflineServer::new(3600, false));
        let opts = CoordinatorOptions {
            enforce_lockdown: true,
            enforce_anti_vm: false,
            ..CoordinatorOptions::default()
        };

        let coord1 = SessionCoordinator::with_options(
            tmp.path(),
            opts.clone(),
            server.clone(),
            Arc::new(AllowAllProbe),
            lockdown.clone(),
        )
        .expect("coord1");
        let resp = coord1
            .handle_request(RequestEnvelope::new(Request::Start {
                token: "ENDTASK-TOKEN-01".into(),
                candidate_id: Some("student-kill".into()),
                accept_lockdown: true,
            }))
            .await;
        assert!(matches!(resp.payload, Response::Started(_)));
        assert!(lockdown.is_active());

        let coord2 = SessionCoordinator::with_options(
            tmp.path(),
            opts,
            server,
            Arc::new(AllowAllProbe),
            lockdown.clone(),
        )
        .expect("coord2");
        assert!(!lockdown.is_active());
        assert_eq!(lockdown.disable_count(), 1);

        let status = coord2
            .handle_request(RequestEnvelope::new(Request::Status))
            .await;
        match status.payload {
            Response::Status(snap) => {
                assert_eq!(snap.status, SessionStatusDto::Invalidated);
                assert!(!snap.lockdown_active);
            }
            other => panic!("expected Invalidated status, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn monotonic_background_timer_auto_finalizes_freezes_and_unlocks_on_expiry() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let server = Arc::new(LocalOfflineServer::new(1, true));
        let lockdown = Arc::new(DryRunLockdownProvider::new());
        let opts = CoordinatorOptions {
            enforce_lockdown: true,
            enforce_anti_vm: false,
            ..CoordinatorOptions::default()
        };
        let coord = Arc::new(
            SessionCoordinator::with_options(
                tmp.path(),
                opts,
                server,
                Arc::new(AllowAllProbe),
                lockdown.clone(),
            )
            .expect("coord"),
        );

        let (tx, rx) = watch::channel(false);
        let monitor = coord.spawn_expiration_monitor(Duration::from_millis(100), rx);

        let start_resp = coord
            .handle_request(RequestEnvelope::new(Request::Start {
                token: "EXPIRE-AUTO-0001".into(),
                candidate_id: Some("student-exp".into()),
                accept_lockdown: true,
            }))
            .await;

        let workspace_path = match start_resp.payload {
            Response::Started(snap) => PathBuf::from(snap.workspace_path.unwrap()),
            other => panic!("expected Started, got {other:?}"),
        };

        fs::write(
            workspace_path.join("solution.py"),
            b"# candidate solution v1\n",
        )
        .expect("edit");

        tokio::time::sleep(Duration::from_millis(1600)).await;

        let persisted = coord.current_session().await.expect("persisted session");
        assert_eq!(persisted.session.state, SessionState::Finalized);
        assert!(persisted
            .session
            .receipt_code()
            .is_some_and(|c| c.starts_with("RCPT-")));
        assert!(!lockdown.is_active());
        assert_eq!(lockdown.disable_count(), 1);

        let bundle_path = PathBuf::from(persisted.bundle_path.expect("bundle path"));
        assert!(bundle_path.exists());
        assert!(fs::metadata(workspace_path.join("solution.py"))
            .unwrap()
            .permissions()
            .readonly());

        let key = coord.bundle_key().await;
        let encrypted = fs::read(&bundle_path).expect("read encrypted bundle");
        let zip_bytes =
            decrypt_bundle(&key, &encrypted, &bundle_aad(&persisted.session)).expect("decrypt");
        let mut zip = ZipArchive::new(Cursor::new(zip_bytes)).expect("open zip");
        let mut content = String::new();
        std::io::Read::read_to_string(&mut zip.by_name("solution.py").unwrap(), &mut content)
            .unwrap();
        assert_eq!(content, "# candidate solution v1\n");

        let audit_path = coord.audit_log_path().await;
        let verified_count = AuditLog::verify_chain(&audit_path).expect("verify audit chain");
        assert!(verified_count >= 9);

        clear_readonly_recursive(&workspace_path);
        let _ = tx.send(true);
        let _ = monitor.await;
    }

    #[tokio::test]
    async fn required_build_id_mismatch_is_rejected_with_version_mismatch() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let ed_signing = SigningKey::generate(&mut OsRng);
        let ed_verifying_b64 = encode_key_base64(ed_signing.verifying_key().as_bytes());

        let opts = CoordinatorOptions {
            token_verifying_key_base64: Some(ed_verifying_b64),
            ..CoordinatorOptions::default()
        };
        let coord = SessionCoordinator::with_options(
            tmp.path(),
            opts,
            Arc::new(LocalOfflineServer::default()),
            Arc::new(AllowAllProbe),
            Arc::new(DryRunLockdownProvider::new()),
        )
        .expect("coord");

        let now = Utc::now();
        let payload = SignedTokenPayload {
            token_id: Uuid::new_v4(),
            exam_id: "PY900-OFFICIAL".into(),
            exam_title: "Official Build Enforced Exam".into(),
            language: ExamLanguage::Python,
            candidate_id: "stu-1".into(),
            candidate_name: "Student".into(),
            source_filename: "solution.py".into(),
            prompt_filename: "QUESTIONS.md".into(),
            duration_secs: 1800,
            packaging_order: vec!["solution.py".into(), "QUESTIONS.md".into()],
            dependencies: vec![],
            scheduled_start: Some(now - ChronoDuration::minutes(5)),
            scheduled_end: Some(now + ChronoDuration::hours(2)),
            issued_at: now - ChronoDuration::minutes(10),
            expires_at: now + ChronoDuration::hours(1),
            allow_recovery: false,
            required_build_id: Some("OFFICIAL-v9.9.9-deadbeef".into()),
        };
        let token = sign_token_ed25519(&payload, &ed_signing.to_bytes()).expect("sign");

        let resp = coord
            .handle_request(RequestEnvelope::new(Request::Start {
                token,
                candidate_id: None,
                accept_lockdown: true,
            }))
            .await;
        match resp.payload {
            Response::Error { code, message } => {
                assert_eq!(code, ProtocolErrorCode::VersionMismatch);
                assert!(message.contains("exam-cli update"));
            }
            other => panic!("expected VersionMismatch, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn mid_exam_local_ai_and_sustained_gpu_anomaly_invalidate_session() {
        // Case 1: Mid-exam Local AI detected
        {
            let tmp = tempfile::tempdir().expect("tempdir");
            let probe = Arc::new(MockEnvironmentProbe::allow());
            let lockdown = Arc::new(DryRunLockdownProvider::new());
            let opts = CoordinatorOptions {
                enforce_lockdown: true,
                enforce_anti_vm: true,
                ..CoordinatorOptions::default()
            };
            let coord = SessionCoordinator::with_options(
                tmp.path(),
                opts,
                Arc::new(LocalOfflineServer::default()),
                probe.clone(),
                lockdown.clone(),
            )
            .expect("coord");

            let resp = coord
                .handle_request(RequestEnvelope::new(Request::Start {
                    token: "LOCAL-AI-TEST-01".into(),
                    candidate_id: Some("stu-ai".into()),
                    accept_lockdown: true,
                }))
                .await;
            assert!(matches!(resp.payload, Response::Started(_)));

            probe.set_violations(vec![EnvironmentViolation::LocalAi(
                "Ollama listening on 127.0.0.1:11434".into(),
            )]);
            assert!(coord.check_runtime_environment().await.unwrap());
            let persisted = coord.current_session().await.unwrap();
            assert_eq!(persisted.session.state, SessionState::Invalidated);
            assert!(persisted.attestation.unwrap().local_ai_detected);
            assert!(!lockdown.is_active());
        }

        // Case 2: Mid-exam sustained GPU+VRAM anomaly warns at 50% and terminates at 100%
        {
            let tmp = tempfile::tempdir().expect("tempdir");
            let gpu_probe = Arc::new(MockGpuProbe::new(Some(GpuSample {
                gpu_util_percent: 10,
                vram_used_mib: 500,
                vram_total_mib: 8192,
                top_compute_process: None,
            })));
            let lockdown = Arc::new(DryRunLockdownProvider::new());
            let opts = CoordinatorOptions {
                enforce_lockdown: true,
                enforce_anti_vm: false,
                gpu_sustained_limit_secs: 2,
                ..CoordinatorOptions::default()
            };
            let coord = SessionCoordinator::with_all_providers(
                tmp.path(),
                opts,
                Arc::new(LocalOfflineServer::default()),
                Arc::new(AllowAllProbe),
                lockdown.clone(),
                gpu_probe.clone(),
            )
            .expect("coord");

            let resp = coord
                .handle_request(RequestEnvelope::new(Request::Start {
                    token: "GPU-ANOM-TEST-01".into(),
                    candidate_id: Some("stu-gpu".into()),
                    accept_lockdown: true,
                }))
                .await;
            assert!(matches!(resp.payload, Response::Started(_)));

            // First sample captures baseline (500 MiB)
            assert_eq!(
                coord.check_gpu_anomaly().await.unwrap(),
                GpuMonitorAction::None
            );

            // Switch to sustained anomalous load (90% GPU + 4000 MiB VRAM)
            gpu_probe.set_sample(Some(GpuSample {
                gpu_util_percent: 90,
                vram_used_mib: 4000,
                vram_total_mib: 8192,
                top_compute_process: Some("python.exe".into()),
            }));
            // 1st anomalous tick (1s >= 50% of 2s) -> Warning
            assert!(matches!(
                coord.check_gpu_anomaly().await.unwrap(),
                GpuMonitorAction::Warning(_)
            ));
            // 2nd anomalous tick (2s >= 100% of 2s) -> Terminate
            assert!(matches!(
                coord.check_gpu_anomaly().await.unwrap(),
                GpuMonitorAction::Terminate(_)
            ));

            let persisted = coord.current_session().await.unwrap();
            assert_eq!(persisted.session.state, SessionState::Invalidated);
            assert!(persisted.attestation.unwrap().gpu_anomaly_detected);
            assert!(!lockdown.is_active());
        }
    }
}
