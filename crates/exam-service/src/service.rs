//! Service configuration, shared cross-platform runtime loop, and Windows Service
//! Control Manager (SCM) integration.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use exam_domain::ScheduledExam;
use exam_protocol::default_ipc_endpoint;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::watch;
use tracing::{error, info};

use crate::coordinator::{
    CoordinatorError, CoordinatorOptions, ExamServerClient, LocalOfflineServer, SessionCoordinator,
};
use crate::ipc::{run_ipc_server, IpcError};
use crate::platform::{default_platform_lockdown, DryRunLockdownProvider, LockdownProvider};
use crate::security::{
    default_platform_probe, AllowAllProbe, EnvironmentProbe, GpuProbe, NoopGpuProbe,
    NvidiaSmiGpuProbe, DEFAULT_GPU_SUSTAINED_LIMIT_SECS,
};

fn default_true() -> bool {
    true
}

fn default_gpu_limit() -> u64 {
    DEFAULT_GPU_SUSTAINED_LIMIT_SECS
}

/// Registered Windows Service name.
pub const SERVICE_NAME: &str = "ExamCliService";

/// Default tick interval (in milliseconds) for the background expiration timer.
pub const DEFAULT_TIMER_TICK_MS: u64 = 500;

/// Errors returned while loading configuration or running the service runtime.
#[derive(Debug, Error)]
pub enum ServiceError {
    #[error("failed to read configuration file '{path}': {source}")]
    ConfigRead {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to parse configuration JSON '{path}': {source}")]
    ConfigParse {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },

    #[error("coordinator error: {0}")]
    Coordinator(#[from] CoordinatorError),

    #[error("IPC server error: {0}")]
    Ipc(#[from] IpcError),

    #[error("Windows SCM error: {0}")]
    Scm(String),

    #[error("release build security policy violation: {0}")]
    ReleaseSecurityViolation(String),
}

/// JSON-serializable runtime configuration for `exam-service`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ServiceConfig {
    /// Root directory for `state/`, `logs/`, `bundles/`, `results/`, and fallback `workspaces/`.
    pub data_dir: PathBuf,
    /// Optional explicit workspace root (`C:\ExamWorkspace`, `/var/lib/exam-cli/workspaces`, `/Users/Shared/ExamWorkspace`).
    pub workspace_root: Option<PathBuf>,
    /// IPC endpoint (Windows Named Pipe on Windows, Unix Domain Socket on Linux/macOS).
    pub pipe_name: String,
    /// Optional central exam server URL (used when `offline_demo_mode == false`).
    pub server_url: Option<String>,
    /// Whether to use the built-in offline/demo server adapter.
    pub offline_demo_mode: bool,
    /// Optional Base64-encoded 32-byte legacy symmetric AES-256-GCM key for v1 submission bundles.
    pub bundle_key_base64: Option<String>,
    /// Optional Base64-encoded 32-byte organizer X25519 public key for v2 hybrid submission bundles.
    pub bundle_public_key_base64: Option<String>,
    /// Optional Base64-encoded legacy HMAC-SHA256 key for verifying v1 `EXAM1.*` tokens.
    pub token_signing_key_base64: Option<String>,
    /// Optional Base64-encoded 32-byte organizer Ed25519 public key for verifying v2 `EXAM2.*` tokens and signed results.
    pub token_verifying_key_base64: Option<String>,
    /// Background expiration & environment monitor polling interval in milliseconds.
    pub timer_tick_ms: u64,
    /// Whether to enforce OS Firewall, USB, and Bluetooth lockdown during active exams.
    pub enforce_lockdown: bool,
    /// Whether to enforce Anti-VM, Anti-Sandbox, and Anti-RDP/Remote-Control checks.
    pub enforce_anti_vm: bool,
    /// Whether to automatically open the primary source file when an exam starts.
    pub auto_open_source_file: bool,
    /// Whether to clear the OS clipboard when an exam starts.
    pub clear_clipboard_on_start: bool,
    /// Whether to continuously block/clear the OS clipboard throughout a running exam.
    #[serde(default = "default_true")]
    pub block_clipboard_during_exam: bool,
    /// Sustained high-GPU + high-VRAM duration (seconds) before terminating an exam (default: 1200s = 20m).
    #[serde(default = "default_gpu_limit")]
    pub gpu_sustained_limit_secs: u64,
    /// Scheduled exams advertised via `Request::ListExams`.
    pub scheduled_exams: Vec<ScheduledExam>,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        let (data_dir, workspace_root) = default_platform_paths();

        Self {
            data_dir,
            workspace_root,
            pipe_name: default_ipc_endpoint().to_string(),
            server_url: None,
            offline_demo_mode: true,
            bundle_key_base64: None,
            bundle_public_key_base64: None,
            token_signing_key_base64: None,
            token_verifying_key_base64: None,
            timer_tick_ms: DEFAULT_TIMER_TICK_MS,
            enforce_lockdown: true,
            enforce_anti_vm: true,
            auto_open_source_file: true,
            clear_clipboard_on_start: true,
            block_clipboard_during_exam: true,
            gpu_sustained_limit_secs: DEFAULT_GPU_SUSTAINED_LIMIT_SECS,
            scheduled_exams: Vec::new(),
        }
    }
}

fn default_platform_paths() -> (PathBuf, Option<PathBuf>) {
    #[cfg(windows)]
    {
        (
            PathBuf::from(r"C:\ProgramData\ExamCli"),
            Some(PathBuf::from(r"C:\ExamWorkspace")),
        )
    }
    #[cfg(target_os = "macos")]
    {
        (
            PathBuf::from("/Library/Application Support/ExamCli"),
            Some(PathBuf::from("/Users/Shared/ExamWorkspace")),
        )
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        (
            PathBuf::from("/var/lib/exam-cli"),
            Some(PathBuf::from("/var/lib/exam-cli/workspaces")),
        )
    }
    #[cfg(not(any(windows, unix)))]
    {
        (PathBuf::from("./exam-data"), None)
    }
}

impl ServiceConfig {
    /// Loads [`ServiceConfig`] from a JSON file, filling any omitted fields with defaults.
    pub fn load_from_file(path: &Path) -> Result<Self, ServiceError> {
        let content = fs::read_to_string(path).map_err(|source| ServiceError::ConfigRead {
            path: path.to_path_buf(),
            source,
        })?;
        let config: Self =
            serde_json::from_str(&content).map_err(|source| ServiceError::ConfigParse {
                path: path.to_path_buf(),
                source,
            })?;
        Ok(config)
    }

    /// Enforces non-bypassable security invariants in `--release` builds:
    /// forces `offline_demo_mode = false`, `enforce_lockdown = true`, `enforce_anti_vm = true`,
    /// and `clear_clipboard_on_start = true`, and refuses startup unless both asymmetric
    /// public keys (`token_verifying_key_base64` and `bundle_public_key_base64`) are configured.
    ///
    /// In debug builds (`cfg(debug_assertions)`), this is a no-op so local development and
    /// tests remain ergonomic.
    pub fn enforce_release_hardening(&mut self) -> Result<(), ServiceError> {
        #[cfg(not(debug_assertions))]
        {
            self.offline_demo_mode = false;
            self.enforce_lockdown = true;
            self.enforce_anti_vm = true;
            self.clear_clipboard_on_start = true;
            self.block_clipboard_during_exam = true;

            let has_verifying_key = self
                .token_verifying_key_base64
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
            let has_bundle_pub = self
                .bundle_public_key_base64
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());

            if !has_verifying_key || !has_bundle_pub {
                return Err(ServiceError::ReleaseSecurityViolation(
                    "release builds require both 'token_verifying_key_base64' (Ed25519) and 'bundle_public_key_base64' (X25519) in config.json".to_string(),
                ));
            }
        }
        Ok(())
    }

    /// Converts service configuration into [`CoordinatorOptions`].
    pub fn to_coordinator_options(&self) -> CoordinatorOptions {
        CoordinatorOptions {
            workspace_root: self.workspace_root.clone(),
            server_url: self.server_url.clone(),
            bundle_key_base64: self.bundle_key_base64.clone(),
            bundle_public_key_base64: self.bundle_public_key_base64.clone(),
            token_signing_key_base64: self.token_signing_key_base64.clone(),
            token_verifying_key_base64: self.token_verifying_key_base64.clone(),
            offline_demo_mode: self.offline_demo_mode,
            enforce_lockdown: self.enforce_lockdown,
            enforce_anti_vm: self.enforce_anti_vm,
            auto_open_source_file: self.auto_open_source_file,
            clear_clipboard_on_start: self.clear_clipboard_on_start,
            block_clipboard_during_exam: self.block_clipboard_during_exam,
            gpu_sustained_limit_secs: self.gpu_sustained_limit_secs,
            scheduled_exams: self.scheduled_exams.clone(),
        }
    }
}

/// Runs the core service runtime (coordinator + background monitor + IPC server)
/// using the default [`LocalOfflineServer`] and platform providers selected by `config`.
pub async fn run_service_runtime(
    mut config: ServiceConfig,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), ServiceError> {
    config.enforce_release_hardening()?;
    let server: Arc<dyn ExamServerClient> = Arc::new(LocalOfflineServer::default());
    run_service_runtime_with_server(config, server, shutdown_rx).await
}

/// Runs the core service runtime with an explicitly supplied [`ExamServerClient`].
pub async fn run_service_runtime_with_server(
    mut config: ServiceConfig,
    server: Arc<dyn ExamServerClient>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), ServiceError> {
    config.enforce_release_hardening()?;
    let env_probe: Arc<dyn EnvironmentProbe> = if config.enforce_anti_vm {
        default_platform_probe()
    } else {
        Arc::new(AllowAllProbe)
    };
    let lockdown: Arc<dyn LockdownProvider> = if config.enforce_lockdown {
        default_platform_lockdown()
    } else {
        Arc::new(DryRunLockdownProvider::new())
    };
    let gpu_probe: Arc<dyn GpuProbe> = if config.enforce_anti_vm {
        Arc::new(NvidiaSmiGpuProbe)
    } else {
        Arc::new(NoopGpuProbe)
    };
    run_service_runtime_with_all_providers(
        config,
        server,
        env_probe,
        lockdown,
        gpu_probe,
        shutdown_rx,
    )
    .await
}

/// Runs the core service runtime with explicitly injected server, environment probe,
/// and lockdown provider (uses `NoopGpuProbe`; ideal for deterministic integration tests).
pub async fn run_service_runtime_with_providers(
    config: ServiceConfig,
    server: Arc<dyn ExamServerClient>,
    env_probe: Arc<dyn EnvironmentProbe>,
    lockdown: Arc<dyn LockdownProvider>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), ServiceError> {
    run_service_runtime_with_all_providers(
        config,
        server,
        env_probe,
        lockdown,
        Arc::new(NoopGpuProbe),
        shutdown_rx,
    )
    .await
}

/// Runs the core service runtime with all platform providers explicitly injected.
pub async fn run_service_runtime_with_all_providers(
    mut config: ServiceConfig,
    server: Arc<dyn ExamServerClient>,
    env_probe: Arc<dyn EnvironmentProbe>,
    lockdown: Arc<dyn LockdownProvider>,
    gpu_probe: Arc<dyn GpuProbe>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), ServiceError> {
    config.enforce_release_hardening()?;
    let options = config.to_coordinator_options();
    let coordinator = Arc::new(SessionCoordinator::with_all_providers(
        &config.data_dir,
        options,
        server,
        env_probe,
        lockdown,
        gpu_probe,
    )?);

    let tick = Duration::from_millis(config.timer_tick_ms.max(50));
    let monitor_handle = coordinator.spawn_expiration_monitor(tick, shutdown_rx.clone());

    info!(
        endpoint = %config.pipe_name,
        data_dir = %config.data_dir.display(),
        offline_demo_mode = config.offline_demo_mode,
        enforce_lockdown = config.enforce_lockdown,
        enforce_anti_vm = config.enforce_anti_vm,
        timer_tick_ms = config.timer_tick_ms,
        "exam-service runtime started"
    );

    let ipc_result = run_ipc_server(config.pipe_name, coordinator, shutdown_rx).await;

    if let Err(join_err) = monitor_handle.await {
        error!(error = %join_err, "Background expiration monitor task panicked");
    }

    ipc_result?;
    info!("exam-service runtime stopped cleanly");
    Ok(())
}

/// Runs `exam-service` under the Windows Service Control Manager (SCM).
#[cfg(windows)]
pub fn run_windows_service(config: ServiceConfig) -> Result<(), ServiceError> {
    use std::ffi::OsString;
    use std::sync::OnceLock;

    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::{define_windows_service, service_dispatcher};

    static STARTUP_CONFIG: OnceLock<ServiceConfig> = OnceLock::new();
    let _ = STARTUP_CONFIG.set(config);

    define_windows_service!(ffi_service_main, exam_service_main);

    fn exam_service_main(_arguments: Vec<OsString>) {
        if let Err(err) = run_scm_service() {
            error!(error = %err, "Windows service terminated with error");
        }
    }

    fn run_scm_service() -> Result<(), ServiceError> {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let status_handle =
            service_control_handler::register(SERVICE_NAME, move |control_event| {
                match control_event {
                    ServiceControl::Stop | ServiceControl::Shutdown => {
                        info!("Received SCM stop/shutdown control signal");
                        let _ = shutdown_tx.send(true);
                        ServiceControlHandlerResult::NoError
                    }
                    ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                    _ => ServiceControlHandlerResult::NotImplemented,
                }
            })
            .map_err(|e| ServiceError::Scm(e.to_string()))?;

        let set_status = |current_state: ServiceState,
                          controls_accepted: ServiceControlAccept,
                          exit_code: ServiceExitCode| {
            let _ = status_handle.set_service_status(ServiceStatus {
                service_type: ServiceType::OWN_PROCESS,
                current_state,
                controls_accepted,
                exit_code,
                checkpoint: 0,
                wait_hint: Duration::from_secs(10),
                process_id: None,
            });
        };

        set_status(
            ServiceState::StartPending,
            ServiceControlAccept::empty(),
            ServiceExitCode::Win32(0),
        );

        let config = STARTUP_CONFIG.get().cloned().unwrap_or_default();

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| ServiceError::Scm(format!("failed to build tokio runtime: {e}")))?;

        set_status(
            ServiceState::Running,
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            ServiceExitCode::Win32(0),
        );

        let run_result = runtime.block_on(run_service_runtime(config, shutdown_rx));

        set_status(
            ServiceState::StopPending,
            ServiceControlAccept::empty(),
            ServiceExitCode::Win32(0),
        );

        let exit_code = match &run_result {
            Ok(()) => ServiceExitCode::Win32(0),
            Err(_) => ServiceExitCode::ServiceSpecific(1),
        };

        set_status(
            ServiceState::Stopped,
            ServiceControlAccept::empty(),
            exit_code,
        );

        run_result
    }

    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
        .map_err(|e| ServiceError::Scm(e.to_string()))
}

#[cfg(not(windows))]
pub fn run_windows_service(_config: ServiceConfig) -> Result<(), ServiceError> {
    Err(ServiceError::Scm(
        "Windows SCM is only available on Windows; run directly or with --console on Unix"
            .to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_config_loads_partial_json_with_defaults() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg_path = tmp.path().join("service.json");
        fs::write(
            &cfg_path,
            r#"{
                "pipe_name": "\\\\.\\pipe\\CustomExamPipe",
                "timer_tick_ms": 250,
                "enforce_lockdown": false,
                "token_verifying_key_base64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            }"#,
        )
        .expect("write config");

        let cfg = ServiceConfig::load_from_file(&cfg_path).expect("load config");
        assert_eq!(cfg.pipe_name, r"\\.\pipe\CustomExamPipe");
        assert_eq!(cfg.timer_tick_ms, 250);
        assert!(cfg.offline_demo_mode);
        assert!(!cfg.enforce_lockdown);
        assert!(cfg.enforce_anti_vm);
        assert!(cfg.token_verifying_key_base64.is_some());
        assert!(cfg.bundle_public_key_base64.is_none());
    }
}
