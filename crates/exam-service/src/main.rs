//! Entry point for `exam-service`.
//!
//! Runs under Windows Service Control Manager (SCM) on Windows (or foreground
//! `--console` mode for local dev), and runs directly as a `systemd` / `launchd`
//! foreground daemon on Linux/macOS with graceful `SIGINT`/`SIGTERM` shutdown.

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use exam_service::service::{run_service_runtime, run_windows_service, ServiceConfig};
use tokio::sync::watch;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Default)]
struct CliArgs {
    console: bool,
    config_path: Option<PathBuf>,
    pipe_override: Option<String>,
    data_dir_override: Option<PathBuf>,
    workspace_root_override: Option<PathBuf>,
    #[cfg(debug_assertions)]
    no_lockdown: bool,
    #[cfg(debug_assertions)]
    allow_vm: bool,
    #[cfg(debug_assertions)]
    no_auto_open: bool,
    show_help: bool,
}

fn parse_args<I>(args: I) -> Result<CliArgs, String>
where
    I: IntoIterator<Item = String>,
{
    let mut parsed = CliArgs::default();
    let mut iter = args.into_iter();
    let _ = iter.next();

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--console" => parsed.console = true,
            #[cfg(debug_assertions)]
            "--no-lockdown" => parsed.no_lockdown = true,
            #[cfg(debug_assertions)]
            "--allow-vm" => parsed.allow_vm = true,
            #[cfg(debug_assertions)]
            "--no-auto-open" => parsed.no_auto_open = true,
            "--config" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "--config requires a <path> argument".to_string())?;
                parsed.config_path = Some(PathBuf::from(value));
            }
            "--pipe" | "--socket" => {
                let value = iter
                    .next()
                    .ok_or_else(|| format!("{arg} requires an endpoint argument"))?;
                parsed.pipe_override = Some(value);
            }
            "--data-dir" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "--data-dir requires a <path> argument".to_string())?;
                parsed.data_dir_override = Some(PathBuf::from(value));
            }
            "--workspace-root" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "--workspace-root requires a <path> argument".to_string())?;
                parsed.workspace_root_override = Some(PathBuf::from(value));
            }
            "-h" | "--help" => parsed.show_help = true,
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    Ok(parsed)
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .try_init();
}

fn print_usage() {
    eprintln!(
        "Usage: exam-service [--console] [--config <path>] [--pipe|--socket <endpoint>] [--data-dir <path>] [--workspace-root <path>] [--no-lockdown] [--allow-vm] [--no-auto-open]\n\
         \n\
         Options:\n\
           --console                Run in foreground console mode instead of Windows SCM\n\
           --config <path>          Load JSON ServiceConfig from <path>\n\
           --pipe / --socket <ep>   Override IPC endpoint (Named Pipe or Unix socket path)\n\
           --data-dir <path>        Override service data directory\n\
           --workspace-root <path>  Override candidate workspace root directory\n\
           --no-lockdown            Disable Firewall/USB/Bluetooth lockdown (dry-run mode for local dev)\n\
           --allow-vm               Disable Anti-VM / Anti-Sandbox / Anti-RDP checks (for local dev)\n\
           --no-auto-open           Do not auto-open the exam source file on start\n\
           -h, --help               Show this help message"
    );
}

fn run_foreground(config: ServiceConfig) -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            error!(error = %err, "Failed to initialize Tokio runtime");
            return ExitCode::FAILURE;
        }
    };

    let result = runtime.block_on(async move {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        tokio::spawn(async move {
            wait_for_shutdown_signal().await;
            info!("Shutdown signal received; stopping exam-service");
            let _ = shutdown_tx.send(true);
        });

        run_service_runtime(config, shutdown_rx).await
    });

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            error!(error = %err, "exam-service exited with error");
            ExitCode::FAILURE
        }
    }
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        let mut sigint = signal(SignalKind::interrupt()).ok();
        tokio::select! {
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
            _ = async {
                if let Some(ref mut s) = sigint {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
            _ = tokio::signal::ctrl_c() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn main() -> ExitCode {
    init_tracing();

    let args = match parse_args(env::args()) {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("error: {msg}");
            print_usage();
            return ExitCode::FAILURE;
        }
    };

    if args.show_help {
        print_usage();
        return ExitCode::SUCCESS;
    }

    let mut config = match &args.config_path {
        Some(path) => match ServiceConfig::load_from_file(path) {
            Ok(cfg) => cfg,
            Err(err) => {
                error!(error = %err, "Failed to load service configuration");
                return ExitCode::FAILURE;
            }
        },
        None => ServiceConfig::default(),
    };

    if let Some(pipe) = args.pipe_override {
        config.pipe_name = pipe;
    }
    if let Some(data_dir) = args.data_dir_override {
        config.data_dir = data_dir;
        if args.workspace_root_override.is_none() {
            config.workspace_root = None;
        }
    }
    if let Some(ws_root) = args.workspace_root_override {
        config.workspace_root = Some(ws_root);
    }
    #[cfg(debug_assertions)]
    {
        if args.no_lockdown {
            config.enforce_lockdown = false;
        }
        if args.allow_vm {
            config.enforce_anti_vm = false;
        }
        if args.no_auto_open {
            config.auto_open_source_file = false;
        }
    }

    if args.console || !cfg!(windows) {
        run_foreground(config)
    } else {
        match run_windows_service(config) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                error!(
                    error = %err,
                    "Failed to start Windows Service dispatcher (hint: pass --console for foreground mode)"
                );
                ExitCode::FAILURE
            }
        }
    }
}
