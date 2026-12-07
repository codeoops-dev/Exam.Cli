//! Candidate-facing CLI for `ExamCliService`.
//!
//! Architectural invariant: `exam-cli` holds NO exam state, timers, or security
//! logic. It is strictly a thin IPC client communicating with `exam-service` over
//! a Windows Named Pipe or Unix Domain Socket. Closing the CLI has zero impact
//! on an active exam.

mod client;
mod output;
mod updater;

use std::fs;
use std::io::{self, BufRead, Write};
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};
use exam_protocol::{
    default_ipc_endpoint, ProtocolErrorCode, Request, Response, SessionStatusDto,
};

use crate::client::{ClientError, IpcClient};
use crate::output::{
    render_client_error, render_response, render_results, render_update_error,
    render_update_outcome, render_watch_frame, ResultFormat,
};
use crate::updater::{run_update, UpdateOptions, DEFAULT_UPDATE_REPO};

/// Process exit codes for `exam-cli`.
pub const EXIT_OK: u8 = 0;
pub const EXIT_GENERAL_ERROR: u8 = 1;
pub const EXIT_INVALID_REQUEST: u8 = 2;
pub const EXIT_SERVICE_UNAVAILABLE: u8 = 3;
pub const EXIT_SESSION_STATE_ERROR: u8 = 4;
pub const EXIT_UNAUTHORIZED: u8 = 5;
pub const EXIT_ENVIRONMENT_BLOCKED: u8 = 6;
pub const EXIT_LOCKDOWN_FAILED: u8 = 7;

/// Prominent pre-start warning displayed when `--accept-lockdown` is not passed.
pub const LOCKDOWN_WARNING_BANNER: &str = "\
================================================================================
                        IMPORTANT EXAM LOCKDOWN WARNING
================================================================================
Starting this exam will enforce strict security controls on this machine:

  1. NETWORK & HARDWARE LOCKDOWN:
     All internet/network connections, USB storage devices, and Bluetooth will
     be BLOCKED for the entire duration of the exam.

  2. ENVIRONMENT VERIFICATION (ANTI-VM / SANDBOX / RDP):
     The exam will REFUSE to run inside virtual machines (Hyper-V, VMware,
     VirtualBox), Windows Sandbox, or Remote Desktop (RDP) / VPS sessions.

  3. ANTI-TAMPER & SINGLE-USE TOKEN:
     Force-closing (End Task) or tampering with ExamCliService will IMMEDIATELY
     FAIL / INVALIDATE your exam, with NO rollback and NO reuse of your
     one-time exam token.
================================================================================";

/// Candidate-facing CLI for listing, starting, monitoring, checking, recovering,
/// submitting exams, viewing graded results, and self-updating.
#[derive(Debug, Parser)]
#[command(
    name = "exam-cli",
    version,
    about = "Candidate-facing CLI for ExamCliService",
    long_about = "Thin IPC client for ExamCliService. All exam state, timers, and security enforcement live in the background service."
)]
pub struct Cli {
    /// IPC endpoint for ExamCliService (Windows Named Pipe or Unix Domain Socket).
    #[arg(
        long,
        alias = "socket",
        global = true,
        default_value = default_ipc_endpoint(),
        value_name = "ENDPOINT"
    )]
    pub pipe: String,

    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand, PartialEq, Eq)]
pub enum Command {
    /// List upcoming, active, and ended scheduled exams.
    Exams,

    /// Start an exam session with a valid single-use token.
    Start {
        /// Single-use exam start token provided by your proctor.
        #[arg(long, value_name = "TOKEN")]
        token: String,

        /// Optional candidate identifier.
        #[arg(long = "candidate", value_name = "ID")]
        candidate_id: Option<String>,

        /// Acknowledge and accept exam lockdown terms without interactive prompt.
        #[arg(long)]
        accept_lockdown: bool,

        /// Stay attached with a live ticking countdown after starting.
        #[arg(long)]
        watch: bool,
    },

    /// Show current exam session status, remaining time, and workspace path.
    Status {
        /// Stay attached with a live ticking countdown.
        #[arg(long)]
        watch: bool,
    },

    /// Show candidate-allowed exam metadata and instructions.
    Info,

    /// Check and recover session state after CLI reopen or interruption.
    Recover {
        /// Stay attached with a live ticking countdown after recovery.
        #[arg(long)]
        watch: bool,
    },

    /// Display a live ticking countdown for the active exam session.
    Watch,

    /// Run an offline pre-submission check on workspace files and syntax.
    Check,

    /// Submit the active exam session early.
    Submit,

    /// View graded exam results and local result history.
    Result {
        /// Filter results by exam ID.
        #[arg(long = "exam", value_name = "EXAM_ID")]
        exam_id: Option<String>,

        /// Filter results by submission receipt code.
        #[arg(long = "receipt", value_name = "RECEIPT_CODE")]
        receipt_code: Option<String>,

        /// Import a signed result file before displaying results.
        #[arg(long = "import", value_name = "FILE")]
        import_path: Option<String>,

        /// Output format for exam results.
        #[arg(long, value_enum, default_value_t = ResultFormat::Table)]
        format: ResultFormat,

        /// Write formatted results to a file instead of stdout.
        #[arg(long = "out", value_name = "FILE")]
        out: Option<String>,
    },

    /// Check for or install an official signed/checksum-verified `exam-cli` update.
    Update {
        /// Check for a newer version without downloading or replacing the binary.
        #[arg(long)]
        check: bool,

        /// GitHub repository (`owner/repo`) to query for releases.
        #[arg(long, default_value = DEFAULT_UPDATE_REPO, value_name = "OWNER/REPO")]
        repo: String,

        /// Custom release metadata JSON URL (overrides `--repo`).
        #[arg(long, value_name = "URL")]
        release_url: Option<String>,

        /// Reinstall even if the current version is already up to date.
        #[arg(long)]
        force: bool,
    },

    /// Verify connectivity with ExamCliService.
    Ping,
}

impl Command {
    /// Converts a parsed IPC CLI subcommand into an `exam_protocol::Request`.
    ///
    /// Returns `None` for local-only commands (`Update`).
    pub fn into_request(self) -> Option<Request> {
        match self {
            Command::Exams => Some(Request::ListExams),
            Command::Start {
                token,
                candidate_id,
                accept_lockdown,
                ..
            } => Some(Request::Start {
                token,
                candidate_id,
                accept_lockdown,
            }),
            Command::Status { .. } | Command::Watch => Some(Request::Status),
            Command::Info => Some(Request::Info),
            Command::Recover { .. } => Some(Request::Recover),
            Command::Check => Some(Request::Check),
            Command::Submit => Some(Request::Submit),
            Command::Result {
                exam_id,
                receipt_code,
                import_path,
                ..
            } => Some(Request::GetResults {
                exam_id,
                receipt_code,
                import_path,
            }),
            Command::Ping => Some(Request::Ping),
            Command::Update { .. } => None,
        }
    }
}

/// Returns `true` if the session status is terminal for live watch mode.
pub fn is_terminal_watch_status(status: SessionStatusDto) -> bool {
    matches!(
        status,
        SessionStatusDto::Idle
            | SessionStatusDto::Submitted
            | SessionStatusDto::Expired
            | SessionStatusDto::Finalized
            | SessionStatusDto::Invalidated
    )
}

/// Prints the lockdown warning banner and prompts the candidate to type `I AGREE` or `YES`.
///
/// Returns `Ok(true)` only if the user explicitly confirms; returns `Ok(false)` on any other
/// input or EOF so the single-use token is never consumed accidentally.
pub fn prompt_lockdown_confirmation<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
) -> io::Result<bool> {
    writeln!(writer, "{LOCKDOWN_WARNING_BANNER}")?;
    write!(
        writer,
        "Type 'I AGREE' (or 'YES') to confirm and start the exam, or anything else to cancel: "
    )?;
    writer.flush()?;

    let mut line = String::new();
    let bytes_read = reader.read_line(&mut line)?;
    if bytes_read == 0 {
        return Ok(false);
    }

    let normalized = line.trim().to_ascii_uppercase();
    Ok(matches!(normalized.as_str(), "I AGREE" | "YES"))
}

/// Maps a [`ProtocolErrorCode`] returned by `exam-service` to a process exit code.
pub fn exit_code_for_protocol_error(code: ProtocolErrorCode) -> ExitCode {
    let raw = match code {
        ProtocolErrorCode::InvalidRequest
        | ProtocolErrorCode::InvalidToken
        | ProtocolErrorCode::TokenConsumed
        | ProtocolErrorCode::VersionMismatch
        | ProtocolErrorCode::LockdownNotAccepted => EXIT_INVALID_REQUEST,
        ProtocolErrorCode::ServerUnreachable => EXIT_SERVICE_UNAVAILABLE,
        ProtocolErrorCode::SessionAlreadyActive
        | ProtocolErrorCode::NoActiveSession
        | ProtocolErrorCode::SessionInvalidated
        | ProtocolErrorCode::ExamNotOpenYet
        | ProtocolErrorCode::ExamWindowClosed => EXIT_SESSION_STATE_ERROR,
        ProtocolErrorCode::Unauthorized => EXIT_UNAUTHORIZED,
        ProtocolErrorCode::EnvironmentBlocked => EXIT_ENVIRONMENT_BLOCKED,
        ProtocolErrorCode::LockdownFailed => EXIT_LOCKDOWN_FAILED,
        ProtocolErrorCode::InternalError => EXIT_GENERAL_ERROR,
    };
    ExitCode::from(raw)
}

/// Maps a local or IPC [`ClientError`] to a process exit code.
pub fn exit_code_for_client_error(err: &ClientError) -> ExitCode {
    let raw = match err {
        ClientError::Validation(_) | ClientError::IncompatibleVersion { .. } => {
            EXIT_INVALID_REQUEST
        }
        ClientError::ServiceUnavailable { .. }
        | ClientError::ConnectTimeout { .. }
        | ClientError::IoTimeout { .. } => EXIT_SERVICE_UNAVAILABLE,
        ClientError::AccessDenied { .. } => EXIT_UNAUTHORIZED,
        ClientError::Protocol(_)
        | ClientError::RequestIdMismatch { .. }
        | ClientError::Io(_) => EXIT_GENERAL_ERROR,
        #[cfg(not(any(windows, unix)))]
        ClientError::UnsupportedPlatform => EXIT_GENERAL_ERROR,
    };
    ExitCode::from(raw)
}

async fn watch_session(client: &IpcClient, json_mode: bool) -> ExitCode {
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    let mut fallback_total_secs: Option<u64> = None;

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                if !json_mode {
                    eprintln!("\nDetached from live countdown. Your exam is still running safely in ExamCliService.");
                }
                return ExitCode::from(EXIT_OK);
            }
            _ = ticker.tick() => {
                match client.send_request(Request::Status).await {
                    Ok(envelope) => match &envelope.payload {
                        Response::Status(snapshot) => {
                            if fallback_total_secs.is_none() {
                                fallback_total_secs = snapshot.remaining_seconds;
                            }
                            if json_mode {
                                if let Ok(line) = serde_json::to_string(&envelope) {
                                    println!("{line}");
                                }
                            } else {
                                // Clear screen and move cursor home for a flicker-minimal live countdown.
                                print!("\x1B[2J\x1B[H");
                                println!("{}", render_watch_frame(snapshot, fallback_total_secs));
                                let _ = io::stdout().flush();
                            }

                            if is_terminal_watch_status(snapshot.status) {
                                return ExitCode::from(EXIT_OK);
                            }
                        }
                        Response::Error { code, .. } => {
                            let rendered = render_response(&envelope, json_mode);
                            if json_mode {
                                println!("{rendered}");
                            } else {
                                eprintln!("{rendered}");
                            }
                            return exit_code_for_protocol_error(*code);
                        }
                        _ => {
                            let rendered = render_response(&envelope, json_mode);
                            println!("{rendered}");
                            return ExitCode::from(EXIT_OK);
                        }
                    },
                    Err(err) => {
                        let rendered = render_client_error(&err, json_mode);
                        if json_mode {
                            println!("{rendered}");
                        } else {
                            eprintln!("{rendered}");
                        }
                        return exit_code_for_client_error(&err);
                    }
                }
            }
        }
    }
}

async fn handle_update(
    client: &IpcClient,
    options: UpdateOptions,
    json_mode: bool,
) -> ExitCode {
    // Guard: refuse to self-update while an exam session is actively running.
    if let Ok(envelope) = client.send_request(Request::Status).await {
        if let Response::Status(snapshot) = envelope.payload {
            if snapshot.status == SessionStatusDto::Running {
                let msg = "Cannot update exam-cli while an exam session is currently running. Finish and submit your exam first.";
                if json_mode {
                    println!(
                        "{}",
                        serde_json::json!({
                            "ok": false,
                            "error": {
                                "code": "session_already_active",
                                "message": msg
                            }
                        })
                    );
                } else {
                    eprintln!("Error [session_already_active]: {msg}");
                }
                return ExitCode::from(EXIT_SESSION_STATE_ERROR);
            }
        }
    }

    match run_update(&options).await {
        Ok(outcome) => {
            println!("{}", render_update_outcome(&outcome, json_mode));
            ExitCode::from(EXIT_OK)
        }
        Err(err) => {
            let rendered = render_update_error(&err, json_mode);
            if json_mode {
                println!("{rendered}");
            } else {
                eprintln!("{rendered}");
            }
            ExitCode::from(EXIT_GENERAL_ERROR)
        }
    }
}

async fn run(cli: Cli) -> ExitCode {
    let json_mode = cli.json;
    let client = IpcClient::with_pipe_name(cli.pipe);

    if let Command::Update {
        check,
        repo,
        release_url,
        force,
    } = cli.command
    {
        return handle_update(
            &client,
            UpdateOptions {
                check_only: check,
                repo,
                release_url,
                force,
            },
            json_mode,
        )
        .await;
    }

    if matches!(cli.command, Command::Watch) {
        return watch_session(&client, json_mode).await;
    }

    let watch_after = matches!(
        cli.command,
        Command::Start { watch: true, .. }
            | Command::Status { watch: true }
            | Command::Recover { watch: true }
    );

    let result_export_opts = match &cli.command {
        Command::Result { format, out, .. } => Some((*format, out.clone())),
        _ => None,
    };

    let command = match cli.command {
        Command::Start {
            token,
            candidate_id,
            accept_lockdown: false,
            watch,
        } => {
            let mut stdin = io::stdin().lock();
            let mut stderr = io::stderr().lock();
            match prompt_lockdown_confirmation(&mut stdin, &mut stderr) {
                Ok(true) => Command::Start {
                    token,
                    candidate_id,
                    accept_lockdown: true,
                    watch,
                },
                Ok(false) => {
                    if json_mode {
                        println!(
                            "{}",
                            serde_json::json!({
                                "ok": false,
                                "cancelled": true,
                                "message": "Exam start cancelled. Your one-time token was not consumed."
                            })
                        );
                    } else {
                        eprintln!("Exam start cancelled. Your one-time token was NOT consumed.");
                    }
                    return ExitCode::from(EXIT_OK);
                }
                Err(err) => {
                    let client_err = ClientError::Io(err);
                    let rendered = render_client_error(&client_err, json_mode);
                    if json_mode {
                        println!("{rendered}");
                    } else {
                        eprintln!("{rendered}");
                    }
                    return exit_code_for_client_error(&client_err);
                }
            }
        }
        other => other,
    };

    let request = match command.into_request() {
        Some(req) => req,
        None => return ExitCode::from(EXIT_OK),
    };

    match client.send_request(request).await {
        Ok(envelope) => match &envelope.payload {
            Response::Error { code, .. } => {
                let rendered = render_response(&envelope, json_mode);
                if json_mode {
                    println!("{rendered}");
                } else {
                    eprintln!("{rendered}");
                }
                exit_code_for_protocol_error(*code)
            }
            Response::Results(results) => {
                let (format, out_path) =
                    result_export_opts.unwrap_or((ResultFormat::Table, None));
                let rendered = if json_mode && format == ResultFormat::Table && out_path.is_none() {
                    render_response(&envelope, true)
                } else {
                    render_results(results, format)
                };

                if let Some(path) = out_path {
                    if let Err(err) = fs::write(&path, &rendered) {
                        let client_err = ClientError::Io(err);
                        let err_out = render_client_error(&client_err, json_mode);
                        if json_mode {
                            println!("{err_out}");
                        } else {
                            eprintln!("{err_out}");
                        }
                        return exit_code_for_client_error(&client_err);
                    }
                    if json_mode {
                        println!(
                            "{}",
                            serde_json::json!({
                                "ok": true,
                                "written_to": path,
                                "count": results.len()
                            })
                        );
                    } else {
                        println!("Results written to {path}");
                    }
                } else {
                    println!("{rendered}");
                }
                ExitCode::from(EXIT_OK)
            }
            payload => {
                let rendered = render_response(&envelope, json_mode);
                println!("{rendered}");

                if watch_after {
                    let should_watch = match payload {
                        Response::Started(s)
                        | Response::Status(s)
                        | Response::Recovered { snapshot: s, .. } => {
                            !is_terminal_watch_status(s.status)
                        }
                        _ => false,
                    };
                    if should_watch {
                        return watch_session(&client, json_mode).await;
                    }
                }
                ExitCode::from(EXIT_OK)
            }
        },
        Err(err) => {
            let rendered = render_client_error(&err, json_mode);
            if json_mode {
                println!("{rendered}");
            } else {
                eprintln!("{rendered}");
            }
            exit_code_for_client_error(&err)
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    run(cli).await
}

#[cfg(test)]
mod tests {
    use std::io::{self, Cursor};

    use exam_protocol::{ProtocolError, ProtocolVersion};
    use uuid::Uuid;

    use super::*;

    #[test]
    fn parses_all_subcommands_and_global_flags_including_socket_alias() {
        let cli = Cli::try_parse_from(["exam-cli", "ping"]).unwrap();
        assert_eq!(cli.pipe, default_ipc_endpoint());
        assert!(!cli.json);
        assert_eq!(cli.command, Command::Ping);

        // --socket alias works for Linux/macOS ergonomics
        let cli = Cli::try_parse_from([
            "exam-cli",
            "--socket",
            "/tmp/exam-cli-test.sock",
            "check",
        ])
        .unwrap();
        assert_eq!(cli.pipe, "/tmp/exam-cli-test.sock");
        assert_eq!(cli.command, Command::Check);

        let cli = Cli::try_parse_from(["exam-cli", "exams", "--json"]).unwrap();
        assert!(cli.json);
        assert_eq!(cli.command, Command::Exams);

        let cli = Cli::try_parse_from([
            "exam-cli",
            "--json",
            "--pipe",
            r"\\.\pipe\CustomExamPipe",
            "start",
            "--token",
            "TOKEN-1234",
            "--candidate",
            "alice@uni.edu",
            "--accept-lockdown",
            "--watch",
        ])
        .unwrap();
        assert_eq!(cli.pipe, r"\\.\pipe\CustomExamPipe");
        assert!(cli.json);
        assert_eq!(
            cli.command,
            Command::Start {
                token: "TOKEN-1234".to_string(),
                candidate_id: Some("alice@uni.edu".to_string()),
                accept_lockdown: true,
                watch: true,
            }
        );

        let cli = Cli::try_parse_from(["exam-cli", "watch"]).unwrap();
        assert_eq!(cli.command, Command::Watch);

        let cli = Cli::try_parse_from(["exam-cli", "status", "--watch"]).unwrap();
        assert_eq!(cli.command, Command::Status { watch: true });

        let cli = Cli::try_parse_from(["exam-cli", "recover", "--watch"]).unwrap();
        assert_eq!(cli.command, Command::Recover { watch: true });

        let cli = Cli::try_parse_from([
            "exam-cli",
            "update",
            "--check",
            "--repo",
            "myorg/exam-cli",
            "--release-url",
            "https://example.invalid/latest.json",
            "--force",
        ])
        .unwrap();
        assert_eq!(
            cli.command,
            Command::Update {
                check: true,
                repo: "myorg/exam-cli".to_string(),
                release_url: Some("https://example.invalid/latest.json".to_string()),
                force: true,
            }
        );

        let cli_update_default = Cli::try_parse_from(["exam-cli", "update"]).unwrap();
        assert_eq!(
            cli_update_default.command,
            Command::Update {
                check: false,
                repo: DEFAULT_UPDATE_REPO.to_string(),
                release_url: None,
                force: false,
            }
        );

        let cli = Cli::try_parse_from([
            "exam-cli",
            "result",
            "--exam",
            "PY101",
            "--receipt",
            "EXM-2026-ABCD",
            "--import",
            "result.json",
            "--format",
            "html",
            "--out",
            "report.html",
        ])
        .unwrap();
        assert_eq!(
            cli.command,
            Command::Result {
                exam_id: Some("PY101".to_string()),
                receipt_code: Some("EXM-2026-ABCD".to_string()),
                import_path: Some("result.json".to_string()),
                format: ResultFormat::Html,
                out: Some("report.html".to_string()),
            }
        );

        // Global options placed after the subcommand must also parse.
        let cli = Cli::try_parse_from([
            "exam-cli",
            "status",
            "--json",
            "--pipe",
            r"\\.\pipe\AfterPipe",
        ])
        .unwrap();
        assert_eq!(cli.pipe, r"\\.\pipe\AfterPipe");
        assert!(cli.json);
        assert_eq!(cli.command, Command::Status { watch: false });

        assert_eq!(
            Cli::try_parse_from(["exam-cli", "info"]).unwrap().command,
            Command::Info
        );
        assert_eq!(
            Cli::try_parse_from(["exam-cli", "recover"]).unwrap().command,
            Command::Recover { watch: false }
        );
        assert_eq!(
            Cli::try_parse_from(["exam-cli", "submit"]).unwrap().command,
            Command::Submit
        );
    }

    #[test]
    fn terminal_watch_status_classification() {
        assert!(!is_terminal_watch_status(SessionStatusDto::Running));
        assert!(!is_terminal_watch_status(SessionStatusDto::Pending));
        assert!(!is_terminal_watch_status(SessionStatusDto::Interrupted));

        assert!(is_terminal_watch_status(SessionStatusDto::Idle));
        assert!(is_terminal_watch_status(SessionStatusDto::Submitted));
        assert!(is_terminal_watch_status(SessionStatusDto::Expired));
        assert!(is_terminal_watch_status(SessionStatusDto::Finalized));
        assert!(is_terminal_watch_status(SessionStatusDto::Invalidated));
    }

    #[test]
    fn start_requires_token_argument() {
        let res = Cli::try_parse_from(["exam-cli", "start"]);
        assert!(res.is_err(), "`start` without `--token` must fail parsing");
    }

    #[test]
    fn lockdown_confirmation_prompt_accepts_only_explicit_agreement() {
        for accepted in ["I AGREE\n", "  i agree \r\n", "YES\n", "yes\n"] {
            let mut reader = Cursor::new(accepted.as_bytes());
            let mut output = Vec::new();
            let confirmed = prompt_lockdown_confirmation(&mut reader, &mut output).unwrap();
            assert!(confirmed, "expected {accepted:?} to be accepted");
            let rendered = String::from_utf8(output).unwrap();
            assert!(rendered.contains("USB storage"));
            assert!(rendered.contains("Bluetooth"));
            assert!(rendered.contains("Hyper-V"));
            assert!(rendered.contains("Windows Sandbox"));
            assert!(rendered.contains("Remote Desktop"));
            assert!(rendered.contains("End Task"));
        }

        for declined in ["", "no\n", "y\n", "agree\n", "cancel\n"] {
            let mut reader = Cursor::new(declined.as_bytes());
            let mut output = Vec::new();
            let confirmed = prompt_lockdown_confirmation(&mut reader, &mut output).unwrap();
            assert!(!confirmed, "expected {declined:?} to be declined");
        }
    }

    #[test]
    fn command_converts_to_expected_protocol_request() {
        assert_eq!(Command::Exams.into_request(), Some(Request::ListExams));
        assert_eq!(
            Command::Start {
                token: "TOK".to_string(),
                candidate_id: Some("cand-1".to_string()),
                accept_lockdown: true,
                watch: false,
            }
            .into_request(),
            Some(Request::Start {
                token: "TOK".to_string(),
                candidate_id: Some("cand-1".to_string()),
                accept_lockdown: true,
            })
        );
        assert_eq!(
            Command::Status { watch: false }.into_request(),
            Some(Request::Status)
        );
        assert_eq!(Command::Watch.into_request(), Some(Request::Status));
        assert_eq!(Command::Info.into_request(), Some(Request::Info));
        assert_eq!(
            Command::Recover { watch: false }.into_request(),
            Some(Request::Recover)
        );
        assert_eq!(Command::Check.into_request(), Some(Request::Check));
        assert_eq!(Command::Submit.into_request(), Some(Request::Submit));
        assert_eq!(
            Command::Result {
                exam_id: Some("PY101".to_string()),
                receipt_code: Some("EXM-1".to_string()),
                import_path: Some("res.json".to_string()),
                format: ResultFormat::Csv,
                out: None,
            }
            .into_request(),
            Some(Request::GetResults {
                exam_id: Some("PY101".to_string()),
                receipt_code: Some("EXM-1".to_string()),
                import_path: Some("res.json".to_string()),
            })
        );
        assert_eq!(
            Command::Update {
                check: true,
                repo: DEFAULT_UPDATE_REPO.to_string(),
                release_url: None,
                force: false,
            }
            .into_request(),
            None
        );
        assert_eq!(Command::Ping.into_request(), Some(Request::Ping));
    }

    #[test]
    fn maps_all_protocol_error_codes_to_exit_codes() {
        assert_eq!(
            exit_code_for_protocol_error(ProtocolErrorCode::InvalidRequest),
            ExitCode::from(EXIT_INVALID_REQUEST)
        );
        assert_eq!(
            exit_code_for_protocol_error(ProtocolErrorCode::InvalidToken),
            ExitCode::from(EXIT_INVALID_REQUEST)
        );
        assert_eq!(
            exit_code_for_protocol_error(ProtocolErrorCode::TokenConsumed),
            ExitCode::from(EXIT_INVALID_REQUEST)
        );
        assert_eq!(
            exit_code_for_protocol_error(ProtocolErrorCode::VersionMismatch),
            ExitCode::from(EXIT_INVALID_REQUEST)
        );
        assert_eq!(
            exit_code_for_protocol_error(ProtocolErrorCode::LockdownNotAccepted),
            ExitCode::from(EXIT_INVALID_REQUEST)
        );
        assert_eq!(
            exit_code_for_protocol_error(ProtocolErrorCode::ServerUnreachable),
            ExitCode::from(EXIT_SERVICE_UNAVAILABLE)
        );
        assert_eq!(
            exit_code_for_protocol_error(ProtocolErrorCode::SessionAlreadyActive),
            ExitCode::from(EXIT_SESSION_STATE_ERROR)
        );
        assert_eq!(
            exit_code_for_protocol_error(ProtocolErrorCode::NoActiveSession),
            ExitCode::from(EXIT_SESSION_STATE_ERROR)
        );
        assert_eq!(
            exit_code_for_protocol_error(ProtocolErrorCode::SessionInvalidated),
            ExitCode::from(EXIT_SESSION_STATE_ERROR)
        );
        assert_eq!(
            exit_code_for_protocol_error(ProtocolErrorCode::ExamNotOpenYet),
            ExitCode::from(EXIT_SESSION_STATE_ERROR)
        );
        assert_eq!(
            exit_code_for_protocol_error(ProtocolErrorCode::ExamWindowClosed),
            ExitCode::from(EXIT_SESSION_STATE_ERROR)
        );
        assert_eq!(
            exit_code_for_protocol_error(ProtocolErrorCode::Unauthorized),
            ExitCode::from(EXIT_UNAUTHORIZED)
        );
        assert_eq!(
            exit_code_for_protocol_error(ProtocolErrorCode::EnvironmentBlocked),
            ExitCode::from(EXIT_ENVIRONMENT_BLOCKED)
        );
        assert_eq!(
            exit_code_for_protocol_error(ProtocolErrorCode::LockdownFailed),
            ExitCode::from(EXIT_LOCKDOWN_FAILED)
        );
        assert_eq!(
            exit_code_for_protocol_error(ProtocolErrorCode::InternalError),
            ExitCode::from(EXIT_GENERAL_ERROR)
        );
    }

    #[test]
    fn maps_all_client_errors_to_exit_codes() {
        assert_eq!(
            exit_code_for_client_error(&ClientError::Validation(ProtocolError::InvalidToken(
                "bad".to_string()
            ))),
            ExitCode::from(EXIT_INVALID_REQUEST)
        );
        assert_eq!(
            exit_code_for_client_error(&ClientError::IncompatibleVersion {
                expected: ProtocolVersion::new(1, 0),
                actual: ProtocolVersion::new(2, 0),
            }),
            ExitCode::from(EXIT_INVALID_REQUEST)
        );
        assert_eq!(
            exit_code_for_client_error(&ClientError::ServiceUnavailable {
                pipe_name: default_ipc_endpoint().to_string(),
                source: io::Error::from_raw_os_error(client::ERROR_FILE_NOT_FOUND),
            }),
            ExitCode::from(EXIT_SERVICE_UNAVAILABLE)
        );
        assert_eq!(
            exit_code_for_client_error(&ClientError::ConnectTimeout {
                pipe_name: default_ipc_endpoint().to_string(),
                elapsed_ms: 5000,
            }),
            ExitCode::from(EXIT_SERVICE_UNAVAILABLE)
        );
        assert_eq!(
            exit_code_for_client_error(&ClientError::IoTimeout { timeout_ms: 15000 }),
            ExitCode::from(EXIT_SERVICE_UNAVAILABLE)
        );
        assert_eq!(
            exit_code_for_client_error(&ClientError::AccessDenied {
                pipe_name: default_ipc_endpoint().to_string(),
                source: io::Error::from_raw_os_error(client::ERROR_ACCESS_DENIED),
            }),
            ExitCode::from(EXIT_UNAUTHORIZED)
        );
        assert_eq!(
            exit_code_for_client_error(&ClientError::Protocol(ProtocolError::InvalidFrame(
                "bad".to_string()
            ))),
            ExitCode::from(EXIT_GENERAL_ERROR)
        );
        assert_eq!(
            exit_code_for_client_error(&ClientError::RequestIdMismatch {
                expected: Uuid::nil(),
                actual: Uuid::new_v4(),
            }),
            ExitCode::from(EXIT_GENERAL_ERROR)
        );
        assert_eq!(
            exit_code_for_client_error(&ClientError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "broken"
            ))),
            ExitCode::from(EXIT_GENERAL_ERROR)
        );
    }
}
