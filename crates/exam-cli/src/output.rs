//! Terminal, JSON, CSV, and HTML output formatting for `exam-cli`.
//!
//! Renders every `exam_protocol::Response` variant and `ClientError` in clean
//! human-readable format, machine-readable JSON (`--json`), and report formats
//! (`table`, `json`, `csv`, `html`) for `exam-cli result`.

use std::fmt::Write as _;

use exam_protocol::{
    ExamAvailabilityDto, ExamPublicInfo, ExamResultDto, FileCheckDto, ProtocolErrorCode, Response,
    ResponseEnvelope, ScheduledExamDto, SessionSnapshot, SessionStatusDto, WorkspaceCheckDto,
};
use serde::Serialize;

use crate::client::ClientError;
use crate::updater::{UpdateError, UpdateOutcome};

/// Reassurance note displayed during live countdown (`exam-cli watch` / `--watch`).
pub const WATCH_REASSURANCE_NOTE: &str = "Closing this terminal will NOT stop your exam. Reopen and run 'exam-cli watch' or 'exam-cli recover --watch' to resume the countdown.";

/// Output formats supported by `exam-cli result --format`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ResultFormat {
    Table,
    Json,
    Csv,
    Html,
}

/// Formats a duration in seconds as `HH:MM:SS` (supports durations >= 100 hours cleanly).
pub fn format_duration_hms(total_seconds: u64) -> String {
    let hours = total_seconds / 3600;
    let minutes = (total_seconds % 3600) / 60;
    let seconds = total_seconds % 60;
    format!("{hours:02}:{minutes:02}:{seconds:02}")
}

/// Returns a clean uppercase status badge for a [`SessionStatusDto`].
pub fn status_badge(status: SessionStatusDto) -> &'static str {
    match status {
        SessionStatusDto::Idle => "[IDLE]",
        SessionStatusDto::Pending => "[PENDING]",
        SessionStatusDto::Running => "[RUNNING]",
        SessionStatusDto::Expired => "[EXPIRED]",
        SessionStatusDto::Submitted => "[SUBMITTED]",
        SessionStatusDto::Finalized => "[FINALIZED]",
        SessionStatusDto::Interrupted => "[INTERRUPTED]",
        SessionStatusDto::Invalidated => "[INVALIDATED]",
    }
}

/// Returns a clean uppercase availability badge for a [`ExamAvailabilityDto`].
pub fn availability_badge(availability: ExamAvailabilityDto) -> &'static str {
    match availability {
        ExamAvailabilityDto::Upcoming => "[UPCOMING]",
        ExamAvailabilityDto::Active => "[ACTIVE]",
        ExamAvailabilityDto::Ended => "[ENDED]",
    }
}

/// Returns a per-file check status label (`OK`, `EMPTY`, or `MISSING`).
pub fn file_check_status(file: &FileCheckDto) -> &'static str {
    if !file.exists {
        "MISSING"
    } else if !file.non_empty {
        "EMPTY"
    } else {
        "OK"
    }
}

/// Returns an actionable troubleshooting hint for a [`ProtocolErrorCode`].
pub fn protocol_error_hint(code: ProtocolErrorCode) -> &'static str {
    match code {
        ProtocolErrorCode::VersionMismatch => {
            "Update exam-cli and ExamCliService so both run compatible protocol versions."
        }
        ProtocolErrorCode::InvalidRequest => {
            "Check the command arguments and try again (run with --help for usage)."
        }
        ProtocolErrorCode::InvalidToken => {
            "Verify your exam token with your proctor and retry `exam-cli start --token <TOKEN>`."
        }
        ProtocolErrorCode::TokenConsumed => {
            "This single-use token has already been redeemed. If your CLI closed mid-exam, run `exam-cli recover` or `exam-cli status` instead."
        }
        ProtocolErrorCode::SessionAlreadyActive => {
            "An exam session is already running. Use `exam-cli status` to view it or `exam-cli submit` to finish."
        }
        ProtocolErrorCode::NoActiveSession => {
            "No active exam session found. Start one with `exam-cli start --token <TOKEN>`."
        }
        ProtocolErrorCode::SessionInvalidated => {
            "This exam session has been invalidated. Contact your proctor for assistance."
        }
        ProtocolErrorCode::Unauthorized => {
            "You are not authorized to perform this operation. Check your system account permissions."
        }
        ProtocolErrorCode::ServerUnreachable => {
            "ExamCliService could not reach its backend or is temporarily unavailable. Retry shortly or notify your proctor."
        }
        ProtocolErrorCode::InternalError => {
            "ExamCliService encountered an internal error. Retry the command or contact your proctor."
        }
        ProtocolErrorCode::EnvironmentBlocked => {
            "Exams cannot run inside virtual machines (Hyper-V, VMware, VirtualBox), Windows Sandbox, or Remote Desktop/VPS sessions. Switch to a physical machine and retry."
        }
        ProtocolErrorCode::LockdownNotAccepted => {
            "You must accept the lockdown terms before starting the exam. Re-run `exam-cli start --token <TOKEN>` and confirm the prompt (or pass `--accept-lockdown`)."
        }
        ProtocolErrorCode::ExamNotOpenYet => {
            "This exam's scheduled window has not started yet. Run `exam-cli exams` to check the opening time."
        }
        ProtocolErrorCode::ExamWindowClosed => {
            "This exam's scheduled window has already closed. Contact your proctor if you believe this is an error."
        }
        ProtocolErrorCode::LockdownFailed => {
            "ExamCliService could not enforce hardware/network lockdown on this machine. Ensure the service is running with administrator/root privileges and contact your proctor."
        }
    }
}

/// Machine-readable error payload emitted when `--json` is enabled and a local/IPC error occurs.
#[derive(Debug, Serialize)]
struct JsonClientError<'a> {
    ok: bool,
    error: JsonClientErrorDetail<'a>,
}

#[derive(Debug, Serialize)]
struct JsonClientErrorDetail<'a> {
    code: &'a str,
    message: String,
    hint: &'a str,
}

/// Renders a [`ResponseEnvelope`] in either JSON or human-readable terminal format.
pub fn render_response(envelope: &ResponseEnvelope, json_mode: bool) -> String {
    if json_mode {
        return serde_json::to_string_pretty(envelope)
            .unwrap_or_else(|e| format!("{{\"error\":\"failed to serialize response: {e}\"}}"));
    }

    render_response_human(&envelope.payload)
}

/// Renders a [`Response`] payload in human-readable terminal format.
pub fn render_response_human(response: &Response) -> String {
    match response {
        Response::Exams(exams) => render_scheduled_exams(exams),
        Response::Started(snapshot) => {
            let mut out = String::new();
            let _ = writeln!(out, "Exam Session Started  {}", status_badge(snapshot.status));
            let _ = writeln!(out, "----------------------------------------");
            write_snapshot_fields(&mut out, snapshot);
            out.trim_end().to_string()
        }
        Response::Status(snapshot) => {
            let mut out = String::new();
            let _ = writeln!(out, "Exam Session Status   {}", status_badge(snapshot.status));
            let _ = writeln!(out, "----------------------------------------");
            if snapshot.status == SessionStatusDto::Idle
                && snapshot.session_id.is_none()
                && snapshot.exam_id.is_none()
            {
                let msg = snapshot
                    .message
                    .as_deref()
                    .unwrap_or("No active exam session.");
                let _ = writeln!(out, "State:          {msg}");
                let _ = writeln!(
                    out,
                    "Next step:      Run `exam-cli exams` to see scheduled exams or `exam-cli start --token <TOKEN>` to begin."
                );
            } else {
                write_snapshot_fields(&mut out, snapshot);
            }
            out.trim_end().to_string()
        }
        Response::Info(info) => render_exam_info(info),
        Response::Recovered {
            snapshot,
            recovered,
            detail,
        } => {
            let mut out = String::new();
            let recovery_badge = if *recovered {
                "[RECOVERED]"
            } else {
                "[NO RECOVERY NEEDED]"
            };
            let _ = writeln!(
                out,
                "Session Recovery      {} {}",
                recovery_badge,
                status_badge(snapshot.status)
            );
            let _ = writeln!(out, "----------------------------------------");
            let _ = writeln!(out, "Detail:         {detail}");
            write_snapshot_fields(&mut out, snapshot);
            out.trim_end().to_string()
        }
        Response::CheckResult(report) => render_workspace_check(report),
        Response::Submitted {
            session_id,
            bundle_hash,
            bundle_path,
            receipt_code,
            message,
        } => {
            let mut out = String::new();
            let _ = writeln!(out, "Exam Submitted        [SUBMITTED]");
            let _ = writeln!(out, "----------------------------------------");
            let _ = writeln!(out, "Session ID:     {session_id}");
            if let Some(receipt) = receipt_code {
                let _ = writeln!(out, "Receipt Code:   {receipt}  (save this to view your result)");
            }
            if let Some(hash) = bundle_hash {
                let _ = writeln!(out, "Bundle Hash:    {hash}");
            }
            if let Some(path) = bundle_path {
                let _ = writeln!(out, "Bundle Path:    {path}");
            }
            let _ = writeln!(out, "Message:        {message}");
            out.trim_end().to_string()
        }
        Response::Results(results) => render_results(results, ResultFormat::Table),
        Response::Pong {
            service_version,
            uptime_secs,
        } => {
            let mut out = String::new();
            let _ = writeln!(out, "ExamCliService        [ONLINE]");
            let _ = writeln!(out, "----------------------------------------");
            let _ = writeln!(out, "Version:        {service_version}");
            let _ = writeln!(out, "Uptime:         {}", format_duration_hms(*uptime_secs));
            out.trim_end().to_string()
        }
        Response::Error { code, message } => {
            let mut out = String::new();
            let _ = writeln!(out, "Error [{code}]: {message}");
            let _ = writeln!(out, "Hint: {}", protocol_error_hint(*code));
            out.trim_end().to_string()
        }
    }
}

/// Renders a list of [`ExamResultDto`] in the requested [`ResultFormat`] (`table`, `json`, `csv`, `html`).
pub fn render_results(results: &[ExamResultDto], format: ResultFormat) -> String {
    match format {
        ResultFormat::Table => render_results_table(results),
        ResultFormat::Json => serde_json::to_string_pretty(results)
            .unwrap_or_else(|e| format!("{{\"error\":\"failed to serialize results: {e}\"}}")),
        ResultFormat::Csv => render_results_csv(results),
        ResultFormat::Html => render_results_html(results),
    }
}

/// Renders a live ticking countdown frame for `exam-cli watch` / `--watch`.
pub fn render_watch_frame(snapshot: &SessionSnapshot, fallback_total_secs: Option<u64>) -> String {
    let mut out = String::new();
    let title = snapshot
        .exam_title
        .as_deref()
        .or(snapshot.exam_id.as_deref())
        .unwrap_or("Exam Session");
    let _ = writeln!(out, "Exam.Cli Live Countdown   {}", status_badge(snapshot.status));
    let _ = writeln!(
        out,
        "========================================================================"
    );
    let _ = writeln!(out, "Exam:           {title}");
    if let Some(exam_id) = &snapshot.exam_id {
        let _ = writeln!(out, "Exam ID:        {exam_id}");
    }
    if !snapshot.language.is_empty() {
        let _ = writeln!(out, "Language:       {}", snapshot.language);
    }
    if let Some(workspace) = &snapshot.workspace_path {
        let _ = writeln!(out, "Workspace:      {workspace}");
    }
    let _ = writeln!(
        out,
        "Lockdown:       {}",
        if snapshot.lockdown_active {
            "ACTIVE (Network/USB/Bluetooth blocked)"
        } else {
            "Inactive"
        }
    );

    let total_secs = match (snapshot.started_at, snapshot.ends_at) {
        (Some(start), Some(end)) if end > start => Some((end - start).num_seconds() as u64),
        _ => fallback_total_secs,
    };

    if let Some(remaining) = snapshot.remaining_seconds {
        let _ = writeln!(out);
        let _ = writeln!(out, "  TIME REMAINING:   {}", format_duration_hms(remaining));
        if let Some(total) = total_secs.filter(|&t| t > 0) {
            let elapsed = total.saturating_sub(remaining).min(total);
            let pct = ((elapsed as f64 / total as f64) * 100.0).round() as u64;
            let bar_width: usize = 30;
            let filled = ((elapsed as f64 / total as f64) * bar_width as f64).round() as usize;
            let filled = filled.min(bar_width);
            let empty = bar_width.saturating_sub(filled);
            let _ = writeln!(
                out,
                "  PROGRESS:         [{}{}] {:>3}%",
                "#".repeat(filled),
                "-".repeat(empty),
                pct.min(100)
            );
        }
    }

    if let Some(receipt) = &snapshot.receipt_code {
        let _ = writeln!(out);
        let _ = writeln!(out, "Receipt Code:   {receipt}  (save this to view your result)");
    }
    if let Some(message) = &snapshot.message {
        let _ = writeln!(out, "Message:        {message}");
    }

    let _ = writeln!(
        out,
        "------------------------------------------------------------------------"
    );
    let _ = writeln!(out, "{WATCH_REASSURANCE_NOTE}");
    let _ = writeln!(out, "Press Ctrl+C to detach.");
    out.trim_end().to_string()
}

/// Renders the outcome of `exam-cli update` in JSON or human-readable format.
pub fn render_update_outcome(outcome: &UpdateOutcome, json_mode: bool) -> String {
    if json_mode {
        return serde_json::to_string_pretty(outcome)
            .unwrap_or_else(|e| format!("{{\"error\":\"failed to serialize update outcome: {e}\"}}"));
    }

    let mut out = String::new();
    let badge = if outcome.updated {
        "[UPDATED]"
    } else if outcome.update_available {
        "[UPDATE AVAILABLE]"
    } else {
        "[UP TO DATE]"
    };
    let _ = writeln!(out, "Exam.Cli Self-Update  {badge}");
    let _ = writeln!(out, "----------------------------------------");
    let _ = writeln!(out, "Current Version: {}", outcome.current_version);
    let _ = writeln!(out, "Latest Version:  {}", outcome.latest_version);
    if let Some(asset) = &outcome.asset_name {
        let _ = writeln!(out, "Asset:           {asset}");
    }
    if let Some(hash) = &outcome.sha256 {
        let _ = writeln!(out, "SHA-256:         {hash} (verified)");
    }
    if let Some(path) = &outcome.installed_path {
        let _ = writeln!(out, "Installed Path:  {path}");
    }
    let _ = writeln!(out, "Status:          {}", outcome.message);
    out.trim_end().to_string()
}

/// Renders an [`UpdateError`] in JSON or human-readable format.
pub fn render_update_error(err: &UpdateError, json_mode: bool) -> String {
    if json_mode {
        let payload = JsonClientError {
            ok: false,
            error: JsonClientErrorDetail {
                code: "update_failed",
                message: err.to_string(),
                hint: "Check your internet connection, release URL, and file permissions, then retry.",
            },
        };
        return serde_json::to_string_pretty(&payload)
            .unwrap_or_else(|e| format!("{{\"ok\":false,\"error\":\"{e}\"}}"));
    }
    format!(
        "Error [update_failed]: {err}\nHint: Check your internet connection, release URL, and file permissions, then retry."
    )
}

/// Renders a local or IPC [`ClientError`] in either JSON or human-readable format.
pub fn render_client_error(err: &ClientError, json_mode: bool) -> String {
    let (code, hint) = client_error_metadata(err);
    if json_mode {
        let payload = JsonClientError {
            ok: false,
            error: JsonClientErrorDetail {
                code,
                message: err.to_string(),
                hint,
            },
        };
        return serde_json::to_string_pretty(&payload)
            .unwrap_or_else(|e| format!("{{\"ok\":false,\"error\":\"{e}\"}}"));
    }

    format!("Error [{code}]: {err}\nHint: {hint}")
}

fn client_error_metadata(err: &ClientError) -> (&'static str, &'static str) {
    match err {
        ClientError::Validation(_) => (
            "invalid_request",
            "Check your arguments (tokens must be printable non-whitespace ASCII; candidate IDs may use [A-Za-z0-9._@-]).",
        ),
        ClientError::ServiceUnavailable { .. } => (
            "service_unavailable",
            "Ensure ExamCliService is running and that --pipe / --socket matches the configured IPC endpoint.",
        ),
        ClientError::AccessDenied { .. } => (
            "access_denied",
            "Check that your account is permitted to connect to ExamCliService.",
        ),
        ClientError::ConnectTimeout { .. } => (
            "connect_timeout",
            "ExamCliService is busy. Wait a moment and retry the command.",
        ),
        ClientError::IoTimeout { .. } => (
            "io_timeout",
            "ExamCliService did not respond in time. Run `exam-cli ping` to check service health.",
        ),
        ClientError::Protocol(_) => (
            "protocol_error",
            "Received a malformed or oversized IPC frame. Verify that exam-cli and ExamCliService versions match.",
        ),
        ClientError::IncompatibleVersion { .. } => (
            "version_mismatch",
            "Update exam-cli and ExamCliService so both speak compatible protocol versions.",
        ),
        ClientError::RequestIdMismatch { .. } => (
            "request_id_mismatch",
            "Received an out-of-order IPC response. Retry the command.",
        ),
        ClientError::Io(_) => (
            "io_error",
            "The IPC connection to ExamCliService was interrupted. Retry or run `exam-cli ping`.",
        ),
        #[cfg(not(any(windows, unix)))]
        ClientError::UnsupportedPlatform => (
            "unsupported_platform",
            "Run exam-cli on Windows, Linux, or macOS where local IPC is supported.",
        ),
    }
}

fn render_workspace_check(report: &WorkspaceCheckDto) -> String {
    let mut out = String::new();
    let banner = if report.ready_to_submit {
        "[READY TO SUBMIT]"
    } else {
        "[NOT READY]"
    };
    let _ = writeln!(out, "Pre-Submission Check  {banner}");
    let _ = writeln!(
        out,
        "--------------------------------------------------------------------------------"
    );
    let _ = writeln!(out, "Session ID:     {}", report.session_id);
    let _ = writeln!(out, "Exam ID:        {}", report.exam_id);
    let _ = writeln!(out, "Language:       {}", report.language);
    let _ = writeln!(out);

    let _ = writeln!(
        out,
        "{:<10} {:<24} {:>10}  SHA-256",
        "STATUS", "FILE", "SIZE (B)"
    );
    let _ = writeln!(
        out,
        "{:-<10} {:-<24} {:-<10}  {:-<32}",
        "", "", "", ""
    );

    if report.files.is_empty() {
        let _ = writeln!(out, "No workspace files reported.");
    } else {
        for file in &report.files {
            let status = file_check_status(file);
            let hash = file.sha256.as_deref().unwrap_or("-");
            let _ = writeln!(
                out,
                "{:<10} {:<24} {:>10}  {}",
                status, file.relative_path, file.size_bytes, hash
            );
        }
    }

    let _ = writeln!(out);
    let syntax_status = match report.syntax_check_passed {
        Some(true) => "PASSED",
        Some(false) => "FAILED",
        None => "SKIPPED (offline syntax checker unavailable)",
    };
    let _ = writeln!(out, "Syntax Check:   {syntax_status}");
    if let Some(output) = &report.syntax_check_output {
        if !output.trim().is_empty() {
            let _ = writeln!(out, "Syntax Output:\n{}", output.trim_end());
        }
    }

    let _ = writeln!(out);
    if report.ready_to_submit {
        let _ = writeln!(
            out,
            "Verdict:        READY TO SUBMIT — run `exam-cli submit` when finished."
        );
    } else {
        let _ = writeln!(
            out,
            "Verdict:        NOT READY — fix missing/empty files or syntax errors before submitting."
        );
    }

    out.trim_end().to_string()
}

fn render_results_table(results: &[ExamResultDto]) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Exam Results");
    let _ = writeln!(
        out,
        "------------------------------------------------------------------------------------------------------------------------"
    );

    if results.is_empty() {
        let _ = writeln!(out, "No exam results found.");
        return out.trim_end().to_string();
    }

    let _ = writeln!(
        out,
        "{:<10} {:<16} {:<20} {:<14} {:<8} {:<18} FEEDBACK",
        "TAG", "EXAM", "CANDIDATE", "SCORE", "OUTCOME", "RECEIPT CODE"
    );
    let _ = writeln!(
        out,
        "{:-<10} {:-<16} {:-<20} {:-<14} {:-<8} {:-<18} {:-<28}",
        "", "", "", "", "", "", ""
    );

    for item in results {
        let tag = if item.from_history {
            "[HISTORY]"
        } else {
            "[NEW]"
        };
        let outcome = if item.passed { "PASSED" } else { "FAILED" };
        let receipt = item.receipt_code.as_deref().unwrap_or("-");
        let score = format!("{:.2}/{:.2}", item.score, item.max_score);
        let candidate = if item.candidate_name.is_empty() {
            item.candidate_id.clone()
        } else {
            format!("{} ({})", item.candidate_name, item.candidate_id)
        };
        let _ = writeln!(
            out,
            "{:<10} {:<16} {:<20} {:<14} {:<8} {:<18} {}",
            tag, item.exam_id, candidate, score, outcome, receipt, item.feedback
        );
    }

    out.trim_end().to_string()
}

fn csv_escape(field: &str) -> String {
    if field.contains([',', '"', '\n', '\r']) {
        let escaped = field.replace('"', "\"\"");
        format!("\"{escaped}\"")
    } else {
        field.to_string()
    }
}

fn render_results_csv(results: &[ExamResultDto]) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "tag,exam_id,exam_title,candidate_id,candidate_name,receipt_code,score,max_score,outcome,status_label,graded_at,feedback"
    );

    for item in results {
        let tag = if item.from_history { "HISTORY" } else { "NEW" };
        let outcome = if item.passed { "PASSED" } else { "FAILED" };
        let receipt = item.receipt_code.as_deref().unwrap_or("");
        let fields = [
            csv_escape(tag),
            csv_escape(&item.exam_id),
            csv_escape(&item.exam_title),
            csv_escape(&item.candidate_id),
            csv_escape(&item.candidate_name),
            csv_escape(receipt),
            format!("{:.2}", item.score),
            format!("{:.2}", item.max_score),
            outcome.to_string(),
            csv_escape(&item.status_label),
            item.graded_at.to_rfc3339(),
            csv_escape(&item.feedback),
        ];
        let _ = writeln!(out, "{}", fields.join(","));
    }

    out.trim_end().to_string()
}

fn html_escape(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

fn render_results_html(results: &[ExamResultDto]) -> String {
    let total = results.len();
    let passed = results.iter().filter(|r| r.passed).count();
    let failed = total.saturating_sub(passed);

    let mut rows = String::new();
    if results.is_empty() {
        let _ = writeln!(
            rows,
            "<tr><td colspan=\"8\" class=\"empty\">No exam results found.</td></tr>"
        );
    } else {
        for item in results {
            let (tag_label, tag_class) = if item.from_history {
                ("HISTORY", "badge-history")
            } else {
                ("NEW", "badge-new")
            };
            let (outcome_label, outcome_class) = if item.passed {
                ("PASSED", "badge-pass")
            } else {
                ("FAILED", "badge-fail")
            };
            let receipt = item.receipt_code.as_deref().unwrap_or("-");
            let _ = writeln!(
                rows,
                "<tr>\
<td><span class=\"badge {tag_class}\">{tag_label}</span></td>\
<td><strong>{}</strong><div class=\"sub\">{}</div></td>\
<td>{}<div class=\"sub\">{}</div></td>\
<td class=\"mono\">{:.2} / {:.2}</td>\
<td><span class=\"badge {outcome_class}\">{outcome_label}</span></td>\
<td class=\"mono\">{}</td>\
<td class=\"mono\">{}</td>\
<td>{}</td>\
</tr>",
                html_escape(&item.exam_id),
                html_escape(&item.exam_title),
                html_escape(&item.candidate_name),
                html_escape(&item.candidate_id),
                item.score,
                item.max_score,
                html_escape(receipt),
                html_escape(&item.graded_at.format("%Y-%m-%d %H:%M UTC").to_string()),
                html_escape(&item.feedback),
            );
        }
    }

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Exam.Cli Results Report</title>
<style>
  :root {{ color-scheme: dark; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 2rem; }}
  .container {{ max-width: 1120px; margin: 0 auto; }}
  h1 {{ margin: 0 0 1rem 0; font-size: 1.75rem; color: #f8fafc; }}
  .summary {{ display: flex; gap: 1rem; margin-bottom: 1.5rem; flex-wrap: wrap; }}
  .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 0.5rem; padding: 0.75rem 1.25rem; min-width: 120px; }}
  .card .label {{ font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.05em; color: #94a3b8; }}
  .card .value {{ font-size: 1.5rem; font-weight: 700; margin-top: 0.25rem; }}
  table {{ width: 100%; border-collapse: collapse; background: #1e293b; border: 1px solid #334155; border-radius: 0.5rem; overflow: hidden; }}
  th, td {{ padding: 0.75rem 1rem; text-align: left; border-bottom: 1px solid #334155; vertical-align: top; }}
  th {{ background: #0f172a; font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.05em; color: #94a3b8; }}
  .sub {{ font-size: 0.8rem; color: #94a3b8; margin-top: 0.15rem; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.85rem; }}
  .badge {{ display: inline-block; padding: 0.2rem 0.55rem; border-radius: 999px; font-size: 0.72rem; font-weight: 700; letter-spacing: 0.04em; }}
  .badge-new {{ background: #1d4ed8; color: #eff6ff; }}
  .badge-history {{ background: #334155; color: #cbd5e1; }}
  .badge-pass {{ background: #15803d; color: #f0fdf4; }}
  .badge-fail {{ background: #b91c1c; color: #fef2f2; }}
  .empty {{ text-align: center; color: #94a3b8; padding: 2rem; }}
</style>
</head>
<body>
<div class="container">
  <h1>Exam.Cli Results Report</h1>
  <div class="summary">
    <div class="card"><div class="label">Total</div><div class="value">{total}</div></div>
    <div class="card"><div class="label">Passed</div><div class="value">{passed}</div></div>
    <div class="card"><div class="label">Failed</div><div class="value">{failed}</div></div>
  </div>
  <table>
    <thead>
      <tr>
        <th>Tag</th>
        <th>Exam</th>
        <th>Candidate</th>
        <th>Score</th>
        <th>Outcome</th>
        <th>Receipt Code</th>
        <th>Graded At</th>
        <th>Feedback</th>
      </tr>
    </thead>
    <tbody>
      {rows}
    </tbody>
  </table>
</div>
</body>
</html>"#
    )
}

fn render_scheduled_exams(exams: &[ScheduledExamDto]) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Scheduled Exams");
    let _ = writeln!(
        out,
        "--------------------------------------------------------------------------------------------------------------"
    );

    if exams.is_empty() {
        let _ = writeln!(out, "No scheduled exams found.");
        return out.trim_end().to_string();
    }

    let _ = writeln!(
        out,
        "{:<14} {:<16} {:<24} {:<10} {:<14} {:<10} {:<20} {:<20}",
        "STATUS", "EXAM ID", "TITLE", "LANGUAGE", "SOURCE FILE", "DURATION", "START (UTC)", "END (UTC)"
    );
    let _ = writeln!(
        out,
        "{:-<14} {:-<16} {:-<24} {:-<10} {:-<14} {:-<10} {:-<20} {:-<20}",
        "", "", "", "", "", "", "", ""
    );

    for exam in exams {
        let _ = writeln!(
            out,
            "{:<14} {:<16} {:<24} {:<10} {:<14} {:<10} {:<20} {:<20}",
            availability_badge(exam.availability),
            exam.exam_id,
            exam.title,
            exam.language,
            exam.source_filename,
            format_duration_hms(exam.duration_secs),
            exam.scheduled_start.format("%Y-%m-%d %H:%M UTC"),
            exam.scheduled_end.format("%Y-%m-%d %H:%M UTC"),
        );
    }

    out.trim_end().to_string()
}

fn render_exam_info(info: &ExamPublicInfo) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Exam Information      {}", status_badge(info.status));
    let _ = writeln!(out, "----------------------------------------");
    let _ = writeln!(out, "Exam ID:        {}", info.exam_id);
    let _ = writeln!(out, "Title:          {}", info.title);
    if !info.language.is_empty() {
        let _ = writeln!(out, "Language:       {}", info.language);
    }
    let _ = writeln!(
        out,
        "Duration:       {}",
        format_duration_hms(info.duration_seconds)
    );
    let _ = writeln!(
        out,
        "Lockdown:       {}",
        if info.lockdown_active {
            "ACTIVE (Network/USB/Bluetooth blocked)"
        } else {
            "Inactive"
        }
    );
    if !info.source_filename.is_empty() {
        let _ = writeln!(out, "Source File:    {}", info.source_filename);
    }
    if !info.prompt_filename.is_empty() {
        let _ = writeln!(out, "Prompt File:    {}", info.prompt_filename);
    }
    if let Some(desc) = &info.description {
        let _ = writeln!(out, "Description:    {desc}");
    }
    if let Some(workspace) = &info.workspace_path {
        let _ = writeln!(out, "Workspace:      {workspace}");
    }
    if !info.allowed_files.is_empty() {
        let _ = writeln!(out, "Allowed Files:  {}", info.allowed_files.join(", "));
    }
    if !info.packaging_order.is_empty() {
        let _ = writeln!(out, "Bundle Order:   {}", info.packaging_order.join(", "));
    }
    if let Some(instructions) = &info.instructions {
        let _ = writeln!(out, "\nInstructions:\n{instructions}");
    }
    out.trim_end().to_string()
}

fn write_snapshot_fields(out: &mut String, snapshot: &SessionSnapshot) {
    if let Some(title) = &snapshot.exam_title {
        let _ = writeln!(out, "Exam:           {title}");
    }
    if let Some(exam_id) = &snapshot.exam_id {
        let _ = writeln!(out, "Exam ID:        {exam_id}");
    }
    if !snapshot.language.is_empty() {
        let _ = writeln!(out, "Language:       {}", snapshot.language);
    }
    if let Some(session_id) = &snapshot.session_id {
        let _ = writeln!(out, "Session ID:     {session_id}");
    }
    if let Some(candidate_id) = &snapshot.candidate_id {
        let _ = writeln!(out, "Candidate:      {candidate_id}");
    }
    if let Some(remaining) = snapshot.remaining_seconds {
        let _ = writeln!(out, "Remaining Time: {}", format_duration_hms(remaining));
    }
    let _ = writeln!(
        out,
        "Lockdown:       {}",
        if snapshot.lockdown_active {
            "ACTIVE (Network/USB/Bluetooth blocked)"
        } else {
            "Inactive"
        }
    );
    if let Some(started_at) = &snapshot.started_at {
        let _ = writeln!(
            out,
            "Started At:     {}",
            started_at.format("%Y-%m-%d %H:%M:%S UTC")
        );
    }
    if let Some(ends_at) = &snapshot.ends_at {
        let _ = writeln!(
            out,
            "Ends At:        {}",
            ends_at.format("%Y-%m-%d %H:%M:%S UTC")
        );
    }
    if let Some(workspace) = &snapshot.workspace_path {
        let _ = writeln!(out, "Workspace:      {workspace}");
    }
    if !snapshot.source_filename.is_empty() {
        let _ = writeln!(out, "Source File:    {}", snapshot.source_filename);
    }
    if !snapshot.prompt_filename.is_empty() {
        let _ = writeln!(out, "Prompt File:    {}", snapshot.prompt_filename);
    }
    if !snapshot.allowed_files.is_empty() {
        let _ = writeln!(out, "Allowed Files:  {}", snapshot.allowed_files.join(", "));
    }
    if let Some(receipt) = &snapshot.receipt_code {
        let _ = writeln!(out, "Receipt Code:   {receipt}");
    }
    if let Some(bundle_path) = &snapshot.bundle_path {
        let _ = writeln!(out, "Bundle Path:    {bundle_path}");
    }
    if let Some(message) = &snapshot.message {
        let _ = writeln!(out, "Message:        {message}");
    }
}

#[cfg(test)]
mod tests {
    use chrono::{TimeZone, Utc};
    use exam_protocol::ProtocolError;
    use uuid::Uuid;

    use super::*;

    fn sample_snapshot() -> SessionSnapshot {
        SessionSnapshot {
            session_id: Some(Uuid::nil()),
            exam_id: Some("PY101-MIDTERM".to_string()),
            exam_title: Some("Python Algorithms Midterm".to_string()),
            candidate_id: Some("student.42".to_string()),
            status: SessionStatusDto::Running,
            started_at: Some(Utc.with_ymd_and_hms(2026, 12, 7, 9, 0, 0).unwrap()),
            ends_at: Some(Utc.with_ymd_and_hms(2026, 12, 7, 11, 0, 0).unwrap()),
            remaining_seconds: Some(3540),
            workspace_path: Some(r"C:\ExamWorkspace\s1".to_string()),
            allowed_files: vec!["solution.py".to_string(), "README.txt".to_string()],
            message: Some("Session active".to_string()),
            language: "python".to_string(),
            source_filename: "solution.py".to_string(),
            prompt_filename: "README.txt".to_string(),
            lockdown_active: true,
            bundle_path: Some(r"C:\ProgramData\ExamCli\bundles\s1.enc".to_string()),
            receipt_code: Some("EXM-2026-9A8B".to_string()),
        }
    }

    fn sample_results() -> Vec<ExamResultDto> {
        vec![
            ExamResultDto {
                result_id: Uuid::nil(),
                exam_id: "PY101".to_string(),
                exam_title: "Python Midterm".to_string(),
                candidate_id: "student.42".to_string(),
                candidate_name: "Alice <Dev>".to_string(),
                receipt_code: Some("EXM-2026-NEW1".to_string()),
                score: 95.0,
                max_score: 100.0,
                passed: true,
                status_label: "PASSED".to_string(),
                feedback: "Clean, \"fast\" solution".to_string(),
                graded_at: Utc.with_ymd_and_hms(2026, 12, 8, 12, 0, 0).unwrap(),
                viewed_at: None,
                from_history: false,
            },
            ExamResultDto {
                result_id: Uuid::nil(),
                exam_id: "CS201".to_string(),
                exam_title: "C++ Systems".to_string(),
                candidate_id: "student.42".to_string(),
                candidate_name: "Alice".to_string(),
                receipt_code: Some("EXM-2026-OLD2".to_string()),
                score: 48.5,
                max_score: 100.0,
                passed: false,
                status_label: "FAILED".to_string(),
                feedback: "Memory leak in test 3".to_string(),
                graded_at: Utc.with_ymd_and_hms(2026, 12, 7, 15, 30, 0).unwrap(),
                viewed_at: Some(Utc.with_ymd_and_hms(2026, 12, 7, 16, 0, 0).unwrap()),
                from_history: true,
            },
        ]
    }

    #[test]
    fn formats_durations_as_hh_mm_ss() {
        assert_eq!(format_duration_hms(0), "00:00:00");
        assert_eq!(format_duration_hms(59), "00:00:59");
        assert_eq!(format_duration_hms(60), "00:01:00");
        assert_eq!(format_duration_hms(3540), "00:59:00");
        assert_eq!(format_duration_hms(7265), "02:01:05");
        assert_eq!(format_duration_hms(360_000), "100:00:00");
    }

    #[test]
    fn status_and_availability_badges_cover_all_variants() {
        let all_statuses = [
            (SessionStatusDto::Idle, "[IDLE]"),
            (SessionStatusDto::Pending, "[PENDING]"),
            (SessionStatusDto::Running, "[RUNNING]"),
            (SessionStatusDto::Expired, "[EXPIRED]"),
            (SessionStatusDto::Submitted, "[SUBMITTED]"),
            (SessionStatusDto::Finalized, "[FINALIZED]"),
            (SessionStatusDto::Interrupted, "[INTERRUPTED]"),
            (SessionStatusDto::Invalidated, "[INVALIDATED]"),
        ];
        for (status, expected) in all_statuses {
            assert_eq!(status_badge(status), expected);
        }

        assert_eq!(availability_badge(ExamAvailabilityDto::Upcoming), "[UPCOMING]");
        assert_eq!(availability_badge(ExamAvailabilityDto::Active), "[ACTIVE]");
        assert_eq!(availability_badge(ExamAvailabilityDto::Ended), "[ENDED]");
    }

    #[test]
    fn renders_all_response_variants_human_and_json() {
        let req_id = Uuid::new_v4();
        let snapshot = sample_snapshot();

        let cases = vec![
            (
                Response::Exams(vec![ScheduledExamDto {
                    exam_id: "PY101".to_string(),
                    title: "Python Midterm".to_string(),
                    language: "python".to_string(),
                    source_filename: "solution.py".to_string(),
                    prompt_filename: "README.txt".to_string(),
                    scheduled_start: Utc.with_ymd_and_hms(2026, 12, 8, 9, 0, 0).unwrap(),
                    scheduled_end: Utc.with_ymd_and_hms(2026, 12, 8, 11, 0, 0).unwrap(),
                    duration_secs: 7200,
                    availability: ExamAvailabilityDto::Active,
                }]),
                vec![
                    "Scheduled Exams",
                    "[ACTIVE]",
                    "PY101",
                    "Python Midterm",
                    "python",
                    "solution.py",
                    "02:00:00",
                ],
            ),
            (
                Response::Exams(Vec::new()),
                vec!["Scheduled Exams", "No scheduled exams found."],
            ),
            (
                Response::Started(snapshot.clone()),
                vec![
                    "Exam Session Started",
                    "[RUNNING]",
                    "python",
                    "solution.py",
                    "README.txt",
                    "ACTIVE (Network/USB/Bluetooth blocked)",
                    "00:59:00",
                    "Receipt Code:   EXM-2026-9A8B",
                    r"C:\ExamWorkspace\s1",
                ],
            ),
            (
                Response::Status(SessionSnapshot::idle(Some("No active exam".to_string()))),
                vec![
                    "Exam Session Status",
                    "[IDLE]",
                    "No active exam",
                    "exam-cli exams",
                    "exam-cli start --token",
                ],
            ),
            (
                Response::Status(snapshot.clone()),
                vec![
                    "Exam Session Status",
                    "[RUNNING]",
                    "Receipt Code:   EXM-2026-9A8B",
                    "Language:       python",
                ],
            ),
            (
                Response::Info(ExamPublicInfo {
                    exam_id: "PY101-MIDTERM".to_string(),
                    title: "Python Algorithms Midterm".to_string(),
                    description: Some("Closed-book exam".to_string()),
                    duration_seconds: 7200,
                    allowed_files: vec!["solution.py".to_string()],
                    instructions: Some("Only edit solution.py".to_string()),
                    workspace_path: Some(r"C:\ExamWorkspace\s1".to_string()),
                    status: SessionStatusDto::Running,
                    language: "python".to_string(),
                    source_filename: "solution.py".to_string(),
                    prompt_filename: "README.txt".to_string(),
                    lockdown_active: true,
                    packaging_order: vec!["solution.py".to_string(), "README.txt".to_string()],
                }),
                vec![
                    "Exam Information",
                    "[RUNNING]",
                    "02:00:00",
                    "Language:       python",
                    "Bundle Order:   solution.py, README.txt",
                ],
            ),
            (
                Response::Recovered {
                    snapshot: snapshot.clone(),
                    recovered: true,
                    detail: "Re-attached to active session".to_string(),
                },
                vec!["Session Recovery", "[RECOVERED]", "[RUNNING]"],
            ),
            (
                Response::CheckResult(WorkspaceCheckDto {
                    session_id: Uuid::nil(),
                    exam_id: "PY101".to_string(),
                    language: "python".to_string(),
                    files: vec![
                        FileCheckDto {
                            relative_path: "solution.py".to_string(),
                            exists: true,
                            size_bytes: 512,
                            sha256: Some("abc123def".to_string()),
                            non_empty: true,
                        },
                        FileCheckDto {
                            relative_path: "helper.py".to_string(),
                            exists: true,
                            size_bytes: 0,
                            sha256: Some("e3b0c442".to_string()),
                            non_empty: false,
                        },
                        FileCheckDto {
                            relative_path: "missing.txt".to_string(),
                            exists: false,
                            size_bytes: 0,
                            sha256: None,
                            non_empty: false,
                        },
                    ],
                    syntax_check_passed: Some(false),
                    syntax_check_output: Some("SyntaxError: line 4".to_string()),
                    ready_to_submit: false,
                }),
                vec![
                    "Pre-Submission Check",
                    "[NOT READY]",
                    "OK",
                    "EMPTY",
                    "MISSING",
                    "solution.py",
                    "abc123def",
                    "Syntax Check:   FAILED",
                    "SyntaxError: line 4",
                    "NOT READY",
                ],
            ),
            (
                Response::CheckResult(WorkspaceCheckDto {
                    session_id: Uuid::nil(),
                    exam_id: "PY101".to_string(),
                    language: "python".to_string(),
                    files: vec![FileCheckDto {
                        relative_path: "solution.py".to_string(),
                        exists: true,
                        size_bytes: 256,
                        sha256: Some("deadbeef".to_string()),
                        non_empty: true,
                    }],
                    syntax_check_passed: Some(true),
                    syntax_check_output: None,
                    ready_to_submit: true,
                }),
                vec![
                    "Pre-Submission Check",
                    "[READY TO SUBMIT]",
                    "Syntax Check:   PASSED",
                    "READY TO SUBMIT",
                ],
            ),
            (
                Response::Submitted {
                    session_id: Uuid::nil(),
                    bundle_hash: Some("deadbeef".to_string()),
                    bundle_path: Some(r"C:\ProgramData\ExamCli\bundles\final.enc".to_string()),
                    receipt_code: Some("EXM-2026-RCPT".to_string()),
                    message: "Submission finalized".to_string(),
                },
                vec![
                    "Exam Submitted",
                    "[SUBMITTED]",
                    "Receipt Code:   EXM-2026-RCPT",
                    "deadbeef",
                    "Submission finalized",
                ],
            ),
            (
                Response::Results(sample_results()),
                vec![
                    "Exam Results",
                    "[NEW]",
                    "[HISTORY]",
                    "PY101",
                    "CS201",
                    "95.00/100.00",
                    "PASSED",
                    "FAILED",
                    "EXM-2026-NEW1",
                    "EXM-2026-OLD2",
                ],
            ),
            (
                Response::Pong {
                    service_version: "0.1.0".to_string(),
                    uptime_secs: 425,
                },
                vec!["ExamCliService", "[ONLINE]", "0.1.0", "00:07:05"],
            ),
            (
                Response::Error {
                    code: ProtocolErrorCode::EnvironmentBlocked,
                    message: "Virtual machine detected".to_string(),
                },
                vec!["Error [environment_blocked]", "virtual machines"],
            ),
        ];

        for (payload, expected_substrings) in cases {
            let envelope = ResponseEnvelope::new(req_id, payload);
            let human = render_response(&envelope, false);
            for needle in expected_substrings {
                assert!(
                    human.contains(needle),
                    "expected human output to contain {needle:?}, got:\n{human}"
                );
            }

            let json = render_response(&envelope, true);
            let parsed: ResponseEnvelope =
                serde_json::from_str(&json).expect("JSON output must deserialize to ResponseEnvelope");
            assert_eq!(parsed, envelope);
        }
    }

    #[test]
    fn renders_results_in_table_json_csv_and_html_formats() {
        let results = sample_results();

        // Table
        let table = render_results(&results, ResultFormat::Table);
        assert!(table.contains("[NEW]"));
        assert!(table.contains("[HISTORY]"));
        assert!(table.contains("95.00/100.00"));
        assert!(table.contains("PASSED"));
        assert!(table.contains("FAILED"));

        // JSON
        let json = render_results(&results, ResultFormat::Json);
        let parsed: Vec<ExamResultDto> =
            serde_json::from_str(&json).expect("results JSON must round-trip");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].receipt_code.as_deref(), Some("EXM-2026-NEW1"));

        // CSV (verifies header and RFC-4180 escaping of comma + double quotes)
        let csv = render_results(&results, ResultFormat::Csv);
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].starts_with("tag,exam_id,exam_title,"));
        assert!(lines[1].contains("\"Clean, \"\"fast\"\" solution\""));
        assert!(lines[2].starts_with("HISTORY,CS201,"));

        // HTML (verifies standalone document, summary counts, and HTML escaping)
        let html = render_results(&results, ResultFormat::Html);
        assert!(html.contains("<!DOCTYPE html>"));
        assert!(html.contains("Exam.Cli Results Report"));
        assert!(html.contains("Alice &lt;Dev&gt;"));
        assert!(html.contains("Clean, &quot;fast&quot; solution"));
        assert!(html.contains("badge-pass"));
        assert!(html.contains("badge-fail"));
        assert!(html.contains("EXM-2026-NEW1"));
    }

    #[test]
    fn renders_client_error_human_and_json_without_leaking_token() {
        let secret_token = "SUPER-SECRET-TOKEN-999";
        let env = exam_protocol::RequestEnvelope::new(exam_protocol::Request::Start {
            token: format!("{secret_token} with space"),
            candidate_id: None,
            accept_lockdown: true,
        });
        let proto_err = env.validate().unwrap_err();
        let client_err = ClientError::Validation(proto_err);

        let human = render_client_error(&client_err, false);
        assert!(human.contains("Error [invalid_request]"));
        assert!(
            !human.contains(secret_token),
            "raw token must never appear in output"
        );

        let json = render_client_error(&client_err, true);
        let value: serde_json::Value = serde_json::from_str(&json).expect("valid error JSON");
        assert_eq!(value["ok"], false);
        assert_eq!(value["error"]["code"], "invalid_request");
        assert!(
            !json.contains(secret_token),
            "raw token must never appear in JSON output"
        );

        // Also test service unavailable formatting
        let offline = ClientError::ServiceUnavailable {
            pipe_name: exam_protocol::default_ipc_endpoint().to_string(),
            source: std::io::Error::from_raw_os_error(crate::client::ERROR_FILE_NOT_FOUND),
        };
        let offline_human = render_client_error(&offline, false);
        assert!(offline_human.contains("service_unavailable"));
        assert!(offline_human.contains("ExamCliService"));

        let proto_frame_err = ClientError::Protocol(ProtocolError::InvalidFrame("bad".to_string()));
        let frame_json = render_client_error(&proto_frame_err, true);
        let frame_val: serde_json::Value = serde_json::from_str(&frame_json).unwrap();
        assert_eq!(frame_val["error"]["code"], "protocol_error");
    }

    #[test]
    fn renders_watch_frame_with_progress_bar_and_reassurance() {
        let snapshot = sample_snapshot();
        let frame = render_watch_frame(&snapshot, None);
        assert!(frame.contains("Exam.Cli Live Countdown"));
        assert!(frame.contains("[RUNNING]"));
        assert!(frame.contains("Python Algorithms Midterm"));
        assert!(frame.contains("python"));
        assert!(frame.contains(r"C:\ExamWorkspace\s1"));
        assert!(frame.contains("ACTIVE (Network/USB/Bluetooth blocked)"));
        assert!(frame.contains("00:59:00"));
        assert!(frame.contains("PROGRESS:"));
        assert!(frame.contains("EXM-2026-9A8B"));
        assert!(frame.contains(WATCH_REASSURANCE_NOTE));
    }
}
