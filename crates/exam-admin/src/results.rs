//! Signed exam result publishing (`.examresult`) and CSV / JSON / HTML report export.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use exam_domain::{ExamResultRecord, SignedResultEnvelope};
use thiserror::Error;
use uuid::Uuid;

use crate::crypto::{sign_result_envelope, verify_result_envelope, CryptoError, KEY_LEN};

/// Supported export formats for `exam-admin export-results`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    Csv,
    Json,
    Html,
}

/// Errors returned by result publishing and export operations.
#[derive(Debug, Error)]
pub enum ResultsError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("{0}")]
    Crypto(#[from] CryptoError),

    #[error("invalid export format '{0}'; expected one of: csv, json, html")]
    InvalidFormat(String),

    #[error("invalid result parameters: {0}")]
    InvalidInput(String),

    #[error("signature verification failed for '{}': {reason}", path.display())]
    SignatureFailed { path: PathBuf, reason: String },
}

/// Parameters for publishing a signed `.examresult` file.
#[derive(Debug, Clone)]
pub struct PublishResultParams {
    pub exam_id: String,
    pub exam_title: Option<String>,
    pub candidate_id: String,
    pub candidate_name: Option<String>,
    pub score: f64,
    pub max_score: f64,
    pub passed: bool,
    pub status_label: Option<String>,
    pub feedback: Option<String>,
    pub receipt_code: Option<String>,
}

/// Output metadata returned after writing a signed `.examresult` file.
#[derive(Debug, Clone)]
pub struct PublishedResult {
    pub output_path: PathBuf,
    pub envelope: SignedResultEnvelope,
}

/// Parses `--format <csv|json|html>`.
pub fn parse_export_format(raw: &str) -> Result<ExportFormat, ResultsError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "csv" => Ok(ExportFormat::Csv),
        "json" => Ok(ExportFormat::Json),
        "html" => Ok(ExportFormat::Html),
        other => Err(ResultsError::InvalidFormat(other.to_string())),
    }
}

fn validate_safe_result_id(value: &str, field: &str) -> Result<(), ResultsError> {
    if value.trim().is_empty()
        || value.contains("..")
        || value
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\' | ':'))
    {
        return Err(ResultsError::InvalidInput(format!(
            "{field} must be non-empty and must not contain '/', '\\', '..', ':', or control characters"
        )));
    }
    Ok(())
}

/// Creates an [`ExamResultRecord`], signs it with Ed25519 (`EXAMRESULT1.`), and writes
/// the resulting [`SignedResultEnvelope`] to `out_path` (if it ends with `.examresult`)
/// or `<out_path>/<candidate_id>_<exam_id>.examresult`.
pub fn publish_result(
    params: PublishResultParams,
    signing_private: &[u8; KEY_LEN],
    out: &Path,
    now: DateTime<Utc>,
) -> Result<PublishedResult, ResultsError> {
    validate_safe_result_id(&params.exam_id, "exam_id")?;
    validate_safe_result_id(&params.candidate_id, "candidate_id")?;
    if !params.score.is_finite() || !params.max_score.is_finite() || params.max_score <= 0.0 {
        return Err(ResultsError::InvalidInput(
            "score must be finite and max_score must be a finite positive number".to_string(),
        ));
    }

    let exam_title = params
        .exam_title
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| params.exam_id.clone());
    let candidate_name = params
        .candidate_name
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| params.candidate_id.clone());
    let status_label = params
        .status_label
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            if params.passed {
                "PASSED".to_string()
            } else {
                "FAILED".to_string()
            }
        });
    let feedback = params.feedback.unwrap_or_default();

    let record = ExamResultRecord {
        result_id: Uuid::new_v4(),
        exam_id: params.exam_id.clone(),
        exam_title,
        candidate_id: params.candidate_id.clone(),
        candidate_name,
        receipt_code: params.receipt_code.filter(|s| !s.trim().is_empty()),
        score: params.score,
        max_score: params.max_score,
        passed: params.passed,
        status_label,
        feedback,
        graded_at: now,
        viewed_at: None,
    };

    let envelope = sign_result_envelope(record, signing_private)?;

    let is_examresult_file = out
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("examresult"));

    let output_path = if is_examresult_file {
        if let Some(parent) = out.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        out.to_path_buf()
    } else {
        fs::create_dir_all(out)?;
        out.join(format!("{}_{}.examresult", params.candidate_id, params.exam_id))
    };

    let json = serde_json::to_string_pretty(&envelope)?;
    fs::write(&output_path, format!("{json}\n"))?;

    Ok(PublishedResult {
        output_path,
        envelope,
    })
}

/// Loads all `*.examresult` files in `dir`, optionally verifies every Ed25519 signature
/// if `verifying_public` is provided, and returns the sorted [`ExamResultRecord`] list.
pub fn load_results_dir(
    dir: &Path,
    verifying_public: Option<&[u8; KEY_LEN]>,
) -> Result<Vec<ExamResultRecord>, ResultsError> {
    if !dir.is_dir() {
        return Err(ResultsError::InvalidInput(format!(
            "results directory does not exist or is not a directory: {}",
            dir.display()
        )));
    }

    let mut paths: Vec<PathBuf> = Vec::new();
    for entry_res in fs::read_dir(dir)? {
        let entry = entry_res?;
        let path = entry.path();
        if path.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("examresult"))
        {
            paths.push(path);
        }
    }
    paths.sort();

    let mut records = Vec::with_capacity(paths.len());
    for path in paths {
        let bytes = fs::read(&path)?;
        let envelope: SignedResultEnvelope = serde_json::from_slice(&bytes)?;
        if let Some(vk) = verifying_public {
            verify_result_envelope(&envelope, vk).map_err(|e| ResultsError::SignatureFailed {
                path: path.clone(),
                reason: e.to_string(),
            })?;
        }
        records.push(envelope.result);
    }

    Ok(records)
}

/// Exports `records` in the requested format (`csv`, `json`, or `html`) to `out_file`.
pub fn export_results(
    records: &[ExamResultRecord],
    format: ExportFormat,
    out_file: &Path,
) -> Result<(), ResultsError> {
    let rendered = match format {
        ExportFormat::Csv => render_csv(records),
        ExportFormat::Json => format!("{}\n", serde_json::to_string_pretty(records)?),
        ExportFormat::Html => render_html(records),
    };

    if let Some(parent) = out_file.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(out_file, rendered)?;
    Ok(())
}

/// Renders an RFC 4180 properly escaped CSV report.
pub fn render_csv(records: &[ExamResultRecord]) -> String {
    let mut out = String::from(
        "result_id,exam_id,exam_title,candidate_id,candidate_name,receipt_code,score,max_score,passed,status_label,feedback,graded_at\n",
    );
    for r in records {
        let fields = [
            r.result_id.to_string(),
            r.exam_id.clone(),
            r.exam_title.clone(),
            r.candidate_id.clone(),
            r.candidate_name.clone(),
            r.receipt_code.clone().unwrap_or_default(),
            format!("{:.2}", r.score),
            format!("{:.2}", r.max_score),
            r.passed.to_string(),
            r.status_label.clone(),
            r.feedback.clone(),
            r.graded_at.to_rfc3339(),
        ];
        for (idx, field) in fields.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str(&csv_escape(field));
        }
        out.push('\n');
    }
    out
}

fn csv_escape(field: &str) -> String {
    if field.contains(',') || field.contains('"') || field.contains('\n') || field.contains('\r') {
        let escaped = field.replace('"', "\"\"");
        format!("\"{escaped}\"")
    } else {
        field.to_string()
    }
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
            other => escaped.push(other),
        }
    }
    escaped
}

/// Renders a standalone styled HTML5 results report.
pub fn render_html(records: &[ExamResultRecord]) -> String {
    let total = records.len();
    let passed_count = records.iter().filter(|r| r.passed).count();
    let failed_count = total.saturating_sub(passed_count);
    let avg_pct = if total == 0 {
        0.0
    } else {
        let sum_pct: f64 = records
            .iter()
            .map(|r| {
                if r.max_score > 0.0 {
                    (r.score / r.max_score) * 100.0
                } else {
                    0.0
                }
            })
            .sum();
        sum_pct / (total as f64)
    };

    let mut out = String::new();
    out.push_str(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>Exam.Cli Results Report</title>\n\
         <style>\n\
           body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; margin: 2rem; background: #f8fafc; color: #0f172a; }\n\
           h1 { margin-bottom: 0.5rem; }\n\
           .summary { display: flex; gap: 1rem; margin: 1.5rem 0; flex-wrap: wrap; }\n\
           .card { background: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 1rem 1.25rem; min-width: 140px; }\n\
           .card .label { font-size: 0.8rem; color: #64748b; text-transform: uppercase; }\n\
           .card .value { font-size: 1.5rem; font-weight: 700; margin-top: 0.25rem; }\n\
           table { width: 100%; border-collapse: collapse; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px; overflow: hidden; }\n\
           th, td { padding: 0.75rem 1rem; text-align: left; border-bottom: 1px solid #e2e8f0; }\n\
           th { background: #f1f5f9; font-size: 0.85rem; text-transform: uppercase; color: #334155; }\n\
           .badge-pass { display: inline-block; padding: 0.2rem 0.6rem; border-radius: 999px; background: #dcfce7; color: #166534; font-weight: 600; font-size: 0.8rem; }\n\
           .badge-fail { display: inline-block; padding: 0.2rem 0.6rem; border-radius: 999px; background: #fee2e2; color: #991b1b; font-weight: 600; font-size: 0.8rem; }\n\
         </style>\n</head>\n<body>\n<h1>Exam.Cli Results Report</h1>\n",
    );

    let _ = writeln!(
        &mut out,
        "<div class=\"summary\">\
           <div class=\"card\"><div class=\"label\">Total</div><div class=\"value\">{total}</div></div>\
           <div class=\"card\"><div class=\"label\">Passed</div><div class=\"value\">{passed_count}</div></div>\
           <div class=\"card\"><div class=\"label\">Failed</div><div class=\"value\">{failed_count}</div></div>\
           <div class=\"card\"><div class=\"label\">Average</div><div class=\"value\">{avg_pct:.1}%</div></div>\
         </div>"
    );

    out.push_str(
        "<table>\n<thead><tr>\
         <th>Candidate</th><th>Exam</th><th>Score</th><th>Status</th><th>Receipt</th><th>Feedback</th><th>Graded At (UTC)</th>\
         </tr></thead>\n<tbody>\n",
    );

    for r in records {
        let badge_class = if r.passed { "badge-pass" } else { "badge-fail" };
        let receipt = r.receipt_code.as_deref().unwrap_or("-");
        let _ = writeln!(
            &mut out,
            "<tr><td>{} ({})</td><td>{} ({})</td><td>{:.2} / {:.2}</td><td><span class=\"{}\">{}</span></td><td>{}</td><td>{}</td><td>{}</td></tr>",
            html_escape(&r.candidate_name),
            html_escape(&r.candidate_id),
            html_escape(&r.exam_title),
            html_escape(&r.exam_id),
            r.score,
            r.max_score,
            badge_class,
            html_escape(&r.status_label),
            html_escape(receipt),
            html_escape(&r.feedback),
            r.graded_at.format("%Y-%m-%d %H:%M:%SZ"),
        );
    }

    out.push_str("</tbody>\n</table>\n</body>\n</html>\n");
    out
}
