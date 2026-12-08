//! Organizer Console (`exam-admin`) CLI binary for Exam.Cli.

use std::path::PathBuf;
use std::process::ExitCode;

use chrono::Utc;
use clap::{ArgAction, Parser, Subcommand};
use exam_admin::bundle::{
    parse_exam_service_sha256_from_sums, verify_bundle, VerifyBundleRequest,
};
use exam_admin::crypto::{init_keys, load_key_from_file_or_b64};
use exam_admin::exam::{
    create_exam, load_exam_definition, parse_language, save_exam_definition, CreateExamParams,
};
use exam_admin::registry::TokenRegistry;
use exam_admin::results::{
    export_results, load_results_dir, parse_export_format, publish_result, PublishResultParams,
};
use exam_admin::{issue_candidate_token_hmac, issue_candidate_token_with_build_id};
use uuid::Uuid;

#[derive(Debug, Parser)]
#[command(
    name = "exam-admin",
    version,
    about = "Exam.Cli Organizer Console: asymmetric key generation, language-agnostic exam authoring, Ed25519 signed one-time tokens, strict .exambundle verification, and signed result publishing/export."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Generate asymmetric Ed25519 (signing) and X25519 (bundle encryption) keypairs.
    InitKeys {
        /// Output directory where private/public keys and public-only service-keys.json are written.
        #[arg(long)]
        out: PathBuf,
    },

    /// Create a language-agnostic exam definition JSON with starter code and dependency hashes.
    CreateExam {
        /// Unique exam identifier (e.g. PY101-MIDTERM).
        #[arg(long)]
        id: String,

        /// Human-readable exam title.
        #[arg(long)]
        title: String,

        /// Target language: python|csharp|cpp|java|js|ts|rust|go|custom (or custom:<name>).
        #[arg(long)]
        language: String,

        /// Exam duration in seconds.
        #[arg(long)]
        duration: u64,

        /// Primary candidate source filename (defaults to language convention, e.g. solution.py).
        #[arg(long = "source-file")]
        source_file: Option<String>,

        /// Prompt/instructions filename (defaults to QUESTIONS.md).
        #[arg(long = "prompt-file")]
        prompt_file: Option<String>,

        /// Custom Markdown prompt text (defaults to generated exam instructions).
        #[arg(long = "prompt-text")]
        prompt_text: Option<String>,

        /// Path to a custom starter code file to embed instead of the built-in template.
        #[arg(long = "starter-file")]
        starter_file: Option<PathBuf>,

        /// Optional directory of offline dependencies/libraries to hash and record.
        #[arg(long = "deps-dir")]
        deps_dir: Option<PathBuf>,

        /// Output exam definition JSON path (defaults to <id>.exam.json).
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Issue a candidate-bound signed one-time token (EXAM2.<payload>.<ed25519_sig> by default).
    IssueToken {
        /// Path to the exam definition JSON created by `create-exam`.
        #[arg(long)]
        exam: PathBuf,

        /// Path to signing_private.b64 (Ed25519 private key) or raw Base64-encoded 32-byte key.
        #[arg(long = "signing-key")]
        signing_key: String,

        /// Candidate unique identifier.
        #[arg(long = "candidate-id")]
        candidate_id: String,

        /// Candidate full name.
        #[arg(long = "candidate-name")]
        candidate_name: String,

        /// Token validity window in hours (default: 24).
        #[arg(long = "valid-hours", default_value_t = 24)]
        valid_hours: u64,

        /// Optional organizer registry JSON file to append this assignment record to.
        #[arg(long)]
        registry: Option<PathBuf>,

        /// Issue a legacy v1 HMAC-SHA256 token (EXAM1.*) instead of Ed25519 (EXAM2.*).
        #[arg(long = "legacy-hmac", default_value_t = false)]
        legacy_hmac: bool,

        /// Optional official build ID required by exam-service before starting (e.g. OFFICIAL-v0.2.0-abc12345).
        #[arg(long = "required-build-id")]
        required_build_id: Option<String>,
    },

    /// Display all issued candidate exam assignments from the organizer registry.
    ListTokens {
        /// Path to the organizer registry JSON file.
        #[arg(long)]
        registry: PathBuf,
    },

    /// Strictly decrypt and verify an encrypted .exambundle submission (auto-detects v2 X25519 hybrid and legacy v1).
    VerifyBundle {
        /// Path to the encrypted .exambundle file.
        #[arg(long)]
        bundle: PathBuf,

        /// Path to bundle_private.b64 (v2 X25519 private key) or legacy bundle_key.b64, or raw Base64 32-byte key.
        #[arg(long = "bundle-key")]
        bundle_key: String,

        /// Expected session UUID bound into AES-GCM AAD and manifest.json.
        #[arg(long = "session-id")]
        session_id: Uuid,

        /// Expected exam ID bound into AES-GCM AAD and manifest.json.
        #[arg(long = "exam-id")]
        exam_id: String,

        /// Expected candidate ID bound into AES-GCM AAD and manifest.json.
        #[arg(long = "candidate-id")]
        candidate_id: String,

        /// Optional comma-separated list of required files expected in the bundle (e.g. solution.py,QUESTIONS.md).
        #[arg(long = "expected-order", value_delimiter = ',')]
        expected_order: Vec<String>,

        /// Optional directory to extract verified submission files into (only written if all checks pass).
        #[arg(long = "extract-to")]
        extract_to: Option<PathBuf>,

        /// Optional expected official build ID that MUST match manifest.build_id.
        #[arg(long = "expected-build-id")]
        expected_build_id: Option<String>,

        /// Optional expected exam-service binary SHA-256 hex digest that MUST match manifest.service_binary_sha256.
        #[arg(long = "expected-binary-sha256")]
        expected_binary_sha256: Option<String>,

        /// Optional path to a GitHub Release SHA256SUMS-<os>.txt file; extracts exam-service* hash and verifies manifest.service_binary_sha256.
        #[arg(long = "sha256sums")]
        sha256sums: Option<PathBuf>,

        /// Allow development/dry-run bundles (skips requiring official release build, lockdown_enforced, anti_vm_passed, pipeline_digest, and audit.jsonl).
        #[arg(long = "allow-dev-bundle", default_value_t = false)]
        allow_dev_bundle: bool,
    },

    /// Create and Ed25519-sign an official candidate exam result (.examresult).
    PublishResult {
        /// Exam identifier.
        #[arg(long = "exam-id")]
        exam_id: String,

        /// Optional exam title (defaults to exam_id).
        #[arg(long = "exam-title")]
        exam_title: Option<String>,

        /// Candidate unique identifier.
        #[arg(long = "candidate-id")]
        candidate_id: String,

        /// Optional candidate full name (defaults to candidate_id).
        #[arg(long = "candidate-name")]
        candidate_name: Option<String>,

        /// Achieved score.
        #[arg(long)]
        score: f64,

        /// Maximum possible score.
        #[arg(long = "max-score")]
        max_score: f64,

        /// Whether the candidate passed (true|false).
        #[arg(long, action = ArgAction::Set)]
        passed: bool,

        /// Optional custom status label (defaults to PASSED or FAILED).
        #[arg(long = "status-label")]
        status_label: Option<String>,

        /// Optional instructor feedback text.
        #[arg(long)]
        feedback: Option<String>,

        /// Optional submission delivery receipt code (e.g. RCPT-A1B2C3D4).
        #[arg(long)]
        receipt: Option<String>,

        /// Path to signing_private.b64 (Ed25519 private key) or raw Base64 32-byte key.
        #[arg(long = "signing-key")]
        signing_key: String,

        /// Output directory (writes <candidate_id>_<exam_id>.examresult) or exact .examresult file path.
        #[arg(long)]
        out: PathBuf,
    },

    /// Load *.examresult files from a directory and export a CSV, JSON, or HTML report.
    ExportResults {
        /// Directory containing *.examresult files.
        #[arg(long)]
        dir: PathBuf,

        /// Output report format: csv, json, or html.
        #[arg(long)]
        format: String,

        /// Output report file path.
        #[arg(long)]
        out: PathBuf,

        /// Optional Ed25519 public key (signing_public.b64 or Base64) to verify every result signature before exporting.
        #[arg(long = "verifying-key")]
        verifying_key: Option<String>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(RunError::VerificationFailed(reason)) => {
            eprintln!("VERIFICATION FAILED: {reason}");
            ExitCode::FAILURE
        }
        Err(RunError::General(msg)) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

enum RunError {
    General(String),
    VerificationFailed(String),
}

fn run(cli: Cli) -> Result<(), RunError> {
    match cli.command {
        Commands::InitKeys { out } => {
            let keys = init_keys(&out).map_err(|e| RunError::General(e.to_string()))?;
            println!("Generated asymmetric cryptographic keypairs:");
            println!(
                "  Ed25519 signing private (ORGANIZER ONLY): {}",
                keys.signing_private_path.display()
            );
            println!(
                "  Ed25519 signing public:                   {}",
                keys.signing_public_path.display()
            );
            println!(
                "  X25519 bundle private (ORGANIZER ONLY):   {}",
                keys.bundle_private_path.display()
            );
            println!(
                "  X25519 bundle public:                     {}",
                keys.bundle_public_path.display()
            );
            println!(
                "  Service public-key config snippet:        {}",
                keys.service_keys_path.display()
            );
            Ok(())
        }

        Commands::CreateExam {
            id,
            title,
            language,
            duration,
            source_file,
            prompt_file,
            prompt_text,
            starter_file,
            deps_dir,
            out,
        } => {
            let parsed_lang =
                parse_language(&language).map_err(|e| RunError::General(e.to_string()))?;
            let out_path = out.unwrap_or_else(|| PathBuf::from(format!("{id}.exam.json")));

            let exam = create_exam(
                CreateExamParams {
                    exam_id: id,
                    title,
                    language: parsed_lang,
                    duration_secs: duration,
                    source_filename: source_file,
                    prompt_filename: prompt_file,
                    prompt_text,
                    starter_file,
                    deps_dir,
                    scheduled_start: None,
                    scheduled_end: None,
                },
                Utc::now(),
            )
            .map_err(|e| RunError::General(e.to_string()))?;

            save_exam_definition(&out_path, &exam).map_err(|e| RunError::General(e.to_string()))?;

            println!("Created exam definition: {}", out_path.display());
            println!("  Exam ID:         {}", exam.exam_id);
            println!("  Title:           {}", exam.title);
            println!("  Language:        {}", exam.language);
            println!("  Duration:        {}s", exam.duration_secs);
            println!("  Source file:     {}", exam.source_filename);
            println!("  Prompt file:     {}", exam.prompt_filename);
            println!("  Dependencies:    {}", exam.dependencies.len());
            println!("  Packaging order: {}", exam.packaging_order.join(", "));
            Ok(())
        }

        Commands::IssueToken {
            exam,
            signing_key,
            candidate_id,
            candidate_name,
            valid_hours,
            registry,
            legacy_hmac,
            required_build_id,
        } => {
            let exam_def =
                load_exam_definition(&exam).map_err(|e| RunError::General(e.to_string()))?;
            let key = load_key_from_file_or_b64(&signing_key)
                .map_err(|e| RunError::General(e.to_string()))?;

            let issued = if legacy_hmac {
                issue_candidate_token_hmac(
                    &exam_def,
                    &key,
                    candidate_id,
                    candidate_name,
                    valid_hours,
                    Utc::now(),
                )
            } else {
                issue_candidate_token_with_build_id(
                    &exam_def,
                    &key,
                    candidate_id,
                    candidate_name,
                    valid_hours,
                    required_build_id,
                    Utc::now(),
                )
            }
            .map_err(|e| RunError::General(e.to_string()))?;

            if let Some(reg_path) = registry {
                let mut reg = TokenRegistry::load_or_default(&reg_path)
                    .map_err(|e| RunError::General(e.to_string()))?;
                reg.push(issued.record.clone());
                reg.save(&reg_path)
                    .map_err(|e| RunError::General(e.to_string()))?;
                println!("Recorded assignment in registry: {}", reg_path.display());
            }

            println!("Issued signed one-time exam token:");
            println!(
                "  Candidate:  {} ({})",
                issued.payload.candidate_name, issued.payload.candidate_id
            );
            println!(
                "  Exam:       {} [{}]",
                issued.payload.exam_id, issued.payload.language
            );
            println!("  Token ID:   {}", issued.payload.token_id);
            println!("  Expires At: {}", issued.payload.expires_at.to_rfc3339());
            println!("  Token:\n{}", issued.raw_token);
            Ok(())
        }

        Commands::ListTokens { registry } => {
            let reg =
                TokenRegistry::load(&registry).map_err(|e| RunError::General(e.to_string()))?;
            print!("{}", reg.format_table());
            Ok(())
        }

        Commands::VerifyBundle {
            bundle,
            bundle_key,
            session_id,
            exam_id,
            candidate_id,
            expected_order,
            extract_to,
            expected_build_id,
            expected_binary_sha256,
            sha256sums,
            allow_dev_bundle,
        } => {
            let key = load_key_from_file_or_b64(&bundle_key)
                .map_err(|e| RunError::VerificationFailed(e.to_string()))?;

            let resolved_binary_sha256 = match (expected_binary_sha256, sha256sums) {
                (Some(explicit), Some(sums_path)) => {
                    let from_sums = parse_exam_service_sha256_from_sums(&sums_path)
                        .map_err(|e| RunError::VerificationFailed(e.to_string()))?;
                    if !explicit.trim().eq_ignore_ascii_case(&from_sums) {
                        return Err(RunError::VerificationFailed(format!(
                            "--expected-binary-sha256 ('{}') conflicts with --sha256sums ('{}')",
                            explicit.trim(),
                            from_sums
                        )));
                    }
                    Some(from_sums)
                }
                (Some(explicit), None) => Some(explicit),
                (None, Some(sums_path)) => Some(
                    parse_exam_service_sha256_from_sums(&sums_path)
                        .map_err(|e| RunError::VerificationFailed(e.to_string()))?,
                ),
                (None, None) => None,
            };

            let req = VerifyBundleRequest {
                bundle_path: bundle,
                bundle_key: key,
                session_id,
                exam_id,
                candidate_id,
                expected_order,
                extract_to,
                expected_build_id,
                expected_binary_sha256: resolved_binary_sha256,
                allow_dev_bundle,
            };

            let report = verify_bundle(&req)
                .map_err(|e| RunError::VerificationFailed(e.to_string()))?;

            println!("VERIFICATION PASSED");
            println!("  Session ID:     {}", report.manifest.session_id);
            println!("  Exam ID:        {}", report.manifest.exam_id);
            println!("  Candidate ID:   {}", report.manifest.candidate_id);
            if let Some(ref lang) = report.manifest.language {
                println!("  Language:       {lang}");
            }
            if let Some(ref src) = report.manifest.source_filename {
                println!("  Source File:    {src}");
            }
            if let Some(ref bid) = report.manifest.build_id {
                println!("  Build ID:       {bid}");
            }
            println!(
                "  Attestation:    lockdown_enforced={}, anti_vm_passed={}, audit_entries={}",
                report.manifest.lockdown_enforced,
                report.manifest.anti_vm_passed,
                report.audit_entries_verified
            );
            println!("  Verified Files: {}", report.verified_file_count);
            for f in &report.manifest.files {
                println!(
                    "    - {} ({} bytes, sha256: {})",
                    f.relative_path, f.size_bytes, f.sha256
                );
            }
            println!("  Bundle SHA-256: {}", report.encrypted_sha256);
            println!("  ZIP SHA-256:    {}", report.zip_sha256);
            if let Some(ref dir) = report.extracted_to {
                println!("  Extracted To:   {}", dir.display());
            }
            Ok(())
        }

        Commands::PublishResult {
            exam_id,
            exam_title,
            candidate_id,
            candidate_name,
            score,
            max_score,
            passed,
            status_label,
            feedback,
            receipt,
            signing_key,
            out,
        } => {
            let key = load_key_from_file_or_b64(&signing_key)
                .map_err(|e| RunError::General(e.to_string()))?;

            let published = publish_result(
                PublishResultParams {
                    exam_id,
                    exam_title,
                    candidate_id,
                    candidate_name,
                    score,
                    max_score,
                    passed,
                    status_label,
                    feedback,
                    receipt_code: receipt,
                },
                &key,
                &out,
                Utc::now(),
            )
            .map_err(|e| RunError::General(e.to_string()))?;

            let r = &published.envelope.result;
            println!(
                "Published signed exam result: {}",
                published.output_path.display()
            );
            println!("  Result ID:  {}", r.result_id);
            println!("  Candidate:  {} ({})", r.candidate_name, r.candidate_id);
            println!("  Exam:       {} ({})", r.exam_title, r.exam_id);
            println!("  Score:      {:.2} / {:.2} [{}]", r.score, r.max_score, r.status_label);
            println!("  Algorithm:  {}", published.envelope.algorithm);
            Ok(())
        }

        Commands::ExportResults {
            dir,
            format,
            out,
            verifying_key,
        } => {
            let export_fmt =
                parse_export_format(&format).map_err(|e| RunError::General(e.to_string()))?;
            let vk = match verifying_key {
                Some(ref raw) => Some(
                    load_key_from_file_or_b64(raw)
                        .map_err(|e| RunError::General(e.to_string()))?,
                ),
                None => None,
            };

            let records = load_results_dir(&dir, vk.as_ref())
                .map_err(|e| RunError::General(e.to_string()))?;
            export_results(&records, export_fmt, &out)
                .map_err(|e| RunError::General(e.to_string()))?;

            println!(
                "Exported {} result(s) as {} to {}",
                records.len(),
                format.to_ascii_lowercase(),
                out.display()
            );
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clap_parses_all_subcommands() {
        let cli = Cli::try_parse_from(["exam-admin", "init-keys", "--out", "./keys"])
            .expect("init-keys");
        assert!(matches!(cli.command, Commands::InitKeys { .. }));

        let cli = Cli::try_parse_from([
            "exam-admin",
            "create-exam",
            "--id",
            "PY101",
            "--title",
            "Python Midterm",
            "--language",
            "python",
            "--duration",
            "3600",
        ])
        .expect("create-exam");
        assert!(matches!(cli.command, Commands::CreateExam { .. }));

        let cli = Cli::try_parse_from([
            "exam-admin",
            "issue-token",
            "--exam",
            "py101.json",
            "--signing-key",
            "signing_private.b64",
            "--candidate-id",
            "cand-1",
            "--candidate-name",
            "Alice Smith",
            "--valid-hours",
            "12",
            "--registry",
            "registry.json",
            "--required-build-id",
            "OFFICIAL-v0.2.0-abc12345",
        ])
        .expect("issue-token");
        assert!(matches!(cli.command, Commands::IssueToken { .. }));

        let cli = Cli::try_parse_from(["exam-admin", "list-tokens", "--registry", "registry.json"])
            .expect("list-tokens");
        assert!(matches!(cli.command, Commands::ListTokens { .. }));

        let session_id = Uuid::new_v4().to_string();
        let cli = Cli::try_parse_from([
            "exam-admin",
            "verify-bundle",
            "--bundle",
            "sub.exambundle",
            "--bundle-key",
            "bundle_private.b64",
            "--session-id",
            &session_id,
            "--exam-id",
            "PY101",
            "--candidate-id",
            "cand-1",
            "--expected-order",
            "solution.py,QUESTIONS.md",
            "--extract-to",
            "./out",
            "--expected-build-id",
            "OFFICIAL-v1.0.0",
            "--expected-binary-sha256",
            "abcdef0123456789",
            "--sha256sums",
            "SHA256SUMS-windows.txt",
            "--allow-dev-bundle",
        ])
        .expect("verify-bundle");
        assert!(matches!(cli.command, Commands::VerifyBundle { .. }));

        let cli = Cli::try_parse_from([
            "exam-admin",
            "publish-result",
            "--exam-id",
            "PY101",
            "--exam-title",
            "Python Midterm",
            "--candidate-id",
            "cand-1",
            "--candidate-name",
            "Alice Smith",
            "--score",
            "92.5",
            "--max-score",
            "100",
            "--passed",
            "true",
            "--status-label",
            "PASSED",
            "--feedback",
            "Great work!",
            "--receipt",
            "RCPT-1234ABCD",
            "--signing-key",
            "signing_private.b64",
            "--out",
            "./results",
        ])
        .expect("publish-result");
        assert!(matches!(cli.command, Commands::PublishResult { .. }));

        let cli = Cli::try_parse_from([
            "exam-admin",
            "export-results",
            "--dir",
            "./results",
            "--format",
            "html",
            "--out",
            "./report.html",
            "--verifying-key",
            "signing_public.b64",
        ])
        .expect("export-results");
        assert!(matches!(cli.command, Commands::ExportResults { .. }));
    }
}
