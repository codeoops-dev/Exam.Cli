//! Atomic state persistence, consumed-token tracking, audit logging, read-only
//! workspace freezing, and ordered ZIP workspace bundling with SHA-256 manifests.

pub mod audit;

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use exam_domain::{ExamResultRecord, ExamSession};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::security::{ensure_path_within, sha256_hex, CryptoError};

pub use audit::{AuditLog, AuditLogEntry, GENESIS_HASH};

/// Errors returned by storage, persistence, audit, and bundling operations.
#[derive(Debug, Error)]
pub enum StorageError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("ZIP archive error: {0}")]
    Zip(#[from] zip::result::ZipError),

    #[error("security/path error: {0}")]
    Security(#[from] CryptoError),

    #[error("audit log corruption at line {line}: {reason}")]
    AuditCorruption { line: usize, reason: String },
}

/// Atomically writes `data` to `path` via a sibling temporary file + `sync_all` + rename.
pub fn atomic_write_bytes(path: &Path, data: &[u8]) -> Result<(), StorageError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("state.tmp");
    let tmp_name = format!(".{file_name}.{}.tmp", Uuid::new_v4());
    let tmp_path = path.with_file_name(tmp_name);

    {
        let mut tmp_file = File::create(&tmp_path)?;
        tmp_file.write_all(data)?;
        tmp_file.sync_all()?;
    }

    match fs::rename(&tmp_path, path) {
        Ok(()) => Ok(()),
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            Err(StorageError::Io(err))
        }
    }
}

/// Atomically serializes `value` as pretty JSON to `path`.
pub fn atomic_write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), StorageError> {
    let bytes = serde_json::to_vec_pretty(value)?;
    atomic_write_bytes(path, &bytes)
}

/// Security attestation metadata captured by the typestate start pipeline and
/// runtime monitors, persisted with the session and embedded into `manifest.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionAttestation {
    pub build_id: String,
    pub build_profile: String,
    pub service_binary_sha256: String,
    pub pipeline_digest: String,
    pub lockdown_enforced: bool,
    pub anti_vm_passed: bool,
    pub clock_tampering_detected: bool,
    pub environment_violations_detected: bool,
    #[serde(default)]
    pub local_ai_detected: bool,
    #[serde(default)]
    pub gpu_anomaly_detected: bool,
}

/// Full persisted session record stored atomically in `state/current_session.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedSession {
    pub session: ExamSession,
    pub exam_title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instructions: Option<String>,
    #[serde(default)]
    pub allowed_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<SessionAttestation>,
}

/// Metadata recorded when a one-time exam token is consumed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsumedTokenRecord {
    pub session_id: Uuid,
    pub consumed_at: DateTime<Utc>,
}

/// Persistent store of consumed token SHA-256 hashes (`state/consumed_tokens.json`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConsumedTokensFile {
    pub tokens: BTreeMap<String, ConsumedTokenRecord>,
}

/// Manages persistent files under `<data_dir>/state/`, `<data_dir>/logs/`, `<data_dir>/bundles/`,
/// and the configured workspace root directory.
#[derive(Debug, Clone)]
pub struct StateStore {
    data_dir: PathBuf,
    state_dir: PathBuf,
    current_session_path: PathBuf,
    consumed_tokens_path: PathBuf,
    result_history_path: PathBuf,
    bundles_dir: PathBuf,
    results_dir: PathBuf,
    workspaces_dir: PathBuf,
    audit_log_path: PathBuf,
    bundle_key_path: PathBuf,
}

impl StateStore {
    /// Initializes directory layout under `data_dir` (and optional custom `workspace_root`).
    pub fn new(data_dir: impl Into<PathBuf>) -> Result<Self, StorageError> {
        Self::with_workspace_root(data_dir, None)
    }

    /// Initializes directory layout under `data_dir`, optionally placing candidate workspaces
    /// under `workspace_root` (e.g. `C:\ExamWorkspace`) instead of `<data_dir>/workspaces`.
    pub fn with_workspace_root(
        data_dir: impl Into<PathBuf>,
        workspace_root: Option<PathBuf>,
    ) -> Result<Self, StorageError> {
        let data_dir = data_dir.into();
        let state_dir = data_dir.join("state");
        let logs_dir = data_dir.join("logs");
        let bundles_dir = data_dir.join("bundles");
        let results_dir = data_dir.join("results");
        let workspaces_dir = workspace_root.unwrap_or_else(|| data_dir.join("workspaces"));

        fs::create_dir_all(&state_dir)?;
        fs::create_dir_all(&logs_dir)?;
        fs::create_dir_all(&bundles_dir)?;
        fs::create_dir_all(&results_dir)?;
        fs::create_dir_all(&workspaces_dir)?;

        Ok(Self {
            current_session_path: state_dir.join("current_session.json"),
            consumed_tokens_path: state_dir.join("consumed_tokens.json"),
            result_history_path: state_dir.join("result_history.json"),
            bundle_key_path: state_dir.join("bundle.key"),
            audit_log_path: logs_dir.join("audit.jsonl"),
            state_dir,
            bundles_dir,
            results_dir,
            workspaces_dir,
            data_dir,
        })
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub fn workspaces_dir(&self) -> &Path {
        &self.workspaces_dir
    }

    pub fn bundles_dir(&self) -> &Path {
        &self.bundles_dir
    }

    pub fn results_dir(&self) -> &Path {
        &self.results_dir
    }

    pub fn audit_log_path(&self) -> &Path {
        &self.audit_log_path
    }

    pub fn bundle_key_path(&self) -> &Path {
        &self.bundle_key_path
    }

    pub fn load_current_session(&self) -> Result<Option<PersistedSession>, StorageError> {
        if !self.current_session_path.exists() {
            return Ok(None);
        }
        let bytes = fs::read(&self.current_session_path)?;
        let record: PersistedSession = serde_json::from_slice(&bytes)?;
        Ok(Some(record))
    }

    pub fn save_current_session(&self, record: &PersistedSession) -> Result<(), StorageError> {
        atomic_write_json(&self.current_session_path, record)
    }

    pub fn load_consumed_tokens(&self) -> Result<ConsumedTokensFile, StorageError> {
        if !self.consumed_tokens_path.exists() {
            return Ok(ConsumedTokensFile::default());
        }
        let bytes = fs::read(&self.consumed_tokens_path)?;
        let data: ConsumedTokensFile = serde_json::from_slice(&bytes)?;
        Ok(data)
    }

    pub fn save_consumed_tokens(&self, tokens: &ConsumedTokensFile) -> Result<(), StorageError> {
        atomic_write_json(&self.consumed_tokens_path, tokens)
    }

    pub fn load_result_history(&self) -> Result<Vec<ExamResultRecord>, StorageError> {
        if !self.result_history_path.exists() {
            return Ok(Vec::new());
        }
        let bytes = fs::read(&self.result_history_path)?;
        let records: Vec<ExamResultRecord> = serde_json::from_slice(&bytes)?;
        Ok(records)
    }

    pub fn save_result_history(&self, records: &[ExamResultRecord]) -> Result<(), StorageError> {
        atomic_write_json(&self.result_history_path, &records)
    }

    /// Writes a human-readable delivery receipt to `<workspaces_dir>/receipt_<exam_id>.txt`.
    pub fn write_receipt_file(&self, exam_id: &str, content: &str) -> Result<PathBuf, StorageError> {
        let safe_exam = sanitize_filename_part(exam_id);
        let path = self.workspaces_dir.join(format!("receipt_{safe_exam}.txt"));
        atomic_write_bytes(&path, content.as_bytes())?;
        Ok(path)
    }

    /// Writes an encrypted bundle atomically to
    /// `<data_dir>/bundles/<candidate_id>_<exam_id>_<session_id>.exambundle`.
    pub fn write_encrypted_bundle(
        &self,
        candidate_id: &str,
        exam_id: &str,
        session_id: Uuid,
        encrypted_bytes: &[u8],
    ) -> Result<PathBuf, StorageError> {
        let safe_cand = sanitize_filename_part(candidate_id);
        let safe_exam = sanitize_filename_part(exam_id);
        let path = self
            .bundles_dir
            .join(format!("{safe_cand}_{safe_exam}_{session_id}.exambundle"));
        atomic_write_bytes(&path, encrypted_bytes)?;
        Ok(path)
    }
}

fn sanitize_filename_part(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Entry describing a single file archived inside a submission ZIP bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestFileEntry {
    pub relative_path: String,
    pub size_bytes: u64,
    pub sha256: String,
}

/// SHA-256 manifest + security attestation embedded as `manifest.json` inside every
/// submission ZIP bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleManifest {
    pub session_id: Uuid,
    pub exam_id: String,
    pub candidate_id: String,
    pub language: String,
    pub source_filename: String,
    #[serde(default)]
    pub packaging_order: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub files: Vec<ManifestFileEntry>,
    #[serde(default)]
    pub build_id: String,
    #[serde(default)]
    pub build_profile: String,
    #[serde(default)]
    pub service_binary_sha256: String,
    #[serde(default)]
    pub pipeline_digest: String,
    #[serde(default)]
    pub lockdown_enforced: bool,
    #[serde(default)]
    pub anti_vm_passed: bool,
    #[serde(default)]
    pub clock_tampering_detected: bool,
    #[serde(default)]
    pub environment_violations_detected: bool,
    #[serde(default)]
    pub local_ai_detected: bool,
    #[serde(default)]
    pub gpu_anomaly_detected: bool,
    #[serde(default)]
    pub audit_log_included: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_log_sha256: Option<String>,
}

/// In-memory ZIP archive and metadata produced before encryption.
#[derive(Debug, Clone)]
pub struct BundleArchive {
    pub zip_bytes: Vec<u8>,
    pub manifest: BundleManifest,
    pub zip_sha256: String,
}

/// Maximum directory recursion depth when walking a candidate workspace.
const MAX_WORKSPACE_DEPTH: usize = 32;

/// Maximum total uncompressed bytes read from a candidate workspace into a bundle (64 MiB).
const MAX_BUNDLE_TOTAL_BYTES: u64 = 64 * 1024 * 1024;

/// Recursively marks all regular files inside `workspace_dir` as read-only so the
/// candidate cannot modify them after expiry or submission.
pub fn freeze_workspace_readonly(workspace_dir: &Path) -> Result<usize, StorageError> {
    if !workspace_dir.exists() {
        return Ok(0);
    }
    let canonical_root = fs::canonicalize(workspace_dir)?;
    let mut files = Vec::new();
    let mut visited = HashSet::new();
    visited.insert(canonical_root.clone());
    collect_workspace_files(
        &canonical_root,
        &canonical_root,
        0,
        &mut visited,
        &mut files,
    )?;

    let mut frozen = 0usize;
    for (_, abs_path) in files {
        let sym_meta = fs::symlink_metadata(&abs_path)?;
        if sym_meta.file_type().is_symlink() || !sym_meta.file_type().is_file() {
            continue;
        }
        let mut perms = sym_meta.permissions();
        if !perms.readonly() {
            perms.set_readonly(true);
            fs::set_permissions(&abs_path, perms)?;
        }
        frozen += 1;
    }
    Ok(frozen)
}

/// Collects all regular non-symlink files inside `workspace_dir`, verifies containment
/// against path traversal, orders them according to `session.packaging_order` (followed
/// by any remaining files lexicographically), embeds `audit.jsonl` (when provided) and
/// security attestation into `manifest.json`, and returns the ZIP archive bytes.
pub fn create_workspace_bundle(
    workspace_dir: &Path,
    session: &ExamSession,
    audit_log_path: Option<&Path>,
    attestation: Option<&SessionAttestation>,
    now: DateTime<Utc>,
) -> Result<BundleArchive, StorageError> {
    let mut discovered: Vec<(String, PathBuf)> = Vec::new();
    if workspace_dir.exists() {
        let canonical_root = fs::canonicalize(workspace_dir)?;
        let mut visited = HashSet::new();
        visited.insert(canonical_root.clone());
        collect_workspace_files(
            &canonical_root,
            &canonical_root,
            0,
            &mut visited,
            &mut discovered,
        )?;
    }
    discovered.sort_by(|a, b| a.0.cmp(&b.0));

    // Order files strictly by `session.packaging_order` first, then remaining files alphabetically.
    let mut by_rel: BTreeMap<String, PathBuf> = discovered.into_iter().collect();
    let mut ordered_files: Vec<(String, PathBuf)> = Vec::with_capacity(by_rel.len());
    let mut seen: HashSet<String> = HashSet::new();

    for expected in &session.packaging_order {
        let normalized = expected.replace('\\', "/");
        if let Some(abs_path) = by_rel.remove(&normalized) {
            seen.insert(normalized.clone());
            ordered_files.push((normalized, abs_path));
        }
    }
    for (rel, abs_path) in by_rel {
        if seen.insert(rel.clone()) {
            ordered_files.push((rel, abs_path));
        }
    }

    let mut cursor = Cursor::new(Vec::new());
    let mut manifest_entries = Vec::with_capacity(ordered_files.len());
    let mut audit_log_included = false;
    let mut audit_log_sha256: Option<String> = None;

    {
        let mut zip = ZipWriter::new(&mut cursor);
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

        let mut total_bytes_read: u64 = 0;

        for (rel_path, abs_path) in &ordered_files {
            // Re-verify symlink_metadata right before opening to mitigate TOCTOU symlink swaps.
            let sym_meta = fs::symlink_metadata(abs_path)?;
            if sym_meta.file_type().is_symlink() || !sym_meta.file_type().is_file() {
                continue;
            }
            if total_bytes_read.saturating_add(sym_meta.len()) > MAX_BUNDLE_TOTAL_BYTES {
                return Err(StorageError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "workspace bundle exceeds maximum allowed size of {} bytes",
                        MAX_BUNDLE_TOTAL_BYTES
                    ),
                )));
            }
            let mut file = File::open(abs_path)?;
            let mut buf = Vec::new();
            file.read_to_end(&mut buf)?;
            total_bytes_read = total_bytes_read.saturating_add(buf.len() as u64);

            let file_hash = sha256_hex(&buf);
            manifest_entries.push(ManifestFileEntry {
                relative_path: rel_path.clone(),
                size_bytes: buf.len() as u64,
                sha256: file_hash,
            });

            zip.start_file(rel_path, options)?;
            zip.write_all(&buf)?;
        }

        if let Some(audit_path) = audit_log_path {
            if audit_path.exists() {
                let audit_bytes = fs::read(audit_path)?;
                audit_log_sha256 = Some(sha256_hex(&audit_bytes));
                audit_log_included = true;
                zip.start_file("audit.jsonl", options)?;
                zip.write_all(&audit_bytes)?;
            }
        }

        let att = attestation.cloned().unwrap_or_default();
        let manifest = BundleManifest {
            session_id: session.id,
            exam_id: session.exam_id.clone(),
            candidate_id: session.candidate_id.clone(),
            language: session.language.to_string(),
            source_filename: session.source_filename.clone(),
            packaging_order: session.packaging_order.clone(),
            created_at: now,
            files: manifest_entries.clone(),
            build_id: att.build_id,
            build_profile: att.build_profile,
            service_binary_sha256: att.service_binary_sha256,
            pipeline_digest: att.pipeline_digest,
            lockdown_enforced: att.lockdown_enforced,
            anti_vm_passed: att.anti_vm_passed,
            clock_tampering_detected: att.clock_tampering_detected,
            environment_violations_detected: att.environment_violations_detected,
            local_ai_detected: att.local_ai_detected,
            gpu_anomaly_detected: att.gpu_anomaly_detected,
            audit_log_included,
            audit_log_sha256: audit_log_sha256.clone(),
        };

        let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
        zip.start_file("manifest.json", options)?;
        zip.write_all(&manifest_bytes)?;
        zip.finish()?;
    }

    let zip_bytes = cursor.into_inner();
    let zip_sha256 = sha256_hex(&zip_bytes);
    let att = attestation.cloned().unwrap_or_default();
    let manifest = BundleManifest {
        session_id: session.id,
        exam_id: session.exam_id.clone(),
        candidate_id: session.candidate_id.clone(),
        language: session.language.to_string(),
        source_filename: session.source_filename.clone(),
        packaging_order: session.packaging_order.clone(),
        created_at: now,
        files: manifest_entries,
        build_id: att.build_id,
        build_profile: att.build_profile,
        service_binary_sha256: att.service_binary_sha256,
        pipeline_digest: att.pipeline_digest,
        lockdown_enforced: att.lockdown_enforced,
        anti_vm_passed: att.anti_vm_passed,
        clock_tampering_detected: att.clock_tampering_detected,
        environment_violations_detected: att.environment_violations_detected,
        local_ai_detected: att.local_ai_detected,
        gpu_anomaly_detected: att.gpu_anomaly_detected,
        audit_log_included,
        audit_log_sha256,
    };

    Ok(BundleArchive {
        zip_bytes,
        manifest,
        zip_sha256,
    })
}

fn collect_workspace_files(
    root: &Path,
    current: &Path,
    depth: usize,
    visited_dirs: &mut HashSet<PathBuf>,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), StorageError> {
    if depth >= MAX_WORKSPACE_DEPTH {
        return Ok(());
    }
    for entry_res in fs::read_dir(current)? {
        let entry = entry_res?;
        let path = entry.path();

        // Use symlink_metadata (does NOT follow symlinks or NTFS junctions).
        let sym_meta = fs::symlink_metadata(&path)?;
        let file_type = sym_meta.file_type();
        if file_type.is_symlink() {
            continue;
        }

        let safe_path = ensure_path_within(root, &path)?;
        if file_type.is_dir() {
            if visited_dirs.insert(safe_path.clone()) {
                collect_workspace_files(root, &safe_path, depth + 1, visited_dirs, out)?;
            }
        } else if file_type.is_file() {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            // Never allow a student file named `manifest.json` or `audit.jsonl` to collide
            // with service-generated bundle metadata.
            if rel.eq_ignore_ascii_case("manifest.json") || rel.eq_ignore_ascii_case("audit.jsonl")
            {
                continue;
            }
            out.push((rel, safe_path));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use exam_domain::{ExamConfig, ExamLanguage};
    use zip::ZipArchive;

    #[test]
    fn atomic_write_overwrites_cleanly() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let target = tmp.path().join("state").join("current_session.json");

        atomic_write_bytes(&target, br#"{"v":1}"#).expect("first write");
        assert_eq!(fs::read_to_string(&target).unwrap(), r#"{"v":1}"#);

        atomic_write_bytes(&target, br#"{"v":2}"#).expect("second write");
        assert_eq!(fs::read_to_string(&target).unwrap(), r#"{"v":2}"#);
    }

    #[test]
    fn workspace_bundle_respects_packaging_order_and_freezes_readonly() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let ws = tmp.path().join("ws");
        fs::create_dir_all(ws.join("src")).expect("mkdir");
        fs::write(ws.join("solution.py"), b"print('ok')").expect("write solution.py");
        fs::write(ws.join("QUESTIONS.md"), b"# Q1").expect("write QUESTIONS.md");
        fs::write(ws.join("src").join("helper.py"), b"# helper").expect("write helper.py");

        let cfg = ExamConfig {
            exam_id: "PY101".into(),
            title: "Python Exam".into(),
            language: ExamLanguage::Python,
            source_filename: "solution.py".into(),
            prompt_filename: "QUESTIONS.md".into(),
            duration_secs: 600,
            allowed_files: vec!["solution.py".into(), "QUESTIONS.md".into()],
            dependencies: vec![],
            packaging_order: vec!["solution.py".into(), "QUESTIONS.md".into()],
            workspace_root: tmp.path().to_string_lossy().into_owned(),
            scheduled_start: None,
            scheduled_end: None,
            allow_recovery: false,
            enforce_lockdown: true,
            enforce_anti_vm: true,
        };
        let session = ExamSession::new(
            &cfg,
            "student-1",
            "deadbeef",
            ws.to_string_lossy().into_owned(),
            Utc::now(),
        )
        .expect("session");

        let frozen = freeze_workspace_readonly(&ws).expect("freeze");
        assert_eq!(frozen, 3);
        assert!(fs::metadata(ws.join("solution.py"))
            .unwrap()
            .permissions()
            .readonly());

        let archive = create_workspace_bundle(&ws, &session, None, None, Utc::now()).expect("bundle");
        assert_eq!(archive.manifest.language, "python");
        assert_eq!(archive.manifest.source_filename, "solution.py");
        assert_eq!(archive.manifest.files.len(), 3);
        // packaging_order places solution.py BEFORE QUESTIONS.md even though 'Q' < 's'
        assert_eq!(archive.manifest.files[0].relative_path, "solution.py");
        assert_eq!(archive.manifest.files[1].relative_path, "QUESTIONS.md");
        assert_eq!(archive.manifest.files[2].relative_path, "src/helper.py");

        let mut reader = ZipArchive::new(Cursor::new(&archive.zip_bytes)).expect("open zip");
        assert!(reader.by_name("solution.py").is_ok());
        assert!(reader.by_name("QUESTIONS.md").is_ok());
        assert!(reader.by_name("src/helper.py").is_ok());
        assert!(reader.by_name("manifest.json").is_ok());

        // Clear read-only before TempDir cleanup on Windows
        #[allow(clippy::permissions_set_readonly_false)]
        for rel in ["solution.py", "QUESTIONS.md", "src/helper.py"] {
            let p = ws.join(rel);
            let mut perms = fs::metadata(&p).unwrap().permissions();
            perms.set_readonly(false);
            let _ = fs::set_permissions(&p, perms);
        }
    }
}
