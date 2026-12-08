//! Strict decryption, cryptographic verification, security attestation, audit-chain
//! verification, and optional safe extraction of encrypted `.exambundle` archives
//! produced by `exam-service` (both v2 X25519 hybrid and legacy v1 symmetric AES-256-GCM).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};

use chrono::{DateTime, Utc};
use exam_domain::{AuditEventKind, ExamLanguage};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::crypto::{
    bundle_aad, decrypt_bundle_auto, encrypt_bundle, encrypt_bundle_v2, sha256_hex, CryptoError,
    KEY_LEN,
};

/// Genesis `prev_hash` value matching `exam-service::storage::audit::GENESIS_HASH`.
pub const AUDIT_GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Maximum total uncompressed bytes permitted when reading a `.exambundle` ZIP archive (256 MiB)
/// to defend against ZIP decompression bombs.
pub const MAX_TOTAL_UNCOMPRESSED_BYTES: u64 = 256 * 1024 * 1024;

/// Single hash-chained audit log record matching `exam-service::storage::audit::AuditLogEntry`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLogEntry {
    pub seq: u64,
    pub timestamp: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<Uuid>,
    pub kind: AuditEventKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub prev_hash: String,
    pub entry_hash: String,
}

impl AuditLogEntry {
    /// Computes the exact deterministic SHA-256 hash matching
    /// `exam-service::storage::audit::AuditLogEntry::compute_hash`.
    pub fn compute_hash(
        seq: u64,
        timestamp: &DateTime<Utc>,
        session_id: Option<Uuid>,
        kind: AuditEventKind,
        detail: Option<&str>,
        prev_hash: &str,
    ) -> String {
        let kind_str = serde_json::to_string(&kind).unwrap_or_else(|_| "\"unknown\"".to_string());
        let session_str = session_id
            .map(|id| id.to_string())
            .unwrap_or_else(|| "-".to_string());
        let detail_str = detail.unwrap_or("");
        let canonical = format!(
            "{seq}|{}|{session_str}|{kind_str}|{detail_str}|{prev_hash}",
            timestamp.to_rfc3339()
        );
        sha256_hex(canonical.as_bytes())
    }
}

/// Entry describing a single file archived inside a submission ZIP bundle.
/// Matches `exam-service::storage::ManifestFileEntry`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestFileEntry {
    pub relative_path: String,
    pub size_bytes: u64,
    pub sha256: String,
}

/// SHA-256 manifest and security attestation embedded as `manifest.json` inside every
/// submission ZIP bundle. Compatible with both legacy and hardened `exam-service` manifests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleManifest {
    pub session_id: Uuid,
    pub exam_id: String,
    pub candidate_id: String,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub language: Option<ExamLanguage>,
    #[serde(default)]
    pub source_filename: Option<String>,
    #[serde(default)]
    pub packaging_order: Vec<String>,
    #[serde(default)]
    pub build_id: Option<String>,
    #[serde(default)]
    pub build_profile: Option<String>,
    #[serde(default)]
    pub service_binary_sha256: Option<String>,
    #[serde(default)]
    pub pipeline_digest: Option<String>,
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
    pub files: Vec<ManifestFileEntry>,
}

/// Errors returned when a `.exambundle` fails any cryptographic, integrity, or security attestation check.
#[derive(Debug, Error)]
pub enum BundleError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("{0}")]
    Crypto(#[from] CryptoError),

    #[error("invalid ZIP archive: {0}")]
    InvalidZip(#[from] zip::result::ZipError),

    #[error("manifest.json missing from bundle archive")]
    MissingManifest,

    #[error("invalid manifest.json: {0}")]
    InvalidManifest(#[from] serde_json::Error),

    #[error("session_id mismatch: expected '{expected}', manifest has '{actual}'")]
    SessionIdMismatch { expected: Uuid, actual: Uuid },

    #[error("exam_id mismatch: expected '{expected}', manifest has '{actual}'")]
    ExamIdMismatch { expected: String, actual: String },

    #[error("candidate_id mismatch: expected '{expected}', manifest has '{actual}'")]
    CandidateIdMismatch { expected: String, actual: String },

    #[error("unsafe path or symlink in archive: '{0}'")]
    UnsafeArchivePath(String),

    #[error("duplicate file entry in manifest: '{0}'")]
    DuplicateManifestEntry(String),

    #[error("file listed in manifest is missing from ZIP archive: '{0}'")]
    MissingArchiveFile(String),

    #[error("file '{path}' size mismatch: manifest says {expected} bytes, actual is {actual} bytes")]
    FileSizeMismatch {
        path: String,
        expected: u64,
        actual: u64,
    },

    #[error("file '{path}' SHA-256 mismatch: expected {expected}, actual {actual}")]
    FileHashMismatch {
        path: String,
        expected: String,
        actual: String,
    },

    #[error("required file '{0}' from packaging order is missing from bundle")]
    MissingRequiredFile(String),

    #[error("security attestation failed: {0}")]
    AttestationFailed(String),

    #[error("audit log verification failed: {0}")]
    AuditLogInvalid(String),

    #[error("ZIP archive exceeds maximum uncompressed size limit ({limit_bytes} bytes)")]
    ArchiveTooLarge { limit_bytes: u64 },
}

/// Parameters controlling `.exambundle` verification.
#[derive(Debug, Clone)]
pub struct VerifyBundleRequest {
    pub bundle_path: PathBuf,
    pub bundle_key: [u8; KEY_LEN],
    pub session_id: Uuid,
    pub exam_id: String,
    pub candidate_id: String,
    pub expected_order: Vec<String>,
    pub extract_to: Option<PathBuf>,
    pub expected_build_id: Option<String>,
    pub expected_binary_sha256: Option<String>,
    pub allow_dev_bundle: bool,
}

/// Summary returned when a `.exambundle` passes all cryptographic, integrity, and attestation checks.
#[derive(Debug, Clone)]
pub struct VerificationReport {
    pub manifest: BundleManifest,
    pub encrypted_sha256: String,
    pub zip_sha256: String,
    pub extracted_to: Option<PathBuf>,
    pub verified_file_count: usize,
    pub audit_entries_verified: usize,
}

fn normalize_zip_rel_path(raw: &str) -> Result<String, BundleError> {
    let normalized = raw.replace('\\', "/");
    if normalized.trim().is_empty() || normalized.starts_with('/') || normalized.contains(':') {
        return Err(BundleError::UnsafeArchivePath(raw.to_string()));
    }
    let path = Path::new(&normalized);
    for comp in path.components() {
        match comp {
            Component::Normal(_) => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) | Component::CurDir => {
                return Err(BundleError::UnsafeArchivePath(raw.to_string()));
            }
        }
    }
    Ok(normalized)
}

/// Verifies an `audit.jsonl` payload byte-for-byte against `exam-service`'s hash chain
/// formula and rejects any disallowed security violation event.
pub fn verify_audit_jsonl(bytes: &[u8]) -> Result<usize, BundleError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|e| BundleError::AuditLogInvalid(format!("audit.jsonl is not valid UTF-8: {e}")))?;

    let mut expected_seq = 1u64;
    let mut expected_prev = AUDIT_GENESIS_HASH.to_string();
    let mut count = 0usize;

    for (idx, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let line_no = idx + 1;
        let entry: AuditLogEntry = serde_json::from_str(line).map_err(|e| {
            BundleError::AuditLogInvalid(format!("invalid JSON at line {line_no}: {e}"))
        })?;

        if entry.seq != expected_seq {
            return Err(BundleError::AuditLogInvalid(format!(
                "sequence mismatch at line {line_no}: expected seq {expected_seq}, found {}",
                entry.seq
            )));
        }
        if entry.prev_hash != expected_prev {
            return Err(BundleError::AuditLogInvalid(format!(
                "prev_hash chain link mismatch at line {line_no}"
            )));
        }

        let recomputed = AuditLogEntry::compute_hash(
            entry.seq,
            &entry.timestamp,
            entry.session_id,
            entry.kind,
            entry.detail.as_deref(),
            &entry.prev_hash,
        );
        if entry.entry_hash != recomputed {
            return Err(BundleError::AuditLogInvalid(format!(
                "entry_hash digest mismatch at line {line_no} (audit log tampering detected)"
            )));
        }

        match entry.kind {
            AuditEventKind::ClockTamperingDetected => {
                return Err(BundleError::AuditLogInvalid(format!(
                    "disallowed event clock_tampering_detected at line {line_no}"
                )));
            }
            AuditEventKind::EnvironmentViolationDetected => {
                return Err(BundleError::AuditLogInvalid(format!(
                    "disallowed event environment_violation_detected at line {line_no}"
                )));
            }
            AuditEventKind::IntegrityCheckFailed => {
                return Err(BundleError::AuditLogInvalid(format!(
                    "disallowed event integrity_check_failed at line {line_no}"
                )));
            }
            AuditEventKind::SessionInvalidated => {
                return Err(BundleError::AuditLogInvalid(format!(
                    "disallowed event session_invalidated at line {line_no}"
                )));
            }
            AuditEventKind::LocalAiDetected => {
                return Err(BundleError::AuditLogInvalid(format!(
                    "disallowed event local_ai_detected at line {line_no}"
                )));
            }
            AuditEventKind::GpuAnomalyDetected => {
                return Err(BundleError::AuditLogInvalid(format!(
                    "disallowed event gpu_anomaly_detected at line {line_no}"
                )));
            }
            _ => {}
        }

        expected_seq += 1;
        expected_prev = entry.entry_hash;
        count += 1;
    }

    if count == 0 {
        return Err(BundleError::AuditLogInvalid(
            "audit.jsonl contains no audit entries".to_string(),
        ));
    }

    Ok(count)
}

/// Parses a GitHub Release `SHA256SUMS-<os>.txt` file and extracts the 64-character
/// lowercase SHA-256 hex digest for `exam-service*`.
pub fn parse_exam_service_sha256_from_sums(path: &Path) -> Result<String, BundleError> {
    let content = fs::read_to_string(path)?;
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(hash_token) = parts.next() else {
            continue;
        };
        let Some(file_token) = parts.next() else {
            continue;
        };
        let cleaned_name = file_token
            .trim_start_matches('*')
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(file_token);
        if cleaned_name.to_ascii_lowercase().starts_with("exam-service") {
            let hash_lower = hash_token.to_ascii_lowercase();
            if hash_lower.len() == 64 && hash_lower.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Ok(hash_lower);
            }
            return Err(BundleError::AttestationFailed(format!(
                "invalid SHA-256 digest for '{cleaned_name}' in {}",
                path.display()
            )));
        }
    }
    Err(BundleError::AttestationFailed(format!(
        "no exam-service* entry found in SHA256SUMS file {}",
        path.display()
    )))
}

/// Decrypts and strictly verifies a `.exambundle` file (auto-detecting v2 X25519 hybrid
/// vs legacy v1 symmetric AES-256-GCM envelope).
///
/// Checks performed:
/// 1. Envelope version auto-detection + authenticated decryption with exact AAD (`{session_id}:{exam_id}:{candidate_id}`).
/// 2. Valid ZIP archive without symlinks or path traversal entries, containing `manifest.json`.
/// 3. `manifest.json` `session_id`, `exam_id`, and `candidate_id` match expected values.
/// 4. Security attestation checks:
///    - Always rejects `clock_tampering_detected` or `environment_violations_detected`.
///    - Verifies `--expected-build-id` and `--expected-binary-sha256` if supplied.
///    - Unless `allow_dev_bundle == true`, requires `lockdown_enforced == true`, `anti_vm_passed == true`,
///      non-empty `pipeline_digest`, and a valid hash-chained `audit.jsonl`.
///    - Whenever `audit.jsonl` is present (or required), verifies its SHA-256 hash chain and rejects
///      `clock_tampering_detected`, `environment_violation_detected`, `integrity_check_failed`, and
///      `session_invalidated`.
/// 5. Every file listed in `manifest.json` exists in the ZIP archive, has a safe relative path,
///    matches its declared byte length, and matches its declared SHA-256 hash.
/// 6. Every file in `manifest.packaging_order` and `--expected-order` is present in the bundle.
/// 7. Only after all checks succeed, optionally extracts verified files to `extract_to`.
pub fn verify_bundle(req: &VerifyBundleRequest) -> Result<VerificationReport, BundleError> {
    let encrypted_bytes = fs::read(&req.bundle_path)?;
    let encrypted_sha256 = sha256_hex(&encrypted_bytes);

    let aad = bundle_aad(req.session_id, &req.exam_id, &req.candidate_id);
    let zip_bytes = decrypt_bundle_auto(&req.bundle_key, &encrypted_bytes, &aad)?;
    let zip_sha256 = sha256_hex(&zip_bytes);

    let mut archive = ZipArchive::new(Cursor::new(&zip_bytes))?;

    // Read all ZIP entries into memory keyed by normalized relative path, rejecting symlinks
    // and capping total uncompressed bytes against ZIP decompression bombs.
    let mut zip_entries: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut total_uncompressed: u64 = 0;
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        if entry.unix_mode().is_some_and(|mode| (mode & 0o170000) == 0o120000) {
            return Err(BundleError::UnsafeArchivePath(entry.name().to_string()));
        }
        if entry.is_dir() {
            continue;
        }
        let name = normalize_zip_rel_path(entry.name())?;
        let remaining = MAX_TOTAL_UNCOMPRESSED_BYTES.saturating_sub(total_uncompressed);
        if entry.size() > remaining {
            return Err(BundleError::ArchiveTooLarge {
                limit_bytes: MAX_TOTAL_UNCOMPRESSED_BYTES,
            });
        }
        let mut buf = Vec::new();
        (&mut entry).take(remaining + 1).read_to_end(&mut buf)?;
        if (buf.len() as u64) > remaining {
            return Err(BundleError::ArchiveTooLarge {
                limit_bytes: MAX_TOTAL_UNCOMPRESSED_BYTES,
            });
        }
        total_uncompressed = total_uncompressed.saturating_add(buf.len() as u64);
        zip_entries.insert(name, buf);
    }

    let manifest_bytes = zip_entries
        .get("manifest.json")
        .ok_or(BundleError::MissingManifest)?;
    let manifest: BundleManifest = serde_json::from_slice(manifest_bytes)?;

    if manifest.session_id != req.session_id {
        return Err(BundleError::SessionIdMismatch {
            expected: req.session_id,
            actual: manifest.session_id,
        });
    }
    if manifest.exam_id != req.exam_id {
        return Err(BundleError::ExamIdMismatch {
            expected: req.exam_id.clone(),
            actual: manifest.exam_id,
        });
    }
    if manifest.candidate_id != req.candidate_id {
        return Err(BundleError::CandidateIdMismatch {
            expected: req.candidate_id.clone(),
            actual: manifest.candidate_id,
        });
    }

    // Always reject bundles flagged for clock tampering, environment violations, local AI, or GPU anomalies.
    if manifest.clock_tampering_detected {
        return Err(BundleError::AttestationFailed(
            "manifest flags clock_tampering_detected = true".to_string(),
        ));
    }
    if manifest.environment_violations_detected {
        return Err(BundleError::AttestationFailed(
            "manifest flags environment_violations_detected = true".to_string(),
        ));
    }
    if manifest.local_ai_detected {
        return Err(BundleError::AttestationFailed(
            "manifest flags local_ai_detected = true".to_string(),
        ));
    }
    if manifest.gpu_anomaly_detected {
        return Err(BundleError::AttestationFailed(
            "manifest flags gpu_anomaly_detected = true".to_string(),
        ));
    }

    // Verify optional expected build_id and service_binary_sha256.
    if let Some(ref expected_build) = req.expected_build_id {
        let actual = manifest
            .build_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if actual != Some(expected_build.as_str()) {
            return Err(BundleError::AttestationFailed(format!(
                "build_id mismatch: expected '{expected_build}', manifest has '{}'",
                actual.unwrap_or("<missing>")
            )));
        }
    }
    if let Some(ref expected_sha) = req.expected_binary_sha256 {
        let actual = manifest
            .service_binary_sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if !actual.is_some_and(|a| a.eq_ignore_ascii_case(expected_sha.trim())) {
            return Err(BundleError::AttestationFailed(format!(
                "service_binary_sha256 mismatch: expected '{}', manifest has '{}'",
                expected_sha.trim(),
                actual.unwrap_or("<missing>")
            )));
        }
    }

    // Strict production attestation checks unless --allow-dev-bundle is set.
    if !req.allow_dev_bundle {
        let build_id = manifest
            .build_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        match build_id {
            Some(id) if id != "UNOFFICIAL-DEV-BUILD" && id.starts_with("OFFICIAL-") => {}
            other => {
                return Err(BundleError::AttestationFailed(format!(
                    "unofficial or missing build_id '{}' (production verification requires an OFFICIAL-* build; pass --allow-dev-bundle only for dev testing)",
                    other.unwrap_or("<missing>")
                )));
            }
        }
        if manifest.build_profile.as_deref() != Some("release") {
            return Err(BundleError::AttestationFailed(format!(
                "non-release build_profile '{}' (production verification requires 'release'; pass --allow-dev-bundle only for dev testing)",
                manifest.build_profile.as_deref().unwrap_or("<missing>")
            )));
        }
        if !manifest.lockdown_enforced {
            return Err(BundleError::AttestationFailed(
                "lockdown_enforced is false (pass --allow-dev-bundle only for non-production test bundles)"
                    .to_string(),
            ));
        }
        if !manifest.anti_vm_passed {
            return Err(BundleError::AttestationFailed(
                "anti_vm_passed is false (pass --allow-dev-bundle only for non-production test bundles)"
                    .to_string(),
            ));
        }
        let has_pipeline = manifest
            .pipeline_digest
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        if !has_pipeline {
            return Err(BundleError::AttestationFailed(
                "pipeline_digest is missing or empty".to_string(),
            ));
        }
    }

    // Verify audit.jsonl whenever present, or require it when !allow_dev_bundle.
    let audit_entries_verified = match zip_entries.get("audit.jsonl") {
        Some(audit_bytes) => verify_audit_jsonl(audit_bytes)?,
        None => {
            if !req.allow_dev_bundle {
                return Err(BundleError::AuditLogInvalid(
                    "audit.jsonl is missing from bundle archive".to_string(),
                ));
            }
            0
        }
    };

    let mut verified_paths: BTreeSet<String> = BTreeSet::new();
    for file_entry in &manifest.files {
        let rel_path = normalize_zip_rel_path(&file_entry.relative_path)?;
        if !verified_paths.insert(rel_path.clone()) {
            return Err(BundleError::DuplicateManifestEntry(rel_path));
        }

        let actual_bytes = zip_entries
            .get(&rel_path)
            .ok_or_else(|| BundleError::MissingArchiveFile(rel_path.clone()))?;

        let actual_len = actual_bytes.len() as u64;
        if actual_len != file_entry.size_bytes {
            return Err(BundleError::FileSizeMismatch {
                path: rel_path,
                expected: file_entry.size_bytes,
                actual: actual_len,
            });
        }

        let actual_hash = sha256_hex(actual_bytes);
        if actual_hash != file_entry.sha256.to_ascii_lowercase() {
            return Err(BundleError::FileHashMismatch {
                path: rel_path,
                expected: file_entry.sha256.clone(),
                actual: actual_hash,
            });
        }
    }

    // Verify all required files from manifest.packaging_order are present.
    for required in &manifest.packaging_order {
        let norm = normalize_zip_rel_path(required)?;
        if !verified_paths.contains(&norm) {
            return Err(BundleError::MissingRequiredFile(norm));
        }
    }

    // Verify all required files from CLI --expected-order are present.
    for required in &req.expected_order {
        let trimmed = required.trim();
        if trimmed.is_empty() {
            continue;
        }
        let norm = normalize_zip_rel_path(trimmed)?;
        if !verified_paths.contains(&norm) {
            return Err(BundleError::MissingRequiredFile(norm));
        }
    }

    // All checks passed! Extract verified files + manifest.json (+ audit.jsonl if present) if requested.
    let extracted_to = if let Some(ref dest_dir) = req.extract_to {
        fs::create_dir_all(dest_dir)?;
        for rel_path in &verified_paths {
            if let Some(bytes) = zip_entries.get(rel_path) {
                let target = dest_dir.join(rel_path);
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&target, bytes)?;
            }
        }
        fs::write(dest_dir.join("manifest.json"), manifest_bytes)?;
        if let Some(audit_bytes) = zip_entries.get("audit.jsonl") {
            fs::write(dest_dir.join("audit.jsonl"), audit_bytes)?;
        }
        Some(dest_dir.clone())
    } else {
        None
    };

    let verified_file_count = manifest.files.len();
    Ok(VerificationReport {
        manifest,
        encrypted_sha256,
        zip_sha256,
        extracted_to,
        verified_file_count,
        audit_entries_verified,
    })
}

fn pack_zip(manifest: &BundleManifest, files: &[(String, Vec<u8>)]) -> Result<Vec<u8>, BundleError> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut zip = ZipWriter::new(&mut cursor);
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

        for (rel_path, content) in files {
            zip.start_file(rel_path, options)?;
            zip.write_all(content)?;
        }

        let manifest_bytes = serde_json::to_vec_pretty(manifest)?;
        zip.start_file("manifest.json", options)?;
        zip.write_all(&manifest_bytes)?;
        zip.finish()?;
    }
    Ok(cursor.into_inner())
}

/// Packs `files` and `manifest.json` into a ZIP archive and encrypts it with legacy v1
/// symmetric AES-256-GCM.
pub fn build_encrypted_bundle(
    key: &[u8; KEY_LEN],
    manifest: &BundleManifest,
    files: &[(String, Vec<u8>)],
) -> Result<Vec<u8>, BundleError> {
    let zip_bytes = pack_zip(manifest, files)?;
    let aad = bundle_aad(manifest.session_id, &manifest.exam_id, &manifest.candidate_id);
    let encrypted = encrypt_bundle(key, &zip_bytes, &aad)?;
    Ok(encrypted)
}

/// Packs `files` and `manifest.json` into a ZIP archive and encrypts it with v2
/// X25519 + AES-256-GCM hybrid encryption using the organizer's public key.
pub fn build_encrypted_bundle_v2(
    bundle_public: &[u8; KEY_LEN],
    manifest: &BundleManifest,
    files: &[(String, Vec<u8>)],
) -> Result<Vec<u8>, BundleError> {
    let zip_bytes = pack_zip(manifest, files)?;
    let aad = bundle_aad(manifest.session_id, &manifest.exam_id, &manifest.candidate_id);
    let encrypted = encrypt_bundle_v2(bundle_public, &zip_bytes, &aad)?;
    Ok(encrypted)
}
