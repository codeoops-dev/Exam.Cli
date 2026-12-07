//! Hash-chained, tamper-evident JSON Lines audit log (`logs/audit.jsonl`).

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use exam_domain::AuditEventKind;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::security::sha256_hex;
use crate::storage::StorageError;

/// Genesis `prev_hash` value for the first entry in a hash-chained audit log.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Single hash-chained audit log record stored as one JSON line in `logs/audit.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLogEntry {
    /// 1-based monotonic sequence number.
    pub seq: u64,
    /// UTC timestamp when the event was recorded.
    pub timestamp: DateTime<Utc>,
    /// Associated session identifier, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<Uuid>,
    /// Domain audit event category.
    pub kind: AuditEventKind,
    /// Optional human-readable detail (never raw tokens or keys).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// SHA-256 hash of the previous entry (`GENESIS_HASH` for `seq == 1`).
    pub prev_hash: String,
    /// SHA-256 hash of this entry's canonical fields including `prev_hash`.
    pub entry_hash: String,
}

impl AuditLogEntry {
    /// Computes the deterministic SHA-256 hash over this entry's canonical fields.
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

/// Append-only, hash-chained audit log backed by `logs/audit.jsonl`.
#[derive(Debug, Clone)]
pub struct AuditLog {
    path: PathBuf,
    last_seq: u64,
    last_hash: String,
}

impl AuditLog {
    /// Opens (or initializes) the audit log at `path`, resuming the hash chain from
    /// the last persisted entry if the file already exists.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, StorageError> {
        let path = path.into();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }

        let mut last_seq = 0u64;
        let mut last_hash = GENESIS_HASH.to_string();

        if path.exists() {
            let file = File::open(&path)?;
            let reader = BufReader::new(file);
            for (idx, line_res) in reader.lines().enumerate() {
                let line = line_res?;
                if line.trim().is_empty() {
                    continue;
                }
                let entry: AuditLogEntry =
                    serde_json::from_str(&line).map_err(|e| StorageError::AuditCorruption {
                        line: idx + 1,
                        reason: format!("invalid JSON: {e}"),
                    })?;
                last_seq = entry.seq;
                last_hash = entry.entry_hash;
            }
        }

        Ok(Self {
            path,
            last_seq,
            last_hash,
        })
    }

    /// Returns the filesystem path of the audit log file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Appends a new hash-chained entry to `logs/audit.jsonl` and flushes it to disk.
    pub fn append(
        &mut self,
        timestamp: DateTime<Utc>,
        session_id: Option<Uuid>,
        kind: AuditEventKind,
        detail: Option<String>,
    ) -> Result<AuditLogEntry, StorageError> {
        let seq = self.last_seq + 1;
        let prev_hash = self.last_hash.clone();
        let entry_hash = AuditLogEntry::compute_hash(
            seq,
            &timestamp,
            session_id,
            kind,
            detail.as_deref(),
            &prev_hash,
        );

        let entry = AuditLogEntry {
            seq,
            timestamp,
            session_id,
            kind,
            detail,
            prev_hash,
            entry_hash: entry_hash.clone(),
        };

        let mut line = serde_json::to_string(&entry)?;
        line.push('\n');

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        file.write_all(line.as_bytes())?;
        file.sync_all()?;

        self.last_seq = seq;
        self.last_hash = entry_hash;

        Ok(entry)
    }

    /// Verifies the entire hash chain in `path`, returning the number of verified entries.
    pub fn verify_chain(path: &Path) -> Result<usize, StorageError> {
        if !path.exists() {
            return Ok(0);
        }

        let file = File::open(path)?;
        let reader = BufReader::new(file);
        let mut expected_seq = 1u64;
        let mut expected_prev = GENESIS_HASH.to_string();
        let mut count = 0usize;

        for (idx, line_res) in reader.lines().enumerate() {
            let line = line_res?;
            if line.trim().is_empty() {
                continue;
            }
            let line_no = idx + 1;
            let entry: AuditLogEntry =
                serde_json::from_str(&line).map_err(|e| StorageError::AuditCorruption {
                    line: line_no,
                    reason: format!("invalid JSON: {e}"),
                })?;

            if entry.seq != expected_seq {
                return Err(StorageError::AuditCorruption {
                    line: line_no,
                    reason: format!("expected seq {expected_seq}, found {}", entry.seq),
                });
            }
            if entry.prev_hash != expected_prev {
                return Err(StorageError::AuditCorruption {
                    line: line_no,
                    reason: "prev_hash chain link mismatch".to_string(),
                });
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
                return Err(StorageError::AuditCorruption {
                    line: line_no,
                    reason: "entry_hash digest mismatch (tampering detected)".to_string(),
                });
            }

            expected_seq += 1;
            expected_prev = entry.entry_hash;
            count += 1;
        }

        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_log_chain_appends_verifies_and_detects_tampering() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let log_path = tmp.path().join("logs").join("audit.jsonl");

        let session_id = Uuid::new_v4();
        let mut log = AuditLog::open(&log_path).expect("open");
        log.append(
            Utc::now(),
            Some(session_id),
            AuditEventKind::SessionCreated,
            Some("created".into()),
        )
        .expect("append 1");
        log.append(
            Utc::now(),
            Some(session_id),
            AuditEventKind::SessionStarted,
            None,
        )
        .expect("append 2");

        // Re-open and append a 3rd entry to confirm chain continuity across restarts
        let mut reopened = AuditLog::open(&log_path).expect("reopen");
        reopened
            .append(
                Utc::now(),
                Some(session_id),
                AuditEventKind::SessionFinalized,
                Some("sealed".into()),
            )
            .expect("append 3");

        assert_eq!(AuditLog::verify_chain(&log_path).expect("verify"), 3);

        // Tamper with the second line
        let content = fs::read_to_string(&log_path).expect("read");
        let tampered = content.replace("created", "TAMPERED");
        fs::write(&log_path, tampered).expect("write tampered");

        assert!(matches!(
            AuditLog::verify_chain(&log_path),
            Err(StorageError::AuditCorruption { line: 1, .. })
        ));
    }
}
