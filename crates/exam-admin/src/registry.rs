//! Organizer token assignment registry for tracking which candidate received which
//! exam, language, source file, and signed token.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use chrono::{DateTime, Utc};
use exam_domain::ExamLanguage;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::crypto::sha256_hex;

/// Errors returned by token registry operations.
#[derive(Debug, Error)]
pub enum RegistryError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

/// A single candidate exam token assignment record stored in the organizer registry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuedTokenRecord {
    pub candidate_id: String,
    pub candidate_name: String,
    pub exam_id: String,
    pub exam_title: String,
    pub language: ExamLanguage,
    pub source_filename: String,
    pub token_id: Uuid,
    pub token_preview: String,
    pub token_sha256: String,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// Persistent organizer registry of all issued one-time exam tokens.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenRegistry {
    pub records: Vec<IssuedTokenRecord>,
}

impl TokenRegistry {
    /// Loads a registry from `path`, returning an empty registry if the file does not exist yet.
    pub fn load_or_default(path: &Path) -> Result<Self, RegistryError> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let bytes = fs::read(path)?;
        let registry: Self = serde_json::from_slice(&bytes)?;
        Ok(registry)
    }

    /// Loads an existing registry from `path` (errors if the file does not exist).
    pub fn load(path: &Path) -> Result<Self, RegistryError> {
        let bytes = fs::read(path)?;
        let registry: Self = serde_json::from_slice(&bytes)?;
        Ok(registry)
    }

    /// Persists the registry as pretty-printed JSON to `path`.
    pub fn save(&self, path: &Path) -> Result<(), RegistryError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let json = serde_json::to_string_pretty(self)?;
        fs::write(path, format!("{json}\n"))?;
        Ok(())
    }

    /// Appends a new issued token record to the registry.
    pub fn push(&mut self, record: IssuedTokenRecord) {
        self.records.push(record);
    }

    /// Renders a clean, aligned organizer table of all issued assignments.
    pub fn format_table(&self) -> String {
        if self.records.is_empty() {
            return "No issued exam tokens found in registry.\n".to_string();
        }

        let headers = [
            "CANDIDATE ID",
            "CANDIDATE NAME",
            "EXAM ID",
            "LANGUAGE",
            "SOURCE FILE",
            "TOKEN ID",
            "ISSUED AT (UTC)",
        ];

        let rows: Vec<[String; 7]> = self
            .records
            .iter()
            .map(|r| {
                [
                    r.candidate_id.clone(),
                    r.candidate_name.clone(),
                    r.exam_id.clone(),
                    r.language.to_string(),
                    r.source_filename.clone(),
                    r.token_id.to_string(),
                    r.issued_at.format("%Y-%m-%d %H:%M:%SZ").to_string(),
                ]
            })
            .collect();

        let mut widths = headers.map(str::len);
        for row in &rows {
            for (i, cell) in row.iter().enumerate() {
                widths[i] = widths[i].max(cell.len());
            }
        }

        let mut out = String::new();
        for (i, h) in headers.iter().enumerate() {
            if i > 0 {
                out.push_str("  ");
            }
            let _ = write!(&mut out, "{h:<width$}", width = widths[i]);
        }
        out.push('\n');

        for (i, w) in widths.iter().enumerate() {
            if i > 0 {
                out.push_str("  ");
            }
            for _ in 0..*w {
                out.push('-');
            }
        }
        out.push('\n');

        for row in &rows {
            for (i, cell) in row.iter().enumerate() {
                if i > 0 {
                    out.push_str("  ");
                }
                let _ = write!(&mut out, "{cell:<width$}", width = widths[i]);
            }
            out.push('\n');
        }

        out
    }
}

/// Builds a redacted preview of a raw token (safe for organizer display) plus its SHA-256 hash.
pub fn token_preview_and_hash(raw_token: &str) -> (String, String) {
    let hash = sha256_hex(raw_token.as_bytes());
    let preview = if raw_token.len() > 24 {
        format!(
            "{}...{}",
            &raw_token[..14],
            &raw_token[raw_token.len() - 6..]
        )
    } else {
        raw_token.to_string()
    };
    (preview, hash)
}
