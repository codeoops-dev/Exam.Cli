//! Organizer Console (`exam-admin`) library for **Exam.Cli**.
//!
//! Provides:
//! - [`crypto`]: Asymmetric Ed25519 + X25519 key generation, `EXAM2.*` Ed25519 signed tokens
//!   (plus legacy `EXAM1.*` HMAC-SHA256), v2 X25519 + AES-256-GCM hybrid `.exambundle`
//!   encryption/decryption (plus legacy v1), and Ed25519 signed result envelopes.
//! - [`exam`]: Language-agnostic exam definitions, starter templates, and dependency hashing.
//! - [`registry`]: Persistent organizer assignment registry and formatted table display.
//! - [`bundle`]: Strict `.exambundle` decryption, manifest/SHA-256 verification, and safe extraction.
//! - [`results`]: Signed `.examresult` publishing and CSV / JSON / HTML report export.

pub mod bundle;
pub mod crypto;
pub mod exam;
pub mod registry;
pub mod results;

use chrono::{DateTime, Duration, Utc};
use exam_domain::SignedTokenPayload;
use uuid::Uuid;

use crate::crypto::{sign_token, sign_token_ed25519, CryptoError, KEY_LEN};
use crate::exam::ExamDefinition;
use crate::registry::{token_preview_and_hash, IssuedTokenRecord};

/// Result of issuing a candidate-bound signed one-time exam token.
#[derive(Debug, Clone)]
pub struct IssuedToken {
    pub raw_token: String,
    pub payload: SignedTokenPayload,
    pub record: IssuedTokenRecord,
}

fn build_and_validate_payload(
    exam: &ExamDefinition,
    candidate_id: impl Into<String>,
    candidate_name: impl Into<String>,
    valid_hours: u64,
    required_build_id: Option<String>,
    now: DateTime<Utc>,
) -> Result<SignedTokenPayload, CryptoError> {
    let valid_hours = valid_hours.max(1);
    let expires_at = now + Duration::hours(valid_hours as i64);

    let required_build_id = required_build_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let payload = SignedTokenPayload {
        token_id: Uuid::new_v4(),
        exam_id: exam.exam_id.clone(),
        exam_title: exam.title.clone(),
        language: exam.language.clone(),
        candidate_id: candidate_id.into(),
        candidate_name: candidate_name.into(),
        source_filename: exam.source_filename.clone(),
        prompt_filename: exam.prompt_filename.clone(),
        duration_secs: exam.duration_secs,
        packaging_order: exam.packaging_order.clone(),
        dependencies: exam
            .dependencies
            .iter()
            .map(|d| d.relative_path.clone())
            .collect(),
        scheduled_start: exam.scheduled_start,
        scheduled_end: exam.scheduled_end,
        issued_at: now,
        expires_at,
        allow_recovery: false,
        required_build_id,
    };

    // If scheduled_start is in the future, validate invariants at max(now, scheduled_start)
    // so organizers can issue tokens ahead of an upcoming exam window.
    let validation_time = match payload.scheduled_start {
        Some(start) if start > now => start,
        _ => now,
    };
    payload.validate_at(validation_time)?;
    Ok(payload)
}

fn build_issued_token(payload: SignedTokenPayload, raw_token: String) -> IssuedToken {
    let (token_preview, token_sha256) = token_preview_and_hash(&raw_token);

    let record = IssuedTokenRecord {
        candidate_id: payload.candidate_id.clone(),
        candidate_name: payload.candidate_name.clone(),
        exam_id: payload.exam_id.clone(),
        exam_title: payload.exam_title.clone(),
        language: payload.language.clone(),
        source_filename: payload.source_filename.clone(),
        token_id: payload.token_id,
        token_preview,
        token_sha256,
        issued_at: payload.issued_at,
        expires_at: payload.expires_at,
    };

    IssuedToken {
        raw_token,
        payload,
        record,
    }
}

/// Issues a unique candidate-bound Ed25519 signed one-time token (`EXAM2.<payload>.<sig>`,
/// `allow_recovery: false`) using the organizer's 32-byte Ed25519 private key.
pub fn issue_candidate_token(
    exam: &ExamDefinition,
    signing_private: &[u8; KEY_LEN],
    candidate_id: impl Into<String>,
    candidate_name: impl Into<String>,
    valid_hours: u64,
    now: DateTime<Utc>,
) -> Result<IssuedToken, CryptoError> {
    issue_candidate_token_with_build_id(
        exam,
        signing_private,
        candidate_id,
        candidate_name,
        valid_hours,
        None,
        now,
    )
}

/// Issues a unique candidate-bound Ed25519 signed one-time token (`EXAM2.<payload>.<sig>`,
/// `allow_recovery: false`) with an optional `required_build_id` constraint.
pub fn issue_candidate_token_with_build_id(
    exam: &ExamDefinition,
    signing_private: &[u8; KEY_LEN],
    candidate_id: impl Into<String>,
    candidate_name: impl Into<String>,
    valid_hours: u64,
    required_build_id: Option<String>,
    now: DateTime<Utc>,
) -> Result<IssuedToken, CryptoError> {
    let payload = build_and_validate_payload(
        exam,
        candidate_id,
        candidate_name,
        valid_hours,
        required_build_id,
        now,
    )?;
    let raw_token = sign_token_ed25519(&payload, signing_private)?;
    Ok(build_issued_token(payload, raw_token))
}

/// Issues a legacy v1 HMAC-SHA256 signed one-time token (`EXAM1.<payload>.<sig>`,
/// `allow_recovery: false`) for backward compatibility.
pub fn issue_candidate_token_hmac(
    exam: &ExamDefinition,
    signing_key: &[u8; KEY_LEN],
    candidate_id: impl Into<String>,
    candidate_name: impl Into<String>,
    valid_hours: u64,
    now: DateTime<Utc>,
) -> Result<IssuedToken, CryptoError> {
    let payload =
        build_and_validate_payload(exam, candidate_id, candidate_name, valid_hours, None, now)?;
    let raw_token = sign_token(&payload, signing_key)?;
    Ok(build_issued_token(payload, raw_token))
}
