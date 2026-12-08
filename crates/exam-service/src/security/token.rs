//! Signed one-time exam token encoding/verification (`EXAM1.*` HMAC-SHA256 and
//! `EXAM2.*` Ed25519 asymmetric) and Ed25519 signed result verification.
//!
//! Wire formats:
//! - Legacy symmetric v1: `EXAM1.<b64url_no_pad(SignedTokenPayload JSON)>.<b64url_no_pad(HMAC-SHA256(key, "EXAM1." + payload_b64))>`
//! - Asymmetric v2:       `EXAM2.<b64url_no_pad(SignedTokenPayload JSON)>.<b64url_no_pad(Ed25519_sig_64B(priv, "EXAM2." + payload_b64))>`
//! - Signed result:       Ed25519 signature over `b"EXAMRESULT1." || serde_json::to_vec(&envelope.result)`

use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use exam_domain::{DomainError, ExamResultRecord, SignedResultEnvelope, SignedTokenPayload};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

/// Version 1 prefix for HMAC-SHA256 signed one-time exam tokens.
pub const SIGNED_TOKEN_PREFIX: &str = "EXAM1.";

/// Version 2 prefix for Ed25519 asymmetrically signed one-time exam tokens.
pub const SIGNED_TOKEN_PREFIX_V2: &str = "EXAM2.";

/// Domain-separation prefix for Ed25519 signed exam result records.
pub const RESULT_SIGNATURE_PREFIX: &[u8] = b"EXAMRESULT1.";

/// Deterministic development/demo HMAC signing key used only when `offline_demo_mode == true`
/// and no explicit `token_signing_key_base64` is configured.
pub const DEFAULT_DEMO_SIGNING_KEY: &[u8] = b"exam-cli-offline-demo-hmac-key!!";

/// Errors produced when signing or verifying tokens or signed results.
#[derive(Debug, Error)]
pub enum TokenError {
    #[error("invalid signed token format: {0}")]
    InvalidFormat(String),

    #[error("failed to decode base64 segment: {0}")]
    InvalidEncoding(#[from] base64::DecodeError),

    #[error("invalid cryptographic signature")]
    InvalidSignature,

    #[error("failed to parse signed payload JSON: {0}")]
    InvalidPayload(#[from] serde_json::Error),

    #[error("invalid signing or verifying key")]
    InvalidKey,

    #[error(transparent)]
    Domain(#[from] DomainError),
}

/// Returns `true` if `raw_token` uses either the `EXAM1.` or `EXAM2.` signed token format.
pub fn is_signed_token(raw_token: &str) -> bool {
    raw_token.starts_with(SIGNED_TOKEN_PREFIX) || raw_token.starts_with(SIGNED_TOKEN_PREFIX_V2)
}

/// Returns `true` if `raw_token` uses the Ed25519 `EXAM2.` signed token format.
pub fn is_ed25519_token(raw_token: &str) -> bool {
    raw_token.starts_with(SIGNED_TOKEN_PREFIX_V2)
}

/// Signs a [`SignedTokenPayload`] into the v1 `EXAM1.<payload_b64>.<sig_b64>` HMAC-SHA256 format.
pub fn sign_token(payload: &SignedTokenPayload, signing_key: &[u8]) -> Result<String, TokenError> {
    if signing_key.is_empty() {
        return Err(TokenError::InvalidKey);
    }

    let payload_json = serde_json::to_vec(payload)?;
    let payload_b64 = URL_SAFE_NO_PAD.encode(&payload_json);
    let signing_input = format!("{SIGNED_TOKEN_PREFIX}{payload_b64}");

    let mut mac = HmacSha256::new_from_slice(signing_key).map_err(|_| TokenError::InvalidKey)?;
    mac.update(signing_input.as_bytes());
    let signature = mac.finalize().into_bytes();
    let sig_b64 = URL_SAFE_NO_PAD.encode(signature);

    Ok(format!("{signing_input}.{sig_b64}"))
}

/// Verifies a v1 `EXAM1.<payload_b64>.<sig_b64>` token in constant time using HMAC-SHA256.
pub fn verify_signed_token(
    token: &str,
    signing_key: &[u8],
    now: DateTime<Utc>,
) -> Result<SignedTokenPayload, TokenError> {
    if signing_key.is_empty() {
        return Err(TokenError::InvalidKey);
    }

    let (payload_b64, sig_b64) = split_signed_token(token, SIGNED_TOKEN_PREFIX)?;
    let sig_bytes = URL_SAFE_NO_PAD.decode(sig_b64)?;
    let signing_input = format!("{SIGNED_TOKEN_PREFIX}{payload_b64}");

    let mut mac = HmacSha256::new_from_slice(signing_key).map_err(|_| TokenError::InvalidKey)?;
    mac.update(signing_input.as_bytes());
    mac.verify_slice(&sig_bytes)
        .map_err(|_| TokenError::InvalidSignature)?;

    let payload_bytes = URL_SAFE_NO_PAD.decode(payload_b64)?;
    let payload: SignedTokenPayload = serde_json::from_slice(&payload_bytes)?;
    payload.validate_at(now)?;

    Ok(payload)
}

/// Signs a [`SignedTokenPayload`] into the v2 `EXAM2.<payload_b64>.<ed25519_sig_b64>` format.
pub fn sign_token_ed25519(
    payload: &SignedTokenPayload,
    signing_key_bytes: &[u8; 32],
) -> Result<String, TokenError> {
    let payload_json = serde_json::to_vec(payload)?;
    let payload_b64 = URL_SAFE_NO_PAD.encode(&payload_json);
    let signing_input = format!("{SIGNED_TOKEN_PREFIX_V2}{payload_b64}");

    let signing_key = SigningKey::from_bytes(signing_key_bytes);
    let signature = signing_key.sign(signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(signature.to_bytes());

    Ok(format!("{signing_input}.{sig_b64}"))
}

/// Verifies a v2 `EXAM2.<payload_b64>.<ed25519_sig_b64>` token using ONLY the organizer's
/// 32-byte Ed25519 public verifying key, and validates all claims/windows at `now`.
pub fn verify_signed_token_ed25519(
    token: &str,
    verifying_key_bytes: &[u8; 32],
    now: DateTime<Utc>,
) -> Result<SignedTokenPayload, TokenError> {
    let (payload_b64, sig_b64) = split_signed_token(token, SIGNED_TOKEN_PREFIX_V2)?;
    let sig_bytes = URL_SAFE_NO_PAD.decode(sig_b64)?;
    let signature = Signature::from_slice(&sig_bytes).map_err(|_| TokenError::InvalidSignature)?;

    let verifying_key =
        VerifyingKey::from_bytes(verifying_key_bytes).map_err(|_| TokenError::InvalidKey)?;
    let signing_input = format!("{SIGNED_TOKEN_PREFIX_V2}{payload_b64}");

    verifying_key
        .verify_strict(signing_input.as_bytes(), &signature)
        .map_err(|_| TokenError::InvalidSignature)?;

    let payload_bytes = URL_SAFE_NO_PAD.decode(payload_b64)?;
    let payload: SignedTokenPayload = serde_json::from_slice(&payload_bytes)?;
    payload.validate_at(now)?;

    Ok(payload)
}

/// Signs an [`ExamResultRecord`] with Ed25519 into a [`SignedResultEnvelope`].
pub fn sign_result_ed25519(
    record: &ExamResultRecord,
    signing_key_bytes: &[u8; 32],
) -> Result<SignedResultEnvelope, TokenError> {
    let payload = serde_json::to_vec(record)?;
    let mut message = Vec::with_capacity(RESULT_SIGNATURE_PREFIX.len() + payload.len());
    message.extend_from_slice(RESULT_SIGNATURE_PREFIX);
    message.extend_from_slice(&payload);

    let signing_key = SigningKey::from_bytes(signing_key_bytes);
    let signature = signing_key.sign(&message);
    let signature_b64 = BASE64_STANDARD.encode(signature.to_bytes());

    Ok(SignedResultEnvelope {
        result: record.clone(),
        signature_b64,
        algorithm: "ed25519".to_string(),
    })
}

/// Verifies the Ed25519 signature of a [`SignedResultEnvelope`] over
/// `b"EXAMRESULT1." || serde_json::to_vec(&envelope.result)`.
pub fn verify_signed_result(
    envelope: &SignedResultEnvelope,
    verifying_key_bytes: &[u8; 32],
) -> Result<(), TokenError> {
    if !envelope.algorithm.eq_ignore_ascii_case("ed25519") {
        return Err(TokenError::InvalidFormat(format!(
            "unsupported result signature algorithm '{}'",
            envelope.algorithm
        )));
    }

    let sig_bytes = BASE64_STANDARD
        .decode(envelope.signature_b64.trim())
        .or_else(|_| URL_SAFE_NO_PAD.decode(envelope.signature_b64.trim()))?;
    let signature = Signature::from_slice(&sig_bytes).map_err(|_| TokenError::InvalidSignature)?;

    let verifying_key =
        VerifyingKey::from_bytes(verifying_key_bytes).map_err(|_| TokenError::InvalidKey)?;

    let payload = serde_json::to_vec(&envelope.result)?;
    let mut message = Vec::with_capacity(RESULT_SIGNATURE_PREFIX.len() + payload.len());
    message.extend_from_slice(RESULT_SIGNATURE_PREFIX);
    message.extend_from_slice(&payload);

    verifying_key
        .verify_strict(&message, &signature)
        .map_err(|_| TokenError::InvalidSignature)
}

fn split_signed_token<'a>(token: &'a str, prefix: &str) -> Result<(&'a str, &'a str), TokenError> {
    let rest = token
        .strip_prefix(prefix)
        .ok_or_else(|| TokenError::InvalidFormat(format!("token must start with '{prefix}'")))?;

    let mut parts = rest.split('.');
    let payload_b64 = parts.next().ok_or_else(|| {
        TokenError::InvalidFormat("missing base64url payload segment".to_string())
    })?;
    let sig_b64 = parts.next().ok_or_else(|| {
        TokenError::InvalidFormat("missing base64url signature segment".to_string())
    })?;
    if parts.next().is_some() || payload_b64.is_empty() || sig_b64.is_empty() {
        return Err(TokenError::InvalidFormat(
            "expected exactly 3 dot-separated segments".to_string(),
        ));
    }
    Ok((payload_b64, sig_b64))
}

#[cfg(test)]
mod tests {
    use chrono::Duration;
    use exam_domain::ExamLanguage;
    use rand::rngs::OsRng;
    use uuid::Uuid;

    use super::*;

    fn sample_payload(now: DateTime<Utc>) -> SignedTokenPayload {
        SignedTokenPayload {
            token_id: Uuid::new_v4(),
            exam_id: "PY101-MIDTERM".to_string(),
            exam_title: "Python Algorithms Midterm".to_string(),
            language: ExamLanguage::Python,
            candidate_id: "student-42".to_string(),
            candidate_name: "Ada Lovelace".to_string(),
            source_filename: "solution.py".to_string(),
            prompt_filename: "QUESTIONS.md".to_string(),
            duration_secs: 3600,
            packaging_order: vec!["solution.py".to_string(), "QUESTIONS.md".to_string()],
            dependencies: vec![],
            scheduled_start: Some(now - Duration::minutes(5)),
            scheduled_end: Some(now + Duration::hours(2)),
            issued_at: now - Duration::minutes(10),
            expires_at: now + Duration::hours(1),
            allow_recovery: false,
            required_build_id: None,
        }
    }

    #[test]
    fn sign_and_verify_hmac_roundtrip() {
        let now = Utc::now();
        let payload = sample_payload(now);
        let key = b"super-secret-32-byte-signing-key";

        let token = sign_token(&payload, key).expect("sign");
        assert!(is_signed_token(&token));
        assert!(!is_ed25519_token(&token));

        let verified = verify_signed_token(&token, key, now).expect("verify");
        assert_eq!(verified, payload);
    }

    #[test]
    fn sign_and_verify_ed25519_exam2_roundtrip_and_tamper() {
        let now = Utc::now();
        let payload = sample_payload(now);
        let signing_key = SigningKey::generate(&mut OsRng);
        let verifying_key = signing_key.verifying_key();
        let other_key = SigningKey::generate(&mut OsRng).verifying_key();

        let token = sign_token_ed25519(&payload, &signing_key.to_bytes()).expect("sign v2");
        assert!(is_signed_token(&token));
        assert!(is_ed25519_token(&token));

        let verified =
            verify_signed_token_ed25519(&token, verifying_key.as_bytes(), now).expect("verify v2");
        assert_eq!(verified, payload);

        // Wrong verifying key rejected
        assert!(matches!(
            verify_signed_token_ed25519(&token, other_key.as_bytes(), now),
            Err(TokenError::InvalidSignature)
        ));

        // Tampered payload rejected
        let mut chars: Vec<char> = token.chars().collect();
        chars[12] = if chars[12] == 'A' { 'B' } else { 'A' };
        let tampered: String = chars.into_iter().collect();
        assert!(matches!(
            verify_signed_token_ed25519(&tampered, verifying_key.as_bytes(), now),
            Err(TokenError::InvalidSignature)
        ));
    }

    #[test]
    fn signed_result_ed25519_verify_and_tamper_detection() {
        let signing_key = SigningKey::generate(&mut OsRng);
        let verifying_key = signing_key.verifying_key();

        let record = ExamResultRecord {
            result_id: Uuid::new_v4(),
            exam_id: "PY101".into(),
            exam_title: "Python Exam".into(),
            candidate_id: "stu-42".into(),
            candidate_name: "Sara".into(),
            receipt_code: Some("RCPT-1234ABCD".into()),
            score: 92.5,
            max_score: 100.0,
            passed: true,
            status_label: "PASSED".into(),
            feedback: "Excellent solution".into(),
            graded_at: Utc::now(),
            viewed_at: None,
        };

        let mut env = sign_result_ed25519(&record, &signing_key.to_bytes()).expect("sign result");
        verify_signed_result(&env, verifying_key.as_bytes()).expect("valid result");

        // Tamper with score -> verification fails
        env.result.score = 100.0;
        assert!(matches!(
            verify_signed_result(&env, verifying_key.as_bytes()),
            Err(TokenError::InvalidSignature)
        ));
    }

    #[test]
    fn enforces_expiry_and_schedule_windows() {
        let now = Utc::now();
        let key = b"super-secret-32-byte-signing-key";

        let mut expired = sample_payload(now);
        expired.expires_at = now - Duration::seconds(1);
        let tok_exp = sign_token(&expired, key).unwrap();
        assert!(matches!(
            verify_signed_token(&tok_exp, key, now),
            Err(TokenError::Domain(DomainError::TokenExpired))
        ));

        let mut not_open = sample_payload(now);
        not_open.scheduled_start = Some(now + Duration::minutes(15));
        let tok_early = sign_token(&not_open, key).unwrap();
        assert!(matches!(
            verify_signed_token(&tok_early, key, now),
            Err(TokenError::Domain(DomainError::ExamNotOpenYet))
        ));

        let mut closed = sample_payload(now);
        closed.scheduled_end = Some(now - Duration::seconds(1));
        let tok_late = sign_token(&closed, key).unwrap();
        assert!(matches!(
            verify_signed_token(&tok_late, key, now),
            Err(TokenError::Domain(DomainError::ExamWindowClosed))
        ));
    }
}
