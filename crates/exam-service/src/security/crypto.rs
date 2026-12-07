//! Cryptographic helpers (SHA-256, AES-256-GCM v1 symmetric, X25519 + AES-256-GCM v2
//! hybrid encryption) and path containment checks for `exam-service`.

use std::path::{Component, Path, PathBuf};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

/// Required length in bytes for an AES-256 or X25519 key.
pub const AES256_KEY_LEN: usize = 32;

/// Length in bytes of an X25519 public or static secret key.
pub const X25519_KEY_LEN: usize = 32;

/// Nonce length in bytes for AES-256-GCM (96-bit standard nonce).
pub const GCM_NONCE_LEN: usize = 12;

/// Minimum ciphertext overhead in bytes (16-byte GCM authentication tag).
const GCM_TAG_LEN: usize = 16;

/// Wire version byte prefixed to v1 symmetric AES-256-GCM encrypted exam bundles.
pub const BUNDLE_FORMAT_VERSION: u8 = 1;

/// Wire version byte prefixed to v2 X25519 + AES-256-GCM hybrid encrypted exam bundles.
pub const BUNDLE_FORMAT_VERSION_V2: u8 = 2;

/// Domain-separation label used when deriving the v2 AES-256 key from the X25519 shared secret.
pub const BUNDLE_V2_KDF_LABEL: &[u8] = b"examcli-v2-bundle";

/// Errors returned by security and cryptographic operations.
#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid key length: expected {AES256_KEY_LEN} bytes, got {0}")]
    InvalidKeyLength(usize),

    #[error("failed to decode base64 key: {0}")]
    InvalidBase64Key(#[from] base64::DecodeError),

    #[error("bundle encryption failed")]
    EncryptionFailed,

    #[error("bundle decryption or authentication failed")]
    DecryptionFailed,

    #[error("invalid encrypted bundle format: {0}")]
    InvalidBundleFormat(String),

    #[error("path traversal or containment violation: {0}")]
    PathContainmentViolation(String),
}

/// Computes a lowercase hexadecimal SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Computes the deterministic SHA-256 hash of a raw one-time exam token.
pub fn hash_token(raw_token: &str) -> String {
    sha256_hex(raw_token.as_bytes())
}

/// Generates a cryptographically random 256-bit key using the OS CSPRNG.
pub fn generate_key() -> [u8; AES256_KEY_LEN] {
    let mut key = [0u8; AES256_KEY_LEN];
    OsRng.fill_bytes(&mut key);
    key
}

/// Encodes a 256-bit key as standard Base64.
pub fn encode_key_base64(key: &[u8; AES256_KEY_LEN]) -> String {
    BASE64_STANDARD.encode(key)
}

/// Decodes a Base64-encoded 256-bit key.
pub fn decode_key_base64(encoded: &str) -> Result<[u8; AES256_KEY_LEN], CryptoError> {
    let decoded = BASE64_STANDARD.decode(encoded.trim())?;
    let len = decoded.len();
    let key: [u8; AES256_KEY_LEN] = decoded
        .try_into()
        .map_err(|_| CryptoError::InvalidKeyLength(len))?;
    Ok(key)
}

/// Derives the 32-byte AES-256 key for v2 hybrid bundles:
/// `SHA-256(b"examcli-v2-bundle" || ephemeral_pub_32B || shared_secret_32B)`.
pub fn derive_v2_aes_key(
    ephemeral_pub: &[u8; X25519_KEY_LEN],
    shared_secret: &[u8; X25519_KEY_LEN],
) -> [u8; AES256_KEY_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(BUNDLE_V2_KDF_LABEL);
    hasher.update(ephemeral_pub);
    hasher.update(shared_secret);
    let digest = hasher.finalize();
    let mut key = [0u8; AES256_KEY_LEN];
    key.copy_from_slice(&digest);
    key
}

/// Encrypts `plaintext` with v1 symmetric AES-256-GCM using a fresh random 12-byte nonce and
/// additional authenticated data (`aad`).
///
/// Output format: `[version: 1u8][nonce: 12B][ciphertext + 16B GCM tag]`.
pub fn encrypt_bundle(
    key: &[u8; AES256_KEY_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::InvalidKeyLength(key.len()))?;

    let mut nonce_bytes = [0u8; GCM_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    let mut output = Vec::with_capacity(1 + GCM_NONCE_LEN + ciphertext.len());
    output.push(BUNDLE_FORMAT_VERSION);
    output.extend_from_slice(&nonce_bytes);
    output.extend_from_slice(&ciphertext);
    Ok(output)
}

/// Decrypts and authenticates a v1 symmetric encrypted bundle produced by [`encrypt_bundle`].
pub fn decrypt_bundle(
    key: &[u8; AES256_KEY_LEN],
    encrypted: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let min_len = 1 + GCM_NONCE_LEN + GCM_TAG_LEN;
    if encrypted.len() < min_len {
        return Err(CryptoError::InvalidBundleFormat(format!(
            "encrypted payload too short: {} bytes (minimum {min_len})",
            encrypted.len()
        )));
    }

    let version = encrypted[0];
    if version != BUNDLE_FORMAT_VERSION {
        return Err(CryptoError::InvalidBundleFormat(format!(
            "unsupported v1 bundle version: {version}"
        )));
    }

    let nonce = Nonce::from_slice(&encrypted[1..1 + GCM_NONCE_LEN]);
    let ciphertext = &encrypted[1 + GCM_NONCE_LEN..];

    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::InvalidKeyLength(key.len()))?;

    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)
}

/// Encrypts `plaintext` with v2 X25519 + AES-256-GCM hybrid encryption using ONLY the
/// organizer's 32-byte X25519 public key (no private key ever resides on student machines).
///
/// Output format: `[version: 2u8 (1B)][ephemeral_pub: 32B][nonce: 12B][ciphertext + 16B GCM tag]`.
pub fn encrypt_bundle_x25519(
    organizer_pub_bytes: &[u8; X25519_KEY_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let ephemeral_secret = X25519StaticSecret::random_from_rng(OsRng);
    let ephemeral_pub = X25519PublicKey::from(&ephemeral_secret);
    let organizer_pub = X25519PublicKey::from(*organizer_pub_bytes);
    let shared_secret = ephemeral_secret.diffie_hellman(&organizer_pub);

    let aes_key = derive_v2_aes_key(ephemeral_pub.as_bytes(), shared_secret.as_bytes());
    let cipher = Aes256Gcm::new_from_slice(&aes_key)
        .map_err(|_| CryptoError::InvalidKeyLength(aes_key.len()))?;

    let mut nonce_bytes = [0u8; GCM_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    let mut output = Vec::with_capacity(1 + X25519_KEY_LEN + GCM_NONCE_LEN + ciphertext.len());
    output.push(BUNDLE_FORMAT_VERSION_V2);
    output.extend_from_slice(ephemeral_pub.as_bytes());
    output.extend_from_slice(&nonce_bytes);
    output.extend_from_slice(&ciphertext);
    Ok(output)
}

/// Decrypts and authenticates a v2 X25519 hybrid bundle using the organizer's 32-byte
/// X25519 static secret key.
pub fn decrypt_bundle_x25519(
    organizer_priv_bytes: &[u8; X25519_KEY_LEN],
    encrypted: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let min_len = 1 + X25519_KEY_LEN + GCM_NONCE_LEN + GCM_TAG_LEN;
    if encrypted.len() < min_len {
        return Err(CryptoError::InvalidBundleFormat(format!(
            "v2 encrypted payload too short: {} bytes (minimum {min_len})",
            encrypted.len()
        )));
    }

    let version = encrypted[0];
    if version != BUNDLE_FORMAT_VERSION_V2 {
        return Err(CryptoError::InvalidBundleFormat(format!(
            "expected v2 bundle version (2), got {version}"
        )));
    }

    let mut ephemeral_pub_bytes = [0u8; X25519_KEY_LEN];
    ephemeral_pub_bytes.copy_from_slice(&encrypted[1..1 + X25519_KEY_LEN]);
    let nonce = Nonce::from_slice(
        &encrypted[1 + X25519_KEY_LEN..1 + X25519_KEY_LEN + GCM_NONCE_LEN],
    );
    let ciphertext = &encrypted[1 + X25519_KEY_LEN + GCM_NONCE_LEN..];

    let organizer_secret = X25519StaticSecret::from(*organizer_priv_bytes);
    let shared_secret =
        organizer_secret.diffie_hellman(&X25519PublicKey::from(ephemeral_pub_bytes));
    let aes_key = derive_v2_aes_key(&ephemeral_pub_bytes, shared_secret.as_bytes());

    let cipher = Aes256Gcm::new_from_slice(&aes_key)
        .map_err(|_| CryptoError::InvalidKeyLength(aes_key.len()))?;

    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)
}

/// Validates that `candidate` resolves strictly within `root` without parent-directory
/// traversal (`..`) or symlink escape.
pub fn ensure_path_within(root: &Path, candidate: &Path) -> Result<PathBuf, CryptoError> {
    if candidate.as_os_str().is_empty() {
        return Err(CryptoError::PathContainmentViolation(
            "candidate path must not be empty".to_string(),
        ));
    }

    for comp in candidate.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(CryptoError::PathContainmentViolation(format!(
                "path contains parent traversal '..': {}",
                candidate.display()
            )));
        }
    }

    let joined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        root.join(candidate)
    };

    if root.exists() {
        if let Ok(canon_root) = std::fs::canonicalize(root) {
            if joined.exists() {
                if let Ok(canon_target) = std::fs::canonicalize(&joined) {
                    if !canon_target.starts_with(&canon_root) {
                        return Err(CryptoError::PathContainmentViolation(format!(
                            "canonical path '{}' escapes root '{}'",
                            canon_target.display(),
                            canon_root.display()
                        )));
                    }
                    return Ok(canon_target);
                }
            } else {
                // Walk up to the deepest existing ancestor and verify its canonical path stays
                // inside `canon_root` (prevents writing through a pre-placed symlink/junction dir).
                let mut ancestor = joined.parent();
                while let Some(dir) = ancestor {
                    if dir.exists() {
                        if let Ok(canon_ancestor) = std::fs::canonicalize(dir) {
                            if !canon_ancestor.starts_with(&canon_root) {
                                return Err(CryptoError::PathContainmentViolation(format!(
                                    "existing ancestor '{}' escapes root '{}'",
                                    canon_ancestor.display(),
                                    canon_root.display()
                                )));
                            }
                        }
                        break;
                    }
                    ancestor = dir.parent();
                }
            }
        }
    }

    let norm_root = lexical_normalize(root);
    let norm_target = lexical_normalize(&joined);

    if !norm_target.starts_with(&norm_root) {
        return Err(CryptoError::PathContainmentViolation(format!(
            "path '{}' escapes root '{}'",
            norm_target.display(),
            norm_root.display()
        )));
    }

    Ok(norm_target)
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_token_is_deterministic_64_hex() {
        let h1 = hash_token("EXAM-2026-ABCDEF12");
        let h2 = hash_token("EXAM-2026-ABCDEF12");
        let h3 = hash_token("EXAM-2026-ABCDEF13");

        assert_eq!(h1, h2);
        assert_ne!(h1, h3);
        assert_eq!(h1.len(), 64);
        assert!(h1.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn aes_gcm_encrypt_decrypt_roundtrip_and_tamper_detection() {
        let key = generate_key();
        let encoded = encode_key_base64(&key);
        assert_eq!(decode_key_base64(&encoded).unwrap(), key);

        let plaintext = b"confidential exam workspace archive payload";
        let aad = b"session-123:CS101:student-1";

        let encrypted = encrypt_bundle(&key, plaintext, aad).expect("encrypt");
        assert_eq!(encrypted[0], BUNDLE_FORMAT_VERSION);
        let decrypted = decrypt_bundle(&key, &encrypted, aad).expect("decrypt");
        assert_eq!(decrypted, plaintext);

        assert!(matches!(
            decrypt_bundle(&key, &encrypted, b"wrong-aad"),
            Err(CryptoError::DecryptionFailed)
        ));

        let other_key = generate_key();
        assert!(matches!(
            decrypt_bundle(&other_key, &encrypted, aad),
            Err(CryptoError::DecryptionFailed)
        ));

        let mut tampered = encrypted.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(matches!(
            decrypt_bundle(&key, &tampered, aad),
            Err(CryptoError::DecryptionFailed)
        ));
    }

    #[test]
    fn x25519_hybrid_v2_encrypt_decrypt_roundtrip_and_tamper_detection() {
        let organizer_secret = X25519StaticSecret::random_from_rng(OsRng);
        let organizer_pub = X25519PublicKey::from(&organizer_secret);
        let other_secret = X25519StaticSecret::random_from_rng(OsRng);

        let plaintext = b"zip bytes for python exam submission";
        let aad = b"11111111-2222-3333-4444-555555555555:PY101:student-7";

        let encrypted =
            encrypt_bundle_x25519(organizer_pub.as_bytes(), plaintext, aad).expect("v2 encrypt");
        assert_eq!(encrypted[0], BUNDLE_FORMAT_VERSION_V2);

        let decrypted =
            decrypt_bundle_x25519(&organizer_secret.to_bytes(), &encrypted, aad).expect("v2 decrypt");
        assert_eq!(decrypted, plaintext);

        // Wrong organizer private key fails
        assert!(matches!(
            decrypt_bundle_x25519(&other_secret.to_bytes(), &encrypted, aad),
            Err(CryptoError::DecryptionFailed)
        ));

        // Wrong AAD fails
        assert!(matches!(
            decrypt_bundle_x25519(&organizer_secret.to_bytes(), &encrypted, b"wrong-aad"),
            Err(CryptoError::DecryptionFailed)
        ));

        // 1-bit tamper fails
        let mut tampered = encrypted.clone();
        let idx = tampered.len() - 1;
        tampered[idx] ^= 0x80;
        assert!(matches!(
            decrypt_bundle_x25519(&organizer_secret.to_bytes(), &tampered, aad),
            Err(CryptoError::DecryptionFailed)
        ));
    }

    #[test]
    fn path_containment_blocks_traversal_and_escapes() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();

        let ok = ensure_path_within(root, Path::new("sub/Exam.cs")).expect("valid child");
        assert!(ok.starts_with(root));

        assert!(matches!(
            ensure_path_within(root, Path::new("../outside.txt")),
            Err(CryptoError::PathContainmentViolation(_))
        ));
        assert!(matches!(
            ensure_path_within(root, Path::new("sub/../../escape.txt")),
            Err(CryptoError::PathContainmentViolation(_))
        ));
        #[cfg(windows)]
        let outside = Path::new(r"C:\Windows\System32\cmd.exe");
        #[cfg(unix)]
        let outside = Path::new("/etc/passwd");
        assert!(matches!(
            ensure_path_within(root, outside),
            Err(CryptoError::PathContainmentViolation(_))
        ));
    }
}
