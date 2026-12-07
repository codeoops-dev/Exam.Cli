//! Security primitives: cryptographic hashing, AES-256-GCM v1 symmetric and
//! X25519 + AES-256-GCM v2 hybrid bundle encryption, HMAC-SHA256 (`EXAM1.*`) and
//! Ed25519 (`EXAM2.*`) signed tokens, Ed25519 signed result verification,
//! build/binary attestation, typestate start pipeline, cross-platform Anti-VM/Sandbox/RDP
//! environment probing, and path containment checks.

pub mod attestation;
pub mod crypto;
pub mod environment;
pub mod pipeline;
pub mod time_sync;
pub mod token;

pub use attestation::{build_id, build_profile, compute_self_binary_sha256, target_triple};
pub use crypto::{
    decode_key_base64, decrypt_bundle, decrypt_bundle_x25519, derive_v2_aes_key, encode_key_base64,
    encrypt_bundle, encrypt_bundle_x25519, ensure_path_within, generate_key, hash_token,
    sha256_hex, CryptoError, AES256_KEY_LEN, BUNDLE_FORMAT_VERSION, BUNDLE_FORMAT_VERSION_V2,
    BUNDLE_V2_KDF_LABEL, GCM_NONCE_LEN, X25519_KEY_LEN,
};
pub use environment::{
    default_platform_probe, AllowAllProbe, EnvironmentProbe, MockEnvironmentProbe,
    WindowsEnvironmentProbe,
};
#[cfg(target_os = "linux")]
pub use environment::LinuxEnvironmentProbe;
#[cfg(target_os = "macos")]
pub use environment::MacOsEnvironmentProbe;
pub use pipeline::{CompletedStartPipeline, PipelineFailure, StartPipeline};
pub use time_sync::{parse_http_date_header, parse_server_time_json, sync_server_time};
pub use token::{
    is_ed25519_token, is_signed_token, sign_result_ed25519, sign_token, sign_token_ed25519,
    verify_signed_result, verify_signed_token, verify_signed_token_ed25519, TokenError,
    DEFAULT_DEMO_SIGNING_KEY, RESULT_SIGNATURE_PREFIX, SIGNED_TOKEN_PREFIX, SIGNED_TOKEN_PREFIX_V2,
};
