//! Build identity metadata and self-binary SHA-256 attestation.

use std::fs::File;
use std::io::{self, Read};

use sha2::{Digest, Sha256};

/// Returns the compile-time build identifier (`EXAM_OFFICIAL_BUILD_ID` or `"UNOFFICIAL-DEV-BUILD"`).
pub fn build_id() -> &'static str {
    env!("EXAM_BUILD_ID")
}

/// Returns the Cargo build profile (`"debug"` or `"release"`).
pub fn build_profile() -> &'static str {
    env!("EXAM_BUILD_PROFILE")
}

/// Returns the Cargo target triple for which this binary was compiled.
pub fn target_triple() -> &'static str {
    env!("EXAM_TARGET_TRIPLE")
}

/// Streams the currently executing `exam-service` binary (`std::env::current_exe()`)
/// through SHA-256 and returns its 64-character lowercase hex digest.
pub fn compute_self_binary_sha256() -> Result<String, io::Error> {
    let exe_path = std::env::current_exe()?;
    let mut file = File::open(exe_path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];

    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }

    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Ok(hex)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_metadata_and_self_hash_are_valid() {
        assert!(!build_id().is_empty());
        assert!(!build_profile().is_empty());
        assert!(!target_triple().is_empty());

        let hash = compute_self_binary_sha256().expect("compute self sha256");
        assert_eq!(hash.len(), 64);
        assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
    }
}
