//! Built-in self-updater for `exam-cli` (`exam-cli update`).
//!
//! Fetches the latest release metadata from GitHub Releases (or a custom
//! `--release-url`), compares semantic versions, strictly verifies the
//! downloaded binary against the release's `SHA256SUMS-<os>.txt` manifest,
//! and atomically replaces the current executable.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Default GitHub repository (`owner/repo`) queried for `exam-cli` releases.
pub const DEFAULT_UPDATE_REPO: &str = "codeoops-dev/Exam.Cli";

/// Semantic version (`major.minor.patch`) parsed from Cargo or GitHub release tags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

impl SemVer {
    /// Parses a version string such as `"0.1.0"`, `"v1.2.3"`, or `"v1.2.3-rc.1"`.
    pub fn parse(raw: &str) -> Result<Self, UpdateError> {
        let trimmed = raw.trim();
        let stripped = trimmed
            .strip_prefix('v')
            .or_else(|| trimmed.strip_prefix('V'))
            .unwrap_or(trimmed);
        // Strip optional pre-release or build metadata for core major.minor.patch comparison.
        let core = stripped
            .split(['-', '+'])
            .next()
            .unwrap_or(stripped);

        let mut parts = core.split('.');
        let major = parts
            .next()
            .ok_or_else(|| UpdateError::InvalidVersion(raw.to_string()))?
            .parse::<u64>()
            .map_err(|_| UpdateError::InvalidVersion(raw.to_string()))?;
        let minor = parts
            .next()
            .ok_or_else(|| UpdateError::InvalidVersion(raw.to_string()))?
            .parse::<u64>()
            .map_err(|_| UpdateError::InvalidVersion(raw.to_string()))?;
        let patch = parts
            .next()
            .ok_or_else(|| UpdateError::InvalidVersion(raw.to_string()))?
            .parse::<u64>()
            .map_err(|_| UpdateError::InvalidVersion(raw.to_string()))?;
        if parts.next().is_some() {
            return Err(UpdateError::InvalidVersion(raw.to_string()));
        }

        Ok(Self {
            major,
            minor,
            patch,
        })
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Subset of the GitHub Releases API JSON payload required by the updater.
#[derive(Debug, Clone, Deserialize)]
pub struct GitHubRelease {
    pub tag_name: String,
    #[serde(default)]
    pub assets: Vec<GitHubAsset>,
}

/// Single downloadable asset entry in a GitHub release.
#[derive(Debug, Clone, Deserialize)]
pub struct GitHubAsset {
    pub name: String,
    pub browser_download_url: String,
}

/// Options controlling `exam-cli update`.
#[derive(Debug, Clone)]
pub struct UpdateOptions {
    pub check_only: bool,
    pub repo: String,
    pub release_url: Option<String>,
    pub force: bool,
}

/// Outcome of an `exam-cli update` invocation.
#[derive(Debug, Clone, Serialize)]
pub struct UpdateOutcome {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub updated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asset_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installed_path: Option<String>,
    pub message: String,
}

/// Errors produced during self-update.
#[derive(Debug, Error)]
pub enum UpdateError {
    #[error("invalid semantic version '{0}'")]
    InvalidVersion(String),

    #[error("failed to fetch release metadata from '{url}': {source}")]
    FetchRelease {
        url: String,
        #[source]
        source: reqwest::Error,
    },

    #[error("HTTP {status} while downloading '{url}'")]
    HttpStatus { url: String, status: u16 },

    #[error("failed to download asset '{url}': {source}")]
    DownloadAsset {
        url: String,
        #[source]
        source: reqwest::Error,
    },

    #[error("release {version} does not contain a matching binary asset for {os}")]
    MissingBinaryAsset { version: String, os: &'static str },

    #[error("release {version} does not contain a SHA256SUMS checksum file for {os}")]
    MissingChecksumAsset { version: String, os: &'static str },

    #[error("checksum manifest does not contain an entry for '{asset_name}'")]
    MissingChecksumEntry { asset_name: String },

    #[error("SHA-256 checksum mismatch for '{asset_name}': expected {expected}, got {actual}")]
    ChecksumMismatch {
        asset_name: String,
        expected: String,
        actual: String,
    },

    #[error("failed to replace executable: {0}")]
    ReplaceExecutable(#[from] std::io::Error),
}

/// Target OS key used for asset matching (`"windows"`, `"linux"`, or `"macos"`).
pub const fn current_os_key() -> &'static str {
    #[cfg(windows)]
    {
        "windows"
    }
    #[cfg(target_os = "macos")]
    {
        "macos"
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        "linux"
    }
}

/// Candidate binary asset filenames for the given OS key, in priority order.
pub fn candidate_binary_names(os: &str) -> &'static [&'static str] {
    match os {
        "windows" => &["exam-cli-windows.exe", "exam-cli.exe"],
        "macos" => &["exam-cli-macos", "exam-cli"],
        _ => &["exam-cli-linux", "exam-cli"],
    }
}

/// Candidate SHA256SUMS asset filenames for the given OS key, in priority order.
pub fn candidate_checksum_names(os: &str) -> Vec<String> {
    vec![
        format!("SHA256SUMS-{os}.txt"),
        "SHA256SUMS.txt".to_string(),
        "SHA256SUMS".to_string(),
    ]
}

/// Finds the matching binary asset for `os` in a release's asset list.
pub fn find_binary_asset<'a>(assets: &'a [GitHubAsset], os: &str) -> Option<&'a GitHubAsset> {
    for candidate in candidate_binary_names(os) {
        if let Some(asset) = assets
            .iter()
            .find(|a| a.name.eq_ignore_ascii_case(candidate))
        {
            return Some(asset);
        }
    }
    None
}

/// Finds the matching checksum manifest asset for `os` in a release's asset list.
pub fn find_checksum_asset<'a>(assets: &'a [GitHubAsset], os: &str) -> Option<&'a GitHubAsset> {
    for candidate in candidate_checksum_names(os) {
        if let Some(asset) = assets
            .iter()
            .find(|a| a.name.eq_ignore_ascii_case(&candidate))
        {
            return Some(asset);
        }
    }
    None
}

/// Parses a `SHA256SUMS` file and extracts the expected lowercase hex SHA-256
/// digest for `asset_name`.
pub fn parse_sha256sums_for_asset(manifest: &str, asset_name: &str) -> Option<String> {
    let target = asset_name.trim();
    for line in manifest.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let hash_raw = parts.next()?.trim();
        let file_raw = parts.next()?.trim();
        // Standard sha256sum formats: "<hash>  <file>", "<hash> *<file>", "<hash>  ./<file>"
        let file_clean = file_raw
            .trim_start_matches('*')
            .trim_start_matches("./")
            .trim_start_matches(".\\");

        let basename = Path::new(file_clean)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(file_clean);

        if hash_raw.len() == 64
            && hash_raw.bytes().all(|b| b.is_ascii_hexdigit())
            && (file_clean.eq_ignore_ascii_case(target) || basename.eq_ignore_ascii_case(target))
        {
            return Some(hash_raw.to_ascii_lowercase());
        }
    }
    None
}

/// Computes the lowercase hex SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// Verifies `binary_bytes` against `checksum_manifest` for `asset_name`.
/// Returns the verified lowercase hex SHA-256 digest on success.
pub fn verify_binary_checksum(
    binary_bytes: &[u8],
    checksum_manifest: &str,
    asset_name: &str,
) -> Result<String, UpdateError> {
    let expected = parse_sha256sums_for_asset(checksum_manifest, asset_name).ok_or_else(|| {
        UpdateError::MissingChecksumEntry {
            asset_name: asset_name.to_string(),
        }
    })?;
    let actual = sha256_hex(binary_bytes);
    if actual != expected {
        return Err(UpdateError::ChecksumMismatch {
            asset_name: asset_name.to_string(),
            expected,
            actual,
        });
    }
    Ok(actual)
}

/// Replaces `target_exe` with `new_binary_bytes` safely across Windows and Unix.
pub fn replace_executable_at(target_exe: &Path, new_binary_bytes: &[u8]) -> Result<(), UpdateError> {
    let parent = target_exe
        .parent()
        .unwrap_or_else(|| Path::new("."));
    let file_name = target_exe
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("exam-cli");

    let staged_path: PathBuf = parent.join(format!("{file_name}.new"));
    fs::write(&staged_path, new_binary_bytes)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&staged_path, fs::Permissions::from_mode(0o755))?;
        fs::rename(&staged_path, target_exe)?;
    }

    #[cfg(windows)]
    {
        let backup_path: PathBuf = parent.join(format!("{file_name}.old"));
        if backup_path.exists() {
            let _ = fs::remove_file(&backup_path);
        }
        fs::rename(target_exe, &backup_path)?;
        if let Err(err) = fs::rename(&staged_path, target_exe) {
            // Attempt to restore original binary on failure.
            let _ = fs::rename(&backup_path, target_exe);
            let _ = fs::remove_file(&staged_path);
            return Err(UpdateError::ReplaceExecutable(err));
        }
    }

    #[cfg(not(any(windows, unix)))]
    {
        fs::rename(&staged_path, target_exe)?;
    }

    Ok(())
}

/// Executes the `exam-cli update` flow.
pub async fn run_update(options: &UpdateOptions) -> Result<UpdateOutcome, UpdateError> {
    let current_str = env!("CARGO_PKG_VERSION");
    let current = SemVer::parse(current_str)?;

    let release_url = options
        .release_url
        .clone()
        .unwrap_or_else(|| format!("https://api.github.com/repos/{}/releases/latest", options.repo));

    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent(format!("exam-cli/{current_str}"))
        .build()
        .map_err(|source| UpdateError::FetchRelease {
            url: release_url.clone(),
            source,
        })?;

    let resp = http
        .get(&release_url)
        .send()
        .await
        .map_err(|source| UpdateError::FetchRelease {
            url: release_url.clone(),
            source,
        })?;

    if !resp.status().is_success() {
        return Err(UpdateError::HttpStatus {
            url: release_url,
            status: resp.status().as_u16(),
        });
    }

    let release: GitHubRelease = resp
        .json()
        .await
        .map_err(|source| UpdateError::FetchRelease {
            url: release_url,
            source,
        })?;

    let latest = SemVer::parse(&release.tag_name)?;
    let update_available = latest > current;

    if options.check_only {
        let message = if update_available {
            format!("Update available: v{current} -> v{latest}. Run `exam-cli update` to install.")
        } else {
            format!("exam-cli is up to date (v{current}).")
        };
        return Ok(UpdateOutcome {
            current_version: current.to_string(),
            latest_version: latest.to_string(),
            update_available,
            updated: false,
            asset_name: None,
            sha256: None,
            installed_path: None,
            message,
        });
    }

    if !update_available && !options.force {
        return Ok(UpdateOutcome {
            current_version: current.to_string(),
            latest_version: latest.to_string(),
            update_available: false,
            updated: false,
            asset_name: None,
            sha256: None,
            installed_path: None,
            message: format!(
                "exam-cli is already up to date (v{current}). Pass --force to reinstall."
            ),
        });
    }

    let os = current_os_key();
    let binary_asset = find_binary_asset(&release.assets, os).ok_or_else(|| {
        UpdateError::MissingBinaryAsset {
            version: latest.to_string(),
            os,
        }
    })?;
    let checksum_asset = find_checksum_asset(&release.assets, os).ok_or_else(|| {
        UpdateError::MissingChecksumAsset {
            version: latest.to_string(),
            os,
        }
    })?;

    let checksum_resp = http
        .get(&checksum_asset.browser_download_url)
        .send()
        .await
        .map_err(|source| UpdateError::DownloadAsset {
            url: checksum_asset.browser_download_url.clone(),
            source,
        })?;
    if !checksum_resp.status().is_success() {
        return Err(UpdateError::HttpStatus {
            url: checksum_asset.browser_download_url.clone(),
            status: checksum_resp.status().as_u16(),
        });
    }
    let checksum_text =
        checksum_resp
            .text()
            .await
            .map_err(|source| UpdateError::DownloadAsset {
                url: checksum_asset.browser_download_url.clone(),
                source,
            })?;

    let bin_resp = http
        .get(&binary_asset.browser_download_url)
        .send()
        .await
        .map_err(|source| UpdateError::DownloadAsset {
            url: binary_asset.browser_download_url.clone(),
            source,
        })?;
    if !bin_resp.status().is_success() {
        return Err(UpdateError::HttpStatus {
            url: binary_asset.browser_download_url.clone(),
            status: bin_resp.status().as_u16(),
        });
    }
    let bin_bytes = bin_resp
        .bytes()
        .await
        .map_err(|source| UpdateError::DownloadAsset {
            url: binary_asset.browser_download_url.clone(),
            source,
        })?;

    let verified_sha256 = verify_binary_checksum(&bin_bytes, &checksum_text, &binary_asset.name)?;

    let current_exe = std::env::current_exe()?;
    replace_executable_at(&current_exe, &bin_bytes)?;

    Ok(UpdateOutcome {
        current_version: current.to_string(),
        latest_version: latest.to_string(),
        update_available,
        updated: true,
        asset_name: Some(binary_asset.name.clone()),
        sha256: Some(verified_sha256),
        installed_path: Some(current_exe.display().to_string()),
        message: format!("Successfully updated exam-cli from v{current} to v{latest}."),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_parsing_and_ordering() {
        let v0_1_0 = SemVer::parse("0.1.0").unwrap();
        let v0_2_0 = SemVer::parse("v0.2.0").unwrap();
        let v1_2_3 = SemVer::parse("V1.2.3-rc.1").unwrap();
        let v1_10_0 = SemVer::parse("v1.10.0").unwrap();

        assert!(v0_1_0 < v0_2_0);
        assert!(v0_2_0 < v1_2_3);
        assert!(v1_2_3 < v1_10_0);
        assert_eq!(v1_2_3.to_string(), "1.2.3");

        assert!(SemVer::parse("1.2").is_err());
        assert!(SemVer::parse("not-a-version").is_err());
        assert!(SemVer::parse("1.2.3.4").is_err());
    }

    #[test]
    fn parses_sha256sums_and_verifies_checksum_pass_and_mismatch() {
        let payload = b"exam-cli-release-binary-bytes";
        let expected_hash = sha256_hex(payload);

        let manifest = format!(
            "# Exam.Cli release checksums\n\
             {upper_hash}  *./exam-cli-windows.exe\n\
             0000000000000000000000000000000000000000000000000000000000000000  exam-cli-linux\n",
            upper_hash = expected_hash.to_ascii_uppercase()
        );

        let verified = verify_binary_checksum(payload, &manifest, "exam-cli-windows.exe")
            .expect("matching checksum must succeed");
        assert_eq!(verified, expected_hash);

        let err = verify_binary_checksum(b"tampered-bytes", &manifest, "exam-cli-windows.exe")
            .expect_err("tampered binary must fail checksum verification");
        assert!(matches!(err, UpdateError::ChecksumMismatch { .. }));

        let missing = verify_binary_checksum(payload, &manifest, "exam-cli-macos")
            .expect_err("missing asset must fail");
        assert!(matches!(missing, UpdateError::MissingChecksumEntry { .. }));
    }

    #[test]
    fn selects_expected_os_binary_and_checksum_assets() {
        let assets = vec![
            GitHubAsset {
                name: "exam-cli-windows.exe".to_string(),
                browser_download_url: "https://example.invalid/win".to_string(),
            },
            GitHubAsset {
                name: "SHA256SUMS-windows.txt".to_string(),
                browser_download_url: "https://example.invalid/win.sha".to_string(),
            },
            GitHubAsset {
                name: "exam-cli-linux".to_string(),
                browser_download_url: "https://example.invalid/linux".to_string(),
            },
            GitHubAsset {
                name: "SHA256SUMS-linux.txt".to_string(),
                browser_download_url: "https://example.invalid/linux.sha".to_string(),
            },
        ];

        assert_eq!(
            find_binary_asset(&assets, "windows").unwrap().name,
            "exam-cli-windows.exe"
        );
        assert_eq!(
            find_checksum_asset(&assets, "windows").unwrap().name,
            "SHA256SUMS-windows.txt"
        );
        assert_eq!(
            find_binary_asset(&assets, "linux").unwrap().name,
            "exam-cli-linux"
        );
        assert!(find_binary_asset(&assets, "macos").is_none());
    }
}
