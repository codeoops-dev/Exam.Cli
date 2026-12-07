//! Windows-specific platform integration for workspace isolation and machine info.

use std::path::Path;

use serde::{Deserialize, Serialize};
#[cfg(windows)]
use tracing::{debug, info};

/// Basic host identification metadata included in diagnostics and audit context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineInfo {
    pub hostname: String,
    pub os: String,
    pub arch: String,
    pub username: String,
}

/// Result of attempting to apply Windows NTFS ACL isolation to a workspace directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclReport {
    /// `true` if restrictive Windows ACLs were applied; `false` if a safe fallback was used.
    pub applied: bool,
    /// Human-readable description of the ACL action or fallback reason.
    pub detail: String,
}

/// Collects host machine identification from the local environment.
pub fn current_machine_info() -> MachineInfo {
    let hostname = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "unknown-host".to_string());
    let username = std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "unknown-user".to_string());

    MachineInfo {
        hostname,
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        username,
    }
}

/// Ensures the workspace directory exists and applies Windows workspace ACL isolation
/// when running in an elevated service context.
///
/// When running unprivileged (such as in unit tests or non-elevated `--console` mode),
/// this performs a non-destructive fallback so tests and developer runs are never locked
/// out of temporary directories.
pub fn apply_workspace_acl(workspace_dir: &Path) -> AclReport {
    if !workspace_dir.exists() {
        return AclReport {
            applied: false,
            detail: format!(
                "workspace directory does not exist yet: {}",
                workspace_dir.display()
            ),
        };
    }

    #[cfg(windows)]
    {
        // Only attempt NTFS ACL lockdown when explicitly running as LocalSystem or
        // when opted in via environment variable, so unprivileged unit tests and local
        // console sessions do not break cleanup or fail due to missing SeSecurityPrivilege.
        let is_system = std::env::var("USERNAME")
            .map(|u| u.eq_ignore_ascii_case("SYSTEM") || u.ends_with('$'))
            .unwrap_or(false);
        let force_acl = std::env::var("EXAM_CLI_ENFORCE_ACL")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);

        if !is_system && !force_acl {
            debug!(
                path = %workspace_dir.display(),
                "Skipping NTFS ACL lockdown in unprivileged/test mode (non-destructive fallback)"
            );
            return AclReport {
                applied: false,
                detail: "non-elevated context: skipped icacls lockdown (safe fallback)".to_string(),
            };
        }

        let path_str = workspace_dir.to_string_lossy().to_string();
        let output = std::process::Command::new("icacls")
            .arg(&path_str)
            .arg("/inheritance:r")
            .arg("/grant:r")
            .arg("SYSTEM:(OI)(CI)F")
            .arg("/grant:r")
            .arg("Administrators:(OI)(CI)F")
            .arg("/grant:r")
            .arg("Users:(OI)(CI)M")
            .output();

        match output {
            Ok(res) if res.status.success() => {
                info!(path = %workspace_dir.display(), "Applied Windows workspace ACLs");
                AclReport {
                    applied: true,
                    detail: "applied NTFS workspace ACLs (SYSTEM:F, Administrators:F, Users:M)"
                        .to_string(),
                }
            }
            Ok(res) => {
                let stderr = String::from_utf8_lossy(&res.stderr).trim().to_string();
                AclReport {
                    applied: false,
                    detail: format!(
                        "icacls exited with status {} (fallback): {}",
                        res.status, stderr
                    ),
                }
            }
            Err(err) => AclReport {
                applied: false,
                detail: format!("failed to invoke icacls (fallback): {err}"),
            },
        }
    }

    #[cfg(not(windows))]
    {
        AclReport {
            applied: false,
            detail: "non-Windows platform: Windows ACLs not applicable".to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn machine_info_populates_os_and_arch() {
        let info = current_machine_info();
        assert!(!info.hostname.is_empty());
        assert!(!info.os.is_empty());
        assert!(!info.arch.is_empty());
    }

    #[test]
    fn workspace_acl_safe_fallback_in_unprivileged_tests() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let report = apply_workspace_acl(tmp.path());
        assert!(!report.detail.is_empty());
        // Directory remains readable/writable for test cleanup
        let probe = tmp.path().join("probe.txt");
        std::fs::write(&probe, b"ok").expect("workspace remains writable");
    }
}
