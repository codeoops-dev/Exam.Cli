//! Platform-specific utilities (workspace isolation / ACLs, hardware & network
//! lockdown, clipboard clearing, and host metadata).

pub mod lockdown;
pub mod windows;

pub use lockdown::{
    default_platform_lockdown, DryRunLockdownProvider, LockdownProvider, LockdownSnapshot,
    WindowsLockdownProvider, FIREWALL_RULE_GROUP, LOCKDOWN_SNAPSHOT_FILE,
};
#[cfg(target_os = "linux")]
pub use lockdown::LinuxLockdownProvider;
#[cfg(target_os = "macos")]
pub use lockdown::MacOsLockdownProvider;
pub use windows::{apply_workspace_acl, current_machine_info, AclReport, MachineInfo};

/// Best-effort OS clipboard clear invoked when an exam session starts so pre-copied
/// notes or snippets cannot be pasted into the exam workspace.
///
/// Always non-fatal (returns `false` in headless/containerized environments).
pub fn clear_clipboard() -> bool {
    #[cfg(windows)]
    {
        // Invoke `clip.exe` directly with an empty stdin (no `cmd /C` shell interpolation).
        std::process::Command::new("clip")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    #[cfg(target_os = "linux")]
    {
        if std::process::Command::new("wl-copy")
            .arg("--clear")
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {
            return true;
        }
        if let Ok(mut child) = std::process::Command::new("xclip")
            .args(["-selection", "clipboard"])
            .stdin(std::process::Stdio::null())
            .spawn()
        {
            if child.wait().map(|s| s.success()).unwrap_or(false) {
                return true;
            }
        }
        std::process::Command::new("xsel")
            .arg("-bc")
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("pbcopy")
            .stdin(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        false
    }
}
