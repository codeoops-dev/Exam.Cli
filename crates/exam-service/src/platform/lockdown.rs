//! Hardware and network lockdown providers (Windows Firewall, USB Mass Storage,
//! and Bluetooth) with pre-lockdown snapshot persistence and clean rollback.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tracing::info;
#[cfg(windows)]
use tracing::warn;
use uuid::Uuid;

use crate::storage::atomic_write_json;

/// Firewall rule group name used by `WindowsLockdownProvider` and cleaned up by the uninstaller.
pub const FIREWALL_RULE_GROUP: &str = "ExamCliLockdown";

/// Filename stored inside `<data_dir>/state/` to record pre-lockdown host settings.
pub const LOCKDOWN_SNAPSHOT_FILE: &str = "lockdown_snapshot.json";

/// Persisted snapshot of pre-lockdown hardware/network state for reliable rollback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockdownSnapshot {
    pub session_id: Uuid,
    pub enabled_at: DateTime<Utc>,
    pub dry_run: bool,
    pub prev_usbstor_start: Option<u32>,
    pub prev_bthserv_start: Option<String>,
}

/// Abstraction over OS-level network, USB storage, and Bluetooth lockdown controls.
pub trait LockdownProvider: Send + Sync {
    /// Returns `true` if this provider enforces real OS-level lockdown (returns `false` for dry-run).
    fn is_enforced(&self) -> bool {
        true
    }

    /// Captures pre-lockdown host state into `state_dir` and activates full lockdown.
    fn enable_lockdown(&self, session_id: Uuid, state_dir: &Path) -> Result<(), String>;

    /// Restores pre-lockdown host state from `state_dir` and removes lockdown controls.
    fn disable_lockdown(&self, state_dir: &Path) -> Result<(), String>;
}

/// Safe dry-run implementation used in unit/integration tests and `--no-lockdown` dev mode.
///
/// Records enable/disable invocations and writes/removes `lockdown_snapshot.json` without
/// altering the host's firewall, USB, or Bluetooth settings.
#[derive(Debug, Default)]
pub struct DryRunLockdownProvider {
    active: AtomicBool,
    enable_calls: AtomicUsize,
    disable_calls: AtomicUsize,
}

impl DryRunLockdownProvider {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::SeqCst)
    }

    pub fn enable_count(&self) -> usize {
        self.enable_calls.load(Ordering::SeqCst)
    }

    pub fn disable_count(&self) -> usize {
        self.disable_calls.load(Ordering::SeqCst)
    }
}

impl LockdownProvider for DryRunLockdownProvider {
    fn is_enforced(&self) -> bool {
        false
    }

    fn enable_lockdown(&self, session_id: Uuid, state_dir: &Path) -> Result<(), String> {
        let snapshot_path = state_dir.join(LOCKDOWN_SNAPSHOT_FILE);
        let snapshot = LockdownSnapshot {
            session_id,
            enabled_at: Utc::now(),
            dry_run: true,
            prev_usbstor_start: Some(3),
            prev_bthserv_start: Some("demand".to_string()),
        };
        atomic_write_json(&snapshot_path, &snapshot)
            .map_err(|e| format!("failed to write dry-run lockdown snapshot: {e}"))?;

        self.active.store(true, Ordering::SeqCst);
        self.enable_calls.fetch_add(1, Ordering::SeqCst);
        info!(%session_id, "Dry-run lockdown enabled (host settings untouched)");
        Ok(())
    }

    fn disable_lockdown(&self, state_dir: &Path) -> Result<(), String> {
        let snapshot_path = state_dir.join(LOCKDOWN_SNAPSHOT_FILE);
        if snapshot_path.exists() {
            let _ = fs::remove_file(&snapshot_path);
        }
        self.active.store(false, Ordering::SeqCst);
        self.disable_calls.fetch_add(1, Ordering::SeqCst);
        info!("Dry-run lockdown disabled");
        Ok(())
    }
}

/// Production Windows lockdown provider blocking all network traffic (Windows Firewall),
/// USB Mass Storage (`USBSTOR`), and Bluetooth (`bthserv`).
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsLockdownProvider;

impl LockdownProvider for WindowsLockdownProvider {
    fn enable_lockdown(&self, session_id: Uuid, state_dir: &Path) -> Result<(), String> {
        #[cfg(windows)]
        {
            let snapshot_path = state_dir.join(LOCKDOWN_SNAPSHOT_FILE);
            let prev_usbstor = query_usbstor_start();
            let prev_bth = query_bthserv_start_type();

            let snapshot = LockdownSnapshot {
                session_id,
                enabled_at: Utc::now(),
                dry_run: false,
                prev_usbstor_start: prev_usbstor,
                prev_bthserv_start: prev_bth,
            };
            atomic_write_json(&snapshot_path, &snapshot)
                .map_err(|e| format!("failed to persist lockdown snapshot: {e}"))?;

            // 1. Network/Internet block via Windows Firewall rules in group `ExamCliLockdown`
            run_cmd(
                "netsh",
                &[
                    "advfirewall",
                    "firewall",
                    "add",
                    "rule",
                    "name=ExamCliLockdown-BlockOut",
                    "dir=out",
                    "action=block",
                    "enable=yes",
                    "profile=any",
                    &format!("group={FIREWALL_RULE_GROUP}"),
                ],
            )?;
            run_cmd(
                "netsh",
                &[
                    "advfirewall",
                    "firewall",
                    "add",
                    "rule",
                    "name=ExamCliLockdown-BlockIn",
                    "dir=in",
                    "action=block",
                    "enable=yes",
                    "profile=any",
                    &format!("group={FIREWALL_RULE_GROUP}"),
                ],
            )?;
            let _ = run_cmd(
                "netsh",
                &[
                    "advfirewall",
                    "set",
                    "allprofiles",
                    "firewallpolicy",
                    "blockinbound,blockoutbound",
                ],
            );

            // 2. USB Mass Storage block (`USBSTOR` Start=4)
            if let Err(err) = run_cmd(
                "reg",
                &[
                    "add",
                    r"HKLM\SYSTEM\CurrentControlSet\Services\USBSTOR",
                    "/v",
                    "Start",
                    "/t",
                    "REG_DWORD",
                    "/d",
                    "4",
                    "/f",
                ],
            ) {
                warn!(error = %err, "Failed to disable USBSTOR driver");
            }

            // 3. Bluetooth block (`bthserv` stop + disabled)
            let _ = run_cmd("sc", &["stop", "bthserv"]);
            if let Err(err) = run_cmd("sc", &["config", "bthserv", "start=", "disabled"]) {
                warn!(error = %err, "Failed to disable bthserv");
            }

            info!(%session_id, "Windows hardware/network lockdown enabled");
            Ok(())
        }

        #[cfg(not(windows))]
        {
            let _ = (session_id, state_dir);
            Err("WindowsLockdownProvider is only supported on Windows".to_string())
        }
    }

    fn disable_lockdown(&self, state_dir: &Path) -> Result<(), String> {
        #[cfg(windows)]
        {
            let snapshot_path = state_dir.join(LOCKDOWN_SNAPSHOT_FILE);
            let snapshot: Option<LockdownSnapshot> = if snapshot_path.exists() {
                fs::read(&snapshot_path)
                    .ok()
                    .and_then(|b| serde_json::from_slice(&b).ok())
            } else {
                None
            };

            // 1. Remove Windows Firewall rules in group `ExamCliLockdown` & restore default policy
            let _ = run_cmd(
                "netsh",
                &[
                    "advfirewall",
                    "firewall",
                    "delete",
                    "rule",
                    "name=all",
                    &format!("group={FIREWALL_RULE_GROUP}"),
                ],
            );
            let _ = run_cmd(
                "netsh",
                &[
                    "advfirewall",
                    "set",
                    "allprofiles",
                    "firewallpolicy",
                    "blockinbound,allowoutbound",
                ],
            );

            // 2. Restore USBSTOR Start value (default 3 = Manual)
            let usbstor_val = snapshot
                .as_ref()
                .and_then(|s| s.prev_usbstor_start)
                .unwrap_or(3);
            let _ = run_cmd(
                "reg",
                &[
                    "add",
                    r"HKLM\SYSTEM\CurrentControlSet\Services\USBSTOR",
                    "/v",
                    "Start",
                    "/t",
                    "REG_DWORD",
                    "/d",
                    &usbstor_val.to_string(),
                    "/f",
                ],
            );

            // 3. Restore bthserv startup type (default demand)
            let bth_start = snapshot
                .as_ref()
                .and_then(|s| s.prev_bthserv_start.as_deref())
                .unwrap_or("demand");
            let _ = run_cmd("sc", &["config", "bthserv", "start=", bth_start]);

            if snapshot_path.exists() {
                let _ = fs::remove_file(&snapshot_path);
            }

            info!("Windows hardware/network lockdown disabled and host settings restored");
            Ok(())
        }

        #[cfg(not(windows))]
        {
            let _ = state_dir;
            Ok(())
        }
    }
}

/// Returns the default OS-native [`LockdownProvider`] for the current target platform.
pub fn default_platform_lockdown() -> Arc<dyn LockdownProvider> {
    #[cfg(windows)]
    {
        Arc::new(WindowsLockdownProvider)
    }
    #[cfg(target_os = "linux")]
    {
        Arc::new(LinuxLockdownProvider)
    }
    #[cfg(target_os = "macos")]
    {
        Arc::new(MacOsLockdownProvider)
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        Arc::new(DryRunLockdownProvider::new())
    }
}

/// Linux lockdown provider using `nftables`/`iptables` (`examcli_lockdown`),
/// `rfkill block bluetooth`, and USB host `authorized_default=0`.
#[cfg(target_os = "linux")]
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxLockdownProvider;

#[cfg(target_os = "linux")]
impl LockdownProvider for LinuxLockdownProvider {
    fn enable_lockdown(&self, session_id: Uuid, state_dir: &Path) -> Result<(), String> {
        let snapshot_path = state_dir.join(LOCKDOWN_SNAPSHOT_FILE);
        let snapshot = LockdownSnapshot {
            session_id,
            enabled_at: Utc::now(),
            dry_run: false,
            prev_usbstor_start: None,
            prev_bthserv_start: None,
        };
        atomic_write_json(&snapshot_path, &snapshot)
            .map_err(|e| format!("failed to persist linux lockdown snapshot: {e}"))?;

        // 1. Network block via nftables (fallback to iptables)
        let nft_ok = std::process::Command::new("nft")
            .args([
                "-f",
                "-",
            ])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                use std::io::Write as _;
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(
                        b"add table inet examcli_lockdown\n\
                          add chain inet examcli_lockdown output { type filter hook output priority 0; policy drop; }\n\
                          add rule inet examcli_lockdown output oif \"lo\" accept\n\
                          add chain inet examcli_lockdown input { type filter hook input priority 0; policy drop; }\n\
                          add rule inet examcli_lockdown input iif \"lo\" accept\n",
                    );
                }
                child.wait()
            })
            .map(|s| s.success())
            .unwrap_or(false);

        if !nft_ok {
            let mut ipt_ok = true;
            for chain_args in [
                vec!["-N", "examcli_lockdown"],
                vec!["-F", "examcli_lockdown"],
                vec!["-A", "examcli_lockdown", "-o", "lo", "-j", "ACCEPT"],
                vec!["-A", "examcli_lockdown", "-i", "lo", "-j", "ACCEPT"],
                vec!["-A", "examcli_lockdown", "-j", "DROP"],
                vec!["-I", "OUTPUT", "1", "-j", "examcli_lockdown"],
                vec!["-I", "INPUT", "1", "-j", "examcli_lockdown"],
            ] {
                let status = std::process::Command::new("iptables")
                    .args(&chain_args)
                    .status();
                // `-N` returns non-zero if chain already exists; require all other rules to succeed.
                if chain_args[0] != "-N" && !status.map(|s| s.success()).unwrap_or(false) {
                    ipt_ok = false;
                }
            }
            if !ipt_ok {
                return Err(
                    "failed to activate Linux firewall lockdown via both nftables and iptables"
                        .to_string(),
                );
            }
        }

        // 2. Bluetooth block
        let _ = std::process::Command::new("rfkill")
            .args(["block", "bluetooth"])
            .status();

        // 3. USB new-device block via sysfs authorized_default=0
        if let Ok(entries) = fs::read_dir("/sys/bus/usb/devices") {
            for entry in entries.flatten() {
                let auth_path = entry.path().join("authorized_default");
                if auth_path.exists() {
                    let _ = fs::write(&auth_path, b"0");
                }
            }
        }

        info!(%session_id, "Linux hardware/network lockdown enabled");
        Ok(())
    }

    fn disable_lockdown(&self, state_dir: &Path) -> Result<(), String> {
        let _ = std::process::Command::new("nft")
            .args(["delete", "table", "inet", "examcli_lockdown"])
            .status();
        let _ = std::process::Command::new("iptables")
            .args(["-D", "OUTPUT", "-j", "examcli_lockdown"])
            .status();
        let _ = std::process::Command::new("iptables")
            .args(["-D", "INPUT", "-j", "examcli_lockdown"])
            .status();
        let _ = std::process::Command::new("iptables")
            .args(["-F", "examcli_lockdown"])
            .status();
        let _ = std::process::Command::new("iptables")
            .args(["-X", "examcli_lockdown"])
            .status();

        let _ = std::process::Command::new("rfkill")
            .args(["unblock", "bluetooth"])
            .status();

        if let Ok(entries) = fs::read_dir("/sys/bus/usb/devices") {
            for entry in entries.flatten() {
                let auth_path = entry.path().join("authorized_default");
                if auth_path.exists() {
                    let _ = fs::write(&auth_path, b"1");
                }
            }
        }

        let snapshot_path = state_dir.join(LOCKDOWN_SNAPSHOT_FILE);
        if snapshot_path.exists() {
            let _ = fs::remove_file(&snapshot_path);
        }
        info!("Linux hardware/network lockdown disabled");
        Ok(())
    }
}

/// macOS lockdown provider using `pfctl` anchor `com.examcli.lockdown` and Bluetooth controls.
#[cfg(target_os = "macos")]
#[derive(Debug, Default, Clone, Copy)]
pub struct MacOsLockdownProvider;

#[cfg(target_os = "macos")]
impl LockdownProvider for MacOsLockdownProvider {
    fn enable_lockdown(&self, session_id: Uuid, state_dir: &Path) -> Result<(), String> {
        let snapshot_path = state_dir.join(LOCKDOWN_SNAPSHOT_FILE);
        let snapshot = LockdownSnapshot {
            session_id,
            enabled_at: Utc::now(),
            dry_run: false,
            prev_usbstor_start: None,
            prev_bthserv_start: None,
        };
        atomic_write_json(&snapshot_path, &snapshot)
            .map_err(|e| format!("failed to persist macOS lockdown snapshot: {e}"))?;

        let pf_loaded = std::process::Command::new("pfctl")
            .args(["-a", "com.examcli.lockdown", "-f", "-"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                use std::io::Write as _;
                if let Some(mut stdin) = child.stdin.take() {
                    stdin.write_all(
                        b"pass quick on lo0 all\nblock drop out all\nblock drop in all\n",
                    )?;
                }
                child.wait()
            })
            .map(|s| s.success())
            .unwrap_or(false);
        if !pf_loaded {
            return Err("failed to load macOS pfctl lockdown anchor".to_string());
        }
        let _ = std::process::Command::new("pfctl").arg("-e").status();
        let _ = std::process::Command::new("blueutil")
            .args(["--power", "0"])
            .status();

        info!(%session_id, "macOS hardware/network lockdown enabled");
        Ok(())
    }

    fn disable_lockdown(&self, state_dir: &Path) -> Result<(), String> {
        let _ = std::process::Command::new("pfctl")
            .args(["-a", "com.examcli.lockdown", "-F", "all"])
            .status();
        let _ = std::process::Command::new("blueutil")
            .args(["--power", "1"])
            .status();

        let snapshot_path = state_dir.join(LOCKDOWN_SNAPSHOT_FILE);
        if snapshot_path.exists() {
            let _ = fs::remove_file(&snapshot_path);
        }
        info!("macOS hardware/network lockdown disabled");
        Ok(())
    }
}

/// Returns the path of the lockdown snapshot file inside `state_dir`.
pub fn snapshot_path(state_dir: &Path) -> PathBuf {
    state_dir.join(LOCKDOWN_SNAPSHOT_FILE)
}

#[cfg(windows)]
fn run_cmd(program: &str, args: &[&str]) -> Result<(), String> {
    let output = std::process::Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("failed to execute {program}: {e}"))?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        Err(format!(
            "{program} {:?} failed ({}): {detail}",
            args, output.status
        ))
    }
}

#[cfg(windows)]
fn query_usbstor_start() -> Option<u32> {
    let out = std::process::Command::new("reg")
        .args([
            "query",
            r"HKLM\SYSTEM\CurrentControlSet\Services\USBSTOR",
            "/v",
            "Start",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for token in text.split_whitespace() {
        if let Some(hex) = token.strip_prefix("0x") {
            if let Ok(val) = u32::from_str_radix(hex, 16) {
                return Some(val);
            }
        }
    }
    None
}

#[cfg(windows)]
fn query_bthserv_start_type() -> Option<String> {
    let out = std::process::Command::new("sc")
        .args(["qc", "bthserv"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if line.contains("START_TYPE") {
            if line.contains("AUTO_START") {
                return Some("auto".to_string());
            } else if line.contains("DEMAND_START") {
                return Some("demand".to_string());
            } else if line.contains("DISABLED") {
                return Some("disabled".to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dry_run_lockdown_writes_and_cleans_snapshot() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let provider = DryRunLockdownProvider::new();
        let sid = Uuid::new_v4();

        assert!(!provider.is_active());
        provider
            .enable_lockdown(sid, tmp.path())
            .expect("enable dry-run");
        assert!(provider.is_active());
        assert_eq!(provider.enable_count(), 1);
        assert!(snapshot_path(tmp.path()).exists());

        provider
            .disable_lockdown(tmp.path())
            .expect("disable dry-run");
        assert!(!provider.is_active());
        assert_eq!(provider.disable_count(), 1);
        assert!(!snapshot_path(tmp.path()).exists());
    }
}
