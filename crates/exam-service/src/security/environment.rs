//! Anti-VM, Anti-Windows-Sandbox, and Anti-Remote-Desktop / Remote-Control detection
//! across Windows, Linux, and macOS.

use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use exam_domain::EnvironmentViolation;

/// Known virtual machine hypervisor markers checked against BIOS/DMI/hardware strings.
const VM_MARKERS: &[&str] = &[
    "vmware",
    "virtualbox",
    "vbox",
    "hyper-v",
    "virtual machine",
    "qemu",
    "kvm",
    "parallels",
    "xen",
    "bochs",
];

/// Known remote control and screen-sharing process names (case-insensitive substring match).
const REMOTE_TOOL_MARKERS: &[(&str, &str)] = &[
    ("anydesk", "AnyDesk"),
    ("teamviewer", "TeamViewer"),
    ("rustdesk", "RustDesk"),
    ("parsec", "Parsec"),
    ("remoting_host", "Chrome Remote Desktop"),
    ("tvnserver", "TightVNC"),
    ("winvnc", "VNC Server"),
    ("x11vnc", "x11vnc"),
    ("ammyy", "Ammyy Admin"),
    ("splashtop", "Splashtop"),
    ("ultraviewer", "UltraViewer"),
    ("screenconnect", "ScreenConnect"),
    ("screensharingd", "macOS Screen Sharing"),
    ("ardagent", "Apple Remote Desktop"),
];

/// Known local LLM / AI coding assistant process names (case-insensitive substring match).
const LOCAL_AI_PROCESS_MARKERS: &[(&str, &str)] = &[
    ("ollama_llama_server", "Ollama Llama Server"),
    ("ollama", "Ollama"),
    ("llama-server", "llama.cpp Server"),
    ("llama-cli", "llama.cpp CLI"),
    ("llamafile", "Llamafile"),
    ("lmstudio", "LM Studio"),
    ("lm studio", "LM Studio"),
    ("gpt4all", "GPT4All"),
    ("koboldcpp", "KoboldCpp"),
    ("vllm", "vLLM"),
    ("localai", "LocalAI"),
    ("tabby", "Tabby AI"),
    ("oobabooga", "Oobabooga"),
    ("cursor", "Cursor AI"),
    ("windsurf", "Windsurf AI"),
    ("jan", "Jan AI"),
];

/// Well-known localhost TCP ports used by local LLM servers.
const LOCAL_AI_PORTS: &[(u16, &str)] = &[(11434, "Ollama"), (1234, "LM Studio")];

/// Abstraction for inspecting the host environment for prohibited VMs, sandboxes,
/// Remote Desktop sessions, or remote-control tools.
pub trait EnvironmentProbe: Send + Sync {
    /// Returns `Ok(())` if the host environment is allowed, or `Err(violations)` detailing
    /// every detected violation.
    fn check_environment(&self) -> Result<(), Vec<EnvironmentViolation>>;
}

/// Returns the default OS-native [`EnvironmentProbe`] for the current target platform.
pub fn default_platform_probe() -> Arc<dyn EnvironmentProbe> {
    #[cfg(windows)]
    {
        Arc::new(WindowsEnvironmentProbe)
    }
    #[cfg(target_os = "linux")]
    {
        Arc::new(LinuxEnvironmentProbe)
    }
    #[cfg(target_os = "macos")]
    {
        Arc::new(MacOsEnvironmentProbe)
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        Arc::new(AllowAllProbe)
    }
}

/// Permissive probe used when `--allow-vm` / `enforce_anti_vm == false` is configured.
#[derive(Debug, Default, Clone, Copy)]
pub struct AllowAllProbe;

impl EnvironmentProbe for AllowAllProbe {
    fn check_environment(&self) -> Result<(), Vec<EnvironmentViolation>> {
        Ok(())
    }
}

/// Deterministic mock probe for unit and integration tests.
#[derive(Debug, Default)]
pub struct MockEnvironmentProbe {
    violations: Mutex<Vec<EnvironmentViolation>>,
}

impl MockEnvironmentProbe {
    pub fn allow() -> Self {
        Self {
            violations: Mutex::new(Vec::new()),
        }
    }

    pub fn with_violations(violations: Vec<EnvironmentViolation>) -> Self {
        Self {
            violations: Mutex::new(violations),
        }
    }

    pub fn set_violations(&self, violations: Vec<EnvironmentViolation>) {
        if let Ok(mut guard) = self.violations.lock() {
            *guard = violations;
        }
    }
}

impl EnvironmentProbe for MockEnvironmentProbe {
    fn check_environment(&self) -> Result<(), Vec<EnvironmentViolation>> {
        let current = self
            .violations
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        if current.is_empty() {
            Ok(())
        } else {
            Err(current)
        }
    }
}

/// Production Windows environment probe checking BIOS/registry VM markers,
/// Windows Sandbox markers, RDP session indicators, and active remote-control processes.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsEnvironmentProbe;

impl EnvironmentProbe for WindowsEnvironmentProbe {
    fn check_environment(&self) -> Result<(), Vec<EnvironmentViolation>> {
        #[cfg_attr(not(windows), allow(unused_mut))]
        let mut violations = Vec::new();

        #[cfg(windows)]
        {
            if let Some(bios_text) = query_windows_bios_registry() {
                violations.extend(detect_vm_markers(&bios_text));
            }

            let username = std::env::var("USERNAME").unwrap_or_default();
            let wdag_dir_exists = std::path::Path::new(r"C:\Users\WDAGUtilityAccount").exists();
            violations.extend(detect_sandbox_markers(&username, wdag_dir_exists));

            let session_name = std::env::var("SESSIONNAME").ok();
            let is_remote_metric = is_windows_remote_session();
            violations.extend(detect_rdp_session(
                session_name.as_deref(),
                is_remote_metric,
            ));

            if let Some(tasklist_csv) = query_windows_tasklist() {
                violations.extend(detect_remote_tools(&tasklist_csv));
                violations.extend(detect_local_ai_processes(&tasklist_csv));
            }

            violations.extend(detect_local_ai_ports());
        }

        if violations.is_empty() {
            Ok(())
        } else {
            Err(violations)
        }
    }
}

/// Linux environment probe checking `/sys/class/dmi/id/*`, `systemd-detect-virt`,
/// SSH remote session variables, and `ps -eo comm` for remote-control tools.
#[cfg(target_os = "linux")]
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxEnvironmentProbe;

#[cfg(target_os = "linux")]
impl EnvironmentProbe for LinuxEnvironmentProbe {
    fn check_environment(&self) -> Result<(), Vec<EnvironmentViolation>> {
        #[cfg_attr(not(windows), allow(unused_mut))]
        let mut violations = Vec::new();

        // 1. DMI hardware strings
        let mut dmi_combined = String::new();
        for field in ["sys_vendor", "product_name", "bios_vendor", "board_vendor"] {
            if let Ok(content) = std::fs::read_to_string(format!("/sys/class/dmi/id/{field}")) {
                dmi_combined.push_str(&content);
                dmi_combined.push('\n');
            }
        }
        violations.extend(detect_vm_markers(&dmi_combined));

        // 2. systemd-detect-virt
        if violations.is_empty() {
            if let Ok(out) = std::process::Command::new("systemd-detect-virt").output() {
                let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if out.status.success() && !text.is_empty() && text != "none" {
                    violations.push(EnvironmentViolation::VirtualMachine(format!(
                        "systemd-detect-virt reported '{text}'"
                    )));
                }
            }
        }

        // 3. SSH / remote session
        if std::env::var_os("SSH_CONNECTION").is_some() || std::env::var_os("SSH_CLIENT").is_some()
        {
            violations.push(EnvironmentViolation::RemoteDesktop(
                "active SSH remote session detected".to_string(),
            ));
        }

        // 4. Running remote-control and local LLM processes
        if let Ok(out) = std::process::Command::new("ps")
            .args(["-eo", "comm"])
            .output()
        {
            if out.status.success() {
                let procs = String::from_utf8_lossy(&out.stdout);
                violations.extend(detect_remote_tools(&procs));
                violations.extend(detect_local_ai_processes(&procs));
            }
        }

        // 5. Listening local LLM ports
        violations.extend(detect_local_ai_ports());

        if violations.is_empty() {
            Ok(())
        } else {
            Err(violations)
        }
    }
}

/// macOS environment probe checking `sysctl`/`ioreg` for `VMM` / hypervisors and
/// `ps -eo comm` for `screensharingd`, `ARDAgent`, and remote-control tools.
#[cfg(target_os = "macos")]
#[derive(Debug, Default, Clone, Copy)]
pub struct MacOsEnvironmentProbe;

#[cfg(target_os = "macos")]
impl EnvironmentProbe for MacOsEnvironmentProbe {
    fn check_environment(&self) -> Result<(), Vec<EnvironmentViolation>> {
        #[cfg_attr(not(windows), allow(unused_mut))]
        let mut violations = Vec::new();

        // 1. CPU hypervisor flag via sysctl
        if let Ok(out) = std::process::Command::new("sysctl")
            .args(["-n", "machdep.cpu.features"])
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                if text.split_whitespace().any(|tok| tok == "VMM") {
                    violations.push(EnvironmentViolation::VirtualMachine(
                        "machdep.cpu.features contains VMM hypervisor flag".to_string(),
                    ));
                }
            }
        }

        // 2. ioreg hardware vendor check
        if violations.is_empty() {
            if let Ok(out) = std::process::Command::new("ioreg")
                .args(["-l", "-d", "2"])
                .output()
            {
                if out.status.success() {
                    let text = String::from_utf8_lossy(&out.stdout);
                    violations.extend(detect_vm_markers(&text));
                }
            }
        }

        // 3. Running remote-control / screen sharing / local LLM daemons
        if let Ok(out) = std::process::Command::new("ps")
            .args(["-eo", "comm"])
            .output()
        {
            if out.status.success() {
                let procs = String::from_utf8_lossy(&out.stdout);
                violations.extend(detect_remote_tools(&procs));
                violations.extend(detect_local_ai_processes(&procs));
            }
        }

        // 4. Listening local LLM ports
        violations.extend(detect_local_ai_ports());

        if violations.is_empty() {
            Ok(())
        } else {
            Err(violations)
        }
    }
}

/// Scans hardware/BIOS/DMI text for known hypervisor signatures.
pub fn detect_vm_markers(bios_text: &str) -> Vec<EnvironmentViolation> {
    let lower = bios_text.to_ascii_lowercase();
    let mut found = Vec::new();
    for marker in VM_MARKERS {
        if lower.contains(marker) {
            found.push(EnvironmentViolation::VirtualMachine(format!(
                "BIOS/hardware signature matched '{marker}'"
            )));
            break;
        }
    }
    found
}

/// Detects Windows Sandbox execution based on account name or `WDAGUtilityAccount` profile.
pub fn detect_sandbox_markers(
    username: &str,
    wdag_profile_exists: bool,
) -> Vec<EnvironmentViolation> {
    if username.eq_ignore_ascii_case("WDAGUtilityAccount") || wdag_profile_exists {
        vec![EnvironmentViolation::WindowsSandbox(
            "WDAGUtilityAccount sandbox marker detected".to_string(),
        )]
    } else {
        Vec::new()
    }
}

/// Detects active Remote Desktop (RDP/ICA) sessions.
pub fn detect_rdp_session(
    session_name: Option<&str>,
    sm_remote_session: bool,
) -> Vec<EnvironmentViolation> {
    let mut violations = Vec::new();
    if let Some(name) = session_name {
        let upper = name.to_ascii_uppercase();
        if upper.starts_with("RDP-") || upper.starts_with("ICA-") {
            violations.push(EnvironmentViolation::RemoteDesktop(format!(
                "SESSIONNAME indicates remote session '{name}'"
            )));
            return violations;
        }
    }
    if sm_remote_session {
        violations.push(EnvironmentViolation::RemoteDesktop(
            "GetSystemMetrics(SM_REMOTESESSION) reported active remote session".to_string(),
        ));
    }
    violations
}

/// Scans process list lines (`tasklist /FO CSV /NH` or `ps -eo comm`) for prohibited remote tools.
pub fn detect_remote_tools(process_output: &str) -> Vec<EnvironmentViolation> {
    let mut violations = Vec::new();
    let mut seen: Vec<&str> = Vec::new();

    for line in process_output.lines() {
        let image_name = line
            .split(',')
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches('"')
            .to_ascii_lowercase();
        if image_name.is_empty() {
            continue;
        }
        for &(pattern, label) in REMOTE_TOOL_MARKERS {
            if image_name.contains(pattern) && !seen.contains(&label) {
                seen.push(label);
                violations.push(EnvironmentViolation::RemoteControlTool(format!(
                    "{label} process '{image_name}' is running"
                )));
            }
        }
    }

    violations
}

/// Scans process list lines (`tasklist /FO CSV /NH` or `ps -eo comm`) for local LLM
/// servers and AI coding assistants.
pub fn detect_local_ai_processes(process_output: &str) -> Vec<EnvironmentViolation> {
    let mut violations = Vec::new();
    let mut seen: Vec<&str> = Vec::new();

    for line in process_output.lines() {
        let image_name = line
            .split(',')
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches('"')
            .to_ascii_lowercase();
        if image_name.is_empty() {
            continue;
        }
        // Strip `.exe` for exact-short-name matching (e.g. `jan` so we don't match unrelated names)
        let stem = image_name.strip_suffix(".exe").unwrap_or(&image_name);
        for &(pattern, label) in LOCAL_AI_PROCESS_MARKERS {
            let matched = if pattern == "jan" {
                stem == "jan"
            } else {
                image_name.contains(pattern)
            };
            if matched && !seen.contains(&label) {
                seen.push(label);
                violations.push(EnvironmentViolation::LocalAi(format!(
                    "{label} process '{image_name}' is running"
                )));
            }
        }
    }

    violations
}

/// Probes localhost ports commonly used by local LLM servers (`11434` Ollama, `1234` LM Studio)
/// with a fast 50ms connect timeout.
pub fn detect_local_ai_ports() -> Vec<EnvironmentViolation> {
    let mut violations = Vec::new();
    let timeout = Duration::from_millis(50);

    for &(port, label) in LOCAL_AI_PORTS {
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        if TcpStream::connect_timeout(&addr, timeout).is_ok() {
            violations.push(EnvironmentViolation::LocalAi(format!(
                "{label} local LLM server listening on 127.0.0.1:{port}"
            )));
        }
    }

    violations
}

#[cfg(windows)]
fn query_windows_bios_registry() -> Option<String> {
    let output = std::process::Command::new("reg")
        .args(["query", r"HKLM\HARDWARE\DESCRIPTION\System\BIOS"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(windows)]
fn query_windows_tasklist() -> Option<String> {
    let output = std::process::Command::new("tasklist")
        .args(["/FO", "CSV", "/NH"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(windows)]
fn is_windows_remote_session() -> bool {
    const SM_REMOTESESSION: i32 = 0x1000;
    #[link(name = "user32")]
    extern "system" {
        fn GetSystemMetrics(n_index: i32) -> i32;
    }
    // SAFETY: GetSystemMetrics is a pure Win32 query taking a scalar index with no pointers.
    unsafe { GetSystemMetrics(SM_REMOTESESSION) != 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_vm_hypervisor_signatures() {
        let vmware = "SystemManufacturer    REG_SZ    VMware, Inc.\nSystemProductName REG_SZ VMware Virtual Platform";
        let v = detect_vm_markers(vmware);
        assert!(matches!(
            v.as_slice(),
            [EnvironmentViolation::VirtualMachine(_)]
        ));

        let vbox = "BIOSVendor REG_SZ innotek GmbH\nSystemProductName REG_SZ VirtualBox";
        assert!(!detect_vm_markers(vbox).is_empty());

        let bare_metal = "SystemManufacturer REG_SZ Dell Inc.\nSystemProductName REG_SZ XPS 15 9530";
        assert!(detect_vm_markers(bare_metal).is_empty());
    }

    #[test]
    fn detects_windows_sandbox() {
        assert!(!detect_sandbox_markers("WDAGUtilityAccount", false).is_empty());
        assert!(!detect_sandbox_markers("student", true).is_empty());
        assert!(detect_sandbox_markers("student", false).is_empty());
    }

    #[test]
    fn detects_rdp_and_remote_control_tools() {
        assert!(!detect_rdp_session(Some("RDP-Tcp#0"), false).is_empty());
        assert!(!detect_rdp_session(Some("Console"), true).is_empty());
        assert!(detect_rdp_session(Some("Console"), false).is_empty());

        let csv = "\"explorer.exe\",\"1234\",\"Console\",\"1\",\"50,000 K\"\n\
                   \"AnyDesk.exe\",\"4444\",\"Console\",\"1\",\"32,000 K\"\n\
                   \"TeamViewer_Service.exe\",\"5555\",\"Services\",\"0\",\"20,000 K\"";
        let found = detect_remote_tools(csv);
        assert_eq!(found.len(), 2);
        assert!(matches!(
            found[0],
            EnvironmentViolation::RemoteControlTool(_)
        ));
    }

    #[test]
    fn detects_local_ai_processes() {
        let csv = "\"explorer.exe\",\"1234\",\"Console\",\"1\",\"50,000 K\"\n\
                   \"ollama.exe\",\"4444\",\"Console\",\"1\",\"120,000 K\"\n\
                   \"llama-server.exe\",\"5555\",\"Console\",\"1\",\"512,000 K\"\n\
                   \"Cursor.exe\",\"6666\",\"Console\",\"1\",\"200,000 K\"\n\
                   \"jan.exe\",\"7777\",\"Console\",\"1\",\"100,000 K\"\n\
                   \"janitor.exe\",\"8888\",\"Console\",\"1\",\"10,000 K\"";
        let found = detect_local_ai_processes(csv);
        assert_eq!(found.len(), 4);
        assert!(found
            .iter()
            .all(|v| matches!(v, EnvironmentViolation::LocalAi(_))));

        let clean = "\"code.exe\",\"100\",\"Console\",\"1\",\"50,000 K\"\n\
                     \"python.exe\",\"101\",\"Console\",\"1\",\"20,000 K\"";
        assert!(detect_local_ai_processes(clean).is_empty());
    }

    #[test]
    fn mock_probe_supports_dynamic_violation_injection() {
        let probe = MockEnvironmentProbe::allow();
        assert!(probe.check_environment().is_ok());

        probe.set_violations(vec![EnvironmentViolation::RemoteControlTool(
            "AnyDesk".into(),
        )]);
        assert_eq!(probe.check_environment().unwrap_err().len(), 1);
    }
}
