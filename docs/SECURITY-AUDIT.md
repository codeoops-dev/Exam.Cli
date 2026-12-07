# Exam.Cli Pre-Release Security Audit Report

**Audit Date:** December 2026  
**Scope:** Full adversarial source-code audit of `crates/exam-domain`, `crates/exam-protocol`, `crates/exam-cli`, `crates/exam-service`, `crates/exam-admin`, and `installer/**` (Windows PowerShell, Linux systemd, macOS launchd).  
**Status:** **ALL HIGH & MEDIUM FINDINGS RESOLVED — READY FOR PUBLIC RELEASE**

---

## 1. Executive Summary

Prior to public GitHub release, `Exam.Cli` underwent a strict, adversarial security audit covering command injection, symlink/junction/path-traversal attacks, cryptographic implementation and key separation, `--release` build hardening, secret leakage, IPC denial-of-service, and an honest Managed Lab vs. BYOD threat model.

During the audit, **3 High**, **5 Medium**, and **1 Low** findings were identified and reported directly to the crate authors (`exam-service` and `exam-admin`). **All 9 findings were fixed and independently re-verified** in source code and automated test suites (`RUSTFLAGS="-D warnings"` + `cargo clippy --all-targets -- -D warnings` + `--release` checks).

---

## 2. Findings & Remediation Summary

| ID | Severity | Component | Finding | Remediation Verified | Status |
| :--- | :---: | :--- | :--- | :--- | :---: |
| **AUD-01** | **HIGH** | `exam-service` (`coordinator.rs`, `platform/mod.rs`) | **Command Injection via `cmd /C`:** `open_source_file_nonblocking` invoked `cmd /C start "" <path>` as `NT AUTHORITY\SYSTEM`, allowing shell metacharacters (`&`, `\|`, `^`, `%`) in paths to execute arbitrary commands. `clear_clipboard` also invoked `cmd /C echo off \| clip`. | Removed all `cmd /C` invocations. Windows now invokes `explorer.exe <canonical_path>` directly (after `ensure_path_within` + `symlink_metadata` regular-file checks) and `clip` directly with `Stdio::null()`. Linux/macOS pass `--` before the path to `xdg-open`/`open`. | **RESOLVED** |
| **AUD-02** | **HIGH** | `exam-service` (`coordinator.rs`) | **Privileged Arbitrary File Read & Symlink Attack in `handle_check`:** `exam-cli check` caused `exam-service` (SYSTEM/root) to read/hash `workspace_dir.join(rel)` and execute `python -m py_compile` without symlink/containment checks or size caps. A candidate could symlink `solution.py` to sensitive files (e.g. `bundle.key` or `/etc/shadow`) and exfiltrate contents via `py_compile` syntax error output. | Enforced `ensure_path_within` + `symlink_metadata()` non-symlink regular-file checks + 16 MiB file size cap in `handle_check`. Invoked Python in isolated no-bytecode mode (`python -I -B -m py_compile`) only on verified non-symlink workspace files. | **RESOLVED** |
| **AUD-03** | **HIGH** | `exam-service` (`coordinator.rs`) | **Privileged File Read Oracle & Unsigned Import in `handle_get_results`:** `Request::GetResults { import_path }` allowed unprivileged local users to trigger unbounded `fs::read()` as SYSTEM/root on arbitrary paths, and accepted unsigned `.examresult` files when `token_verifying_key` was absent. | Required `.examresult` extension, verified `symlink_metadata()` (non-symlink regular file) with a 256 KiB cap (`MAX_RESULT_FILE_BYTES`), and failed closed when `token_verifying_key` is missing outside `offline_demo_mode`. | **RESOLVED** |
| **AUD-04** | **MEDIUM** | `exam-service` (`crypto.rs`, `coordinator.rs`, `storage/mod.rs`) | **Symlink-Parent Bypass, Dependency Source Traversal & Unbounded Bundling:** `ensure_path_within` fell back to lexical normalization when the target did not yet exist (bypassable via pre-placed symlink/junction parent dirs). Dependency copy did not validate `src` against `deps_root`. Workspace bundling had no total size cap, junction-loop guard, or `manifest.json`/`audit.jsonl` collision filter. | `ensure_path_within` now walks up to and canonicalizes the deepest existing ancestor. Dependency `src` is validated within `deps_root`. `collect_workspace_files` uses `symlink_metadata()`, tracks visited canonical directories, caps recursion depth (32) and total bundle size (64 MiB), and skips student-placed `manifest.json`/`audit.jsonl`. | **RESOLVED** |
| **AUD-05** | **MEDIUM** | `exam-service` (`platform/lockdown.rs`) | **Linux & macOS Firewall Lockdown Silently Failed Open:** `LinuxLockdownProvider` ignored `iptables` exit codes when `nft` failed (and only blocked `OUTPUT`, not `INPUT`). `MacOsLockdownProvider` ignored `pfctl` exit codes, returning `Ok(())` even if firewall activation failed. | Both providers now fail closed (`Err(...)`) if firewall rule installation fails, preventing an exam from starting or attesting `lockdown_enforced: true` without active firewall rules. Linux `iptables` fallback now blocks both `OUTPUT` and `INPUT` (allowing `lo`). | **RESOLVED** |
| **AUD-06** | **MEDIUM** | `exam-service` (`ipc/named_pipe.rs`, `ipc/unix_socket.rs`) | **Remote Named Pipe Exposure & IPC Slowloris/Connection Exhaustion DoS:** Windows Named Pipe server did not set `reject_remote_clients(true)`, and `handle_client_stream` had no per-frame I/O timeout or concurrent connection bound. | Enabled `.reject_remote_clients(true)` on Windows `ServerOptions`, added 15-second per-frame read/write timeouts (`IPC_IO_TIMEOUT`), and bounded concurrent IPC clients via a 64-permit `tokio::sync::Semaphore`. | **RESOLVED** |
| **AUD-07** | **MEDIUM** | `exam-admin` (`bundle.rs`) | **ZIP Decompression Bomb, Symlink Entries & Cross-Platform Drive Prefix:** `verify_bundle` read ZIP entries with unbounded `read_to_end()`, did not reject Unix symlink mode bits in ZIP headers, and relied on OS-dependent `Component::Prefix` (which does not catch `C:` on Linux/macOS). | Enforced `MAX_TOTAL_UNCOMPRESSED_BYTES` (256 MiB via `Read::take`), rejected ZIP entries with Unix symlink mode `(mode & 0o170000) == 0o120000`, and rejected `:` cross-platform in `normalize_zip_rel_path`. | **RESOLVED** |
| **AUD-08** | **MEDIUM** | `exam-admin` (`results.rs`) | **Unsanitized Filename in `publish_result`:** Output path `<out>/<candidate_id>_<exam_id>.examresult` did not validate `candidate_id` or `exam_id` against `/`, `\`, `..`, or `:`. | Added `validate_safe_result_id` rejecting `/`, `\`, `..`, `:`, and control characters before joining output filenames. | **RESOLVED** |
| **AUD-09** | **LOW** | `exam-admin` (`crypto.rs`) | **Private Key File Permissions on Unix:** `init_keys` wrote `signing_private.b64` and `bundle_private.b64` with default umask permissions. | Explicitly sets mode `0o600` on both private key files under `#[cfg(unix)]`. | **RESOLVED** |

### Residual Low / Informational Hardening Notes (Non-Blocking)
- **`exam-protocol::Request` `Debug` impl:** `Request::Start { token, .. }` derives `Debug`. While `exam-service` never logs `{:?}` of `Request` (only `request_id`), implementing a manual `Debug` that redacts `token` (matching `exam_domain::ExamToken`) is recommended as future defense-in-depth.
- **X25519 Low-Order Point Check:** `decrypt_bundle_x25519` / `decrypt_bundle_v2` derives the AES-256 key via SHA-256 and authenticates with AES-GCM; adding an explicit `!shared_secret.was_contributory()` check is a minor RFC 7748 hygiene improvement.
- **Installer `config.json` Field Alignment:** `installer/Install-ExamCli.ps1`, `installer/linux/install.sh`, and `installer/macos/install.sh` write legacy keys (`offline_mode`, `socket_path`) alongside `ServiceConfig` keys (`pipe_name`, `offline_demo_mode`). `ServiceConfig` safely defaults omitted fields and `--release` builds force `offline_demo_mode = false`, `enforce_lockdown = true`, and `enforce_anti_vm = true` regardless, requiring organizers to merge `service-keys.json` before starting the service.

---

## 3. Domain-by-Domain Verification

### 3.1 Command Injection & External Process Execution
Every `std::process::Command::new(...)` call across the entire workspace was audited:
- **Zero shell interpreters (`cmd`, `powershell`, `sh`, `bash`)** are invoked anywhere in Rust code.
- **Firewall / Hardware Lockdown (`crates/exam-service/src/platform/lockdown.rs`):** `netsh`, `reg`, `sc`, `nft`, `iptables`, `rfkill`, `pfctl`, and `blueutil` use strictly static argument arrays or static stdin rule payloads (`nft -f -`, `pfctl -a com.examcli.lockdown -f -`).
- **Workspace ACLs (`crates/exam-service/src/platform/windows.rs`):** `icacls` receives `workspace_dir` as a single `.arg()` without shell expansion.
- **Environment Probes (`crates/exam-service/src/security/environment.rs`):** `reg query`, `tasklist /FO CSV /NH`, `systemd-detect-virt`, `ps -eo comm`, `sysctl -n machdep.cpu.features`, and `ioreg -l -d 2` use static arguments only.
- **Clipboard Clear (`crates/exam-service/src/platform/mod.rs`):** Direct invocation of `clip` (Windows, `Stdio::null()`), `wl-copy`/`xclip`/`xsel` (Linux), `pbcopy` (macOS).
- **Syntax Check & Auto-Open (`crates/exam-service/src/coordinator.rs`):** `python -I -B -m py_compile` and `explorer.exe` / `open --` / `xdg-open --` only execute on paths validated via `ensure_path_within` + `symlink_metadata()` non-symlink regular-file checks.

### 3.2 Filesystem, Symlink, NTFS Junction & Path Traversal Defenses
- **Containment (`ensure_path_within`):** Rejects empty paths and any `Component::ParentDir` (`..`). When `root` exists, canonicalizes the target (if it exists) or walks up to and canonicalizes the deepest existing ancestor (if it does not yet exist) to block symlink/junction directory escapes.
- **Workspace Freezing & Bundling (`crates/exam-service/src/storage/mod.rs`):** Both `freeze_workspace_readonly` and `create_workspace_bundle` use `collect_workspace_files`, which checks `fs::symlink_metadata`, skips symlinks, verifies `ensure_path_within`, tracks visited canonical directories to prevent NTFS junction cycles, enforces a max depth of 32, caps total bundle bytes at 64 MiB, re-checks `symlink_metadata` right before reading (TOCTOU mitigation), and rejects student-placed `manifest.json` or `audit.jsonl`.
- **Bundle Extraction (`crates/exam-admin/src/bundle.rs`):** Rejects `..`, leading `/`, `\`, `:`, `Component::Prefix`, `Component::RootDir`, `Component::CurDir`, Unix symlink ZIP entries, and archives exceeding 256 MiB uncompressed. Extraction only occurs *after* AEAD decryption, manifest validation, attestation verification, `audit.jsonl` hash-chain verification, and per-file SHA-256 verification all succeed.
- **Installer NTFS / POSIX Permissions (`installer/**`):**
  - Windows (`Install-ExamCli.ps1`, `New-ExamWorkspace.ps1`): Disables NTFS inheritance and restricts `C:\ProgramData\ExamCli` (`state`, `logs`, `bundles`, `config.json`) exclusively to `NT AUTHORITY\SYSTEM` and `BUILTIN\Administrators`. Per-session workspaces grant `Modify` (excluding `TakeOwnership` and `ChangePermissions`) only to the resolved candidate SID, explicitly rejecting `Users`, `Everyone`, and `Authenticated Users`.
  - Linux (`install.sh`, `exam-service.service`) & macOS (`install.sh`, `com.examcli.service.plist`): Sensitive directories (`state`, `bundles`, `results`, `logs`, config) are `0700` / `0600` owned by `root`; `UMask=0077` is set in both `systemd` and `launchd` service definitions.

### 3.3 Cryptography & Asymmetric Key Management
- **Token & Result Signing (Ed25519):** Both `exam-service` and `exam-admin` use `ed25519-dalek` with **`VerifyingKey::verify_strict`** (rejecting malleable signatures and small-order keys). Domain separation prefixes are enforced (`EXAM2.<b64url_payload>` for tokens, `EXAMRESULT1.<json>` for results).
- **Legacy Token HMAC (`EXAM1.*`):** Verified in constant time via `hmac::Mac::verify_slice`.
- **Hybrid Bundle Encryption (v2 X25519 + AES-256-GCM):**
  - Fresh ephemeral X25519 keypair generated via `OsRng` per bundle.
  - Domain-separated KDF: `SHA-256(b"examcli-v2-bundle" || ephemeral_pub_32B || shared_secret_32B)`.
  - Fresh 96-bit (12-byte) AES-GCM nonce generated via `OsRng` per bundle.
  - Mandatory AAD binding: `"{session_id}:{exam_id}:{candidate_id}"`, preventing cross-session or cross-candidate ciphertext substitution.
- **Zero Private Keys on Student Machines:** Verified in `crates/exam-admin/src/crypto.rs` (`init_keys`) that `service-keys.json` contains **only** `token_verifying_key_base64` (Ed25519 public key) and `bundle_public_key_base64` (X25519 public key). Private keys (`signing_private.b64`, `bundle_private.b64`) remain exclusively on the organizer's machine.

### 3.4 Release Build Hardening & Bypass Prevention
- **Zero Dev Bypass Flags in `--release`:** Verified in `crates/exam-service/src/main.rs` that `--no-lockdown`, `--allow-vm`, and `--no-auto-open` are strictly gated behind `#[cfg(debug_assertions)]` and are rejected as unknown arguments in `--release` builds.
- **Forced Production Policy in `--release`:** Verified in `crates/exam-service/src/service.rs` (`ServiceConfig::enforce_release_hardening`) that `#[cfg(not(debug_assertions))]` unconditionally forces `offline_demo_mode = false`, `enforce_lockdown = true`, `enforce_anti_vm = true`, and `clear_clipboard_on_start = true`, and refuses startup if `token_verifying_key_base64` or `bundle_public_key_base64` is missing.
- **Compile-Time Typestate Execution Pipeline:** Verified in `crates/exam-service/src/security/pipeline.rs` (`StartPipeline<S>`) that exam startup must progress sequentially through `Init` → `ConsentVerified` → `EnvironmentVerified` → `TokenVerified` → `WorkspaceProvisioned` → `LockdownActivated` → `CompletedStartPipeline`, computing a running SHA-256 `pipeline_digest` bound to `build_id`, `service_binary_sha256`, and timestamp.
- **Attestation & Audit Chain Verification:** `exam-service` embeds `logs/audit.jsonl` and `SessionAttestation` fields inside every `.exambundle`. `exam-admin verify-bundle` strictly verifies the `audit.jsonl` SHA-256 hash chain, rejects `clock_tampering_detected`, `environment_violation_detected`, `integrity_check_failed`, and `session_invalidated` events, enforces `--expected-build-id` and `--expected-binary-sha256`, and requires `lockdown_enforced == true`, `anti_vm_passed == true`, non-empty `pipeline_digest`, and valid `audit.jsonl` unless `--allow-dev-bundle` is explicitly passed.

### 3.5 Secret Leakage & IPC DoS Protections
- **Token & Key Redaction:** `ExamToken` implements `Display` and `Debug` as `[REDACTED]`. Only `sha256(token)` is stored in `consumed_tokens.json` and `current_session.json`. `audit.jsonl` never records raw tokens or keys. `exam-admin init-keys` prints only file paths, never private key material.
- **IPC Transport Limits:** Both `exam-protocol` and `exam-service` enforce `MAX_MESSAGE_SIZE = 64 KiB` prior to buffer allocation. `exam-service` enforces 15-second per-frame read/write timeouts, a 64-connection concurrency cap, and Windows `reject_remote_clients(true)`.

---

## 4. Honest Threat Model: Managed Lab Machines vs. BYOD (Administrator / Root)

Security guarantees in any local exam runner depend fundamentally on **who holds Administrator/root privileges on the endpoint**. `Exam.Cli` is designed to be transparent about this boundary.

### 4.1 Security Guarantee Matrix

| Control / Threat | Managed Lab Machine (Student = Standard User; Service = SYSTEM/root) | BYOD Personal Laptop (Student = Local Administrator / root) |
| :--- | :--- | :--- |
| **Forge or Modify Exam Tokens** | **Cryptographically Prevented** (Ed25519 private key never leaves organizer). | **Cryptographically Prevented** (Ed25519 private key never leaves organizer). |
| **Forge or Modify Graded Results** | **Cryptographically Prevented** (Ed25519 `EXAMRESULT1.` signature verified). | **Cryptographically Prevented** (Ed25519 `EXAMRESULT1.` signature verified). |
| **Decrypt or Tamper with Sealed `.exambundle`** | **Cryptographically Prevented** (X25519 private key never leaves organizer; AES-GCM + AAD). | **Cryptographically Prevented** for bundles created by the official service; *however*, a root user who has the organizer's public key could craft a fake bundle from scratch if they also bypass binary attestation (see mitigations below). |
| **Disable Firewall / USB / Bluetooth Lockdown** | **OS-Enforced** (Standard users cannot edit Windows Firewall, `HKLM\...\USBSTOR`, `bthserv`, `nft`/`iptables`, or `pfctl`). | **Residual Risk:** A local Admin/root user can manually flush firewall rules or re-enable USB/Bluetooth outside `exam-service`. |
| **Kill or Patch `exam-service` Binary** | **OS-Enforced** (`C:\Program Files\ExamCli` and `ExamCliService` SCM/systemd/launchd ACLs block standard users; unexpected termination invalidates session). | **Residual Risk:** A local Admin/root user can stop the service, attach a debugger, or compile a modified `exam-service` binary that lies about `lockdown_enforced` / `service_binary_sha256` / `audit.jsonl`. |
| **Rollback OS Clock to Extend Exam Timer** | **OS-Enforced + Detected** (Standard users cannot change system time; monotonic `Instant` timer enforces true expiry and logs `ClockTamperingDetected`). | **Partially Mitigated:** Monotonic timer still enforces expiry inside an unmodified service, and `ClockTamperingDetected` is recorded in `audit.jsonl`; however, a root user running a modified binary or hypervisor could manipulate timers. |
| **Replay One-Time Token on Same Machine** | **OS-Enforced** (`consumed_tokens.json` is readable/writable only by SYSTEM/root). | **Residual Risk (Offline Mode):** A local Admin/root user can delete `consumed_tokens.json` in pure offline mode. **Fully Prevented** when using a central exam server that burns tokens server-side. |
| **Run Inside VM / Sandbox / RDP** | **Enforced** (`WindowsEnvironmentProbe` / `LinuxEnvironmentProbe` / `MacOsEnvironmentProbe` block start and continuously monitor mid-exam). | **Residual Risk:** A root user controlling the host hypervisor can spoof SMBIOS/DMI/CPUID strings to evade user-mode VM heuristics. |

### 4.2 Recommended Operational Mitigations for High-Stakes & BYOD Exams
1. **Managed Lab Deployment (Strongest Assurance):** Deploy official `--release` binaries via `Install-ExamCli.ps1` / `install.sh` under a dedicated **non-administrator** candidate OS account so NTFS/POSIX ACLs, SCM/systemd/launchd protections, and firewall/hardware lockdown are fully OS-enforced.
2. **Official Signed Releases + Binary Hash Pinning:** Build production binaries via `.github/workflows/release.yml` with an immutable `EXAM_OFFICIAL_BUILD_ID` and distribute `SHA256SUMS-<os>.txt`. Organizers should verify every submission with:
   ```bash
   exam-admin verify-bundle \
     --bundle submission.exambundle \
     --bundle-key bundle_private.b64 \
     --session-id <UUID> --exam-id <ID> --candidate-id <CAND> \
     --expected-build-id OFFICIAL-v1.0.0-<SHA> \
     --expected-binary-sha256 <OFFICIAL_SERVICE_SHA256>
   ```
   *(Note: Never pass `--allow-dev-bundle` when grading production exams.)*
3. **Central Server Token Burning:** For high-stakes exams or BYOD laptops, pair `Exam.Cli` with a central exam server (`docs/SERVER-CONTRACT.md`) that marks tokens consumed server-side on first redemption and records authoritative start/submission timestamps.
4. **Human / Camera Proctoring for BYOD:** Because no software running solely in user-mode can defeat a determined local `root`/`Administrator` on an unmanaged personal device, BYOD high-stakes exams should combine `Exam.Cli` with in-room or live proctoring.
