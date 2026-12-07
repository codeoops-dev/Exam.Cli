# Security Architecture & Threat Model — Exam.Cli

This document details the threat model, asymmetric cryptographic guarantees, cross-platform hardware/network lockdown, Anti-VM/Sandbox/RDP enforcement, anti-clock-tampering protections, and operational hardening guidelines for **Exam.Cli** across **Windows, Linux, and macOS**.

---

## 1. Threat Model

### Environment & Assumptions
- **Target Hosts:** Physical Windows 11/10, Linux, or macOS lab workstations.
- **Candidate Privilege Level:** Standard (non-administrator / non-root) OS user account.
- **Trusted Computing Base (TCB):** OS kernel & filesystem ACLs, privileged service (`LocalSystem` on Windows, `root` `systemd`/`launchd` daemon on Linux/macOS), `exam-service`, and the organizer's offline key custody (`exam-admin`).
- **Zero-Private-Key Endpoint Assumption:** Even if a student machine's disk or service config is inspected, it contains **only public keys** (`Ed25519` verifying key and `X25519` public key) — never private signing or decryption keys.

### Threats Addressed

| Threat ID | Threat Scenario | Primary Mitigation |
| :--- | :--- | :--- |
| **T1** | Candidate extracts keys from a lab PC to forge exam tokens, forge exam results, or decrypt another student's `.exambundle`. | Asymmetric crypto: `Ed25519` (`EXAM2.*` & `EXAMRESULT1`) and `X25519 + AES-256-GCM` v2 hybrid encryption. Student machines hold **public keys only**. |
| **T2** | Candidate rolls back the OS system clock to gain extra exam time. | Authoritative monotonic timer (`std::time::Instant`) computes remaining time and expiration independently of wall-clock time; drift > 30s logs `ClockTamperingDetected`. |
| **T3** | Candidate pre-copies cheat code into the clipboard before starting the exam. | `clear_clipboard()` executes automatically on `Start` and logs `AuditEventKind::ClipboardCleared`. |
| **T4** | Candidate searches the web, uses AI tools, attaches USB drives, or pairs Bluetooth devices during the exam. | Cross-platform Full Lockdown: OS firewall block (`ExamCliLockdown` / `nftables` / `pfctl`), USB storage block, and Bluetooth disable with snapshot rollback. |
| **T5** | Candidate runs the exam inside a VM, Windows Sandbox, VPS, or shares screen via RDP/SSH/AnyDesk/TeamViewer/RustDesk/VNC/Parsec/Chrome Remote Desktop. | Cross-platform `EnvironmentProbe` blocks start (`EnvironmentBlocked`) and monitors active sessions; mid-exam remote-tool detection triggers immediate `Invalidated`. |
| **T6** | Candidate closes `exam-cli` or force-kills (`End Task` / `SIGKILL`) `exam-service` to reset the exam. | Closing CLI has zero effect. Unclean service termination on non-recoverable sessions (`allow_recovery = false`) immediately transitions the session to `Invalidated` and burns the token hash permanently. |
| **T7** | Candidate modifies files after time expires, tampers with `.exambundle`, or submits another candidate's bundle. | Recursive `Read-Only` workspace freeze at expiry/submit, deterministic `packaging_order` + `SHA-256` `manifest.json`, AES-256-GCM bound to `AAD = "{session_id}:{exam_id}:{candidate_id}"`, and strict `exam-admin verify-bundle` checks. |

---

## 2. Asymmetric Cryptography (Zero Private Keys on Endpoints)

### 2.1 Ed25519 Signed One-Time Tokens (`EXAM2`)
- **Format:**
  `EXAM2.<base64url_no_pad(SignedTokenPayload JSON)>.<base64url_no_pad(ed25519_sig_64B)>`
- **Signing & Verification:** Signed over `"EXAM2." + payload_b64` by `exam-admin` using the organizer's 32-byte Ed25519 private key. Verified by `exam-service` using only `token_verifying_key_base64` (32-byte Ed25519 public key).
- **Replay & Leakage Protection:** `ExamToken` redacts secrets as `[REDACTED]` in `Display`/`Debug`; only `SHA-256(token)` is burned into `state/consumed_tokens.json`. *(Legacy `EXAM1.*` HMAC-SHA256 remains supported for backward compatibility / offline demo mode.)*

### 2.2 X25519 + AES-256-GCM Hybrid `.exambundle` Encryption (Version 2)
When `bundle_public_key_base64` (organizer's 32-byte X25519 public key) is configured, `exam-service` encrypts final bundles with per-submission ephemeral forward secrecy:
1. Generates a fresh random 32-byte ephemeral X25519 keypair (`ephemeral_secret`, `ephemeral_pub`).
2. Computes `shared_secret = X25519(ephemeral_secret, organizer_pub)`.
3. Derives the 256-bit symmetric key:
   `aes_key = SHA-256(b"examcli-v2-bundle" || ephemeral_pub_32B || shared_secret_32B)`
4. Encrypts the ordered ZIP archive using **AES-256-GCM** with a random 12-byte nonce and `AAD = "{session_id}:{exam_id}:{candidate_id}"`.
5. Writes exact binary format:
   `[version: 2u8 (1B)][ephemeral_pub: 32B][nonce: 12B][ciphertext + 16B GCM tag]`
6. Even `exam-service` itself cannot decrypt a `.exambundle` after encryption completes; only `exam-admin verify-bundle` with the organizer's X25519 private key can decrypt and verify `manifest.json` SHA-256 hashes and `packaging_order`. *(Version 1 symmetric AES-256-GCM remains supported as fallback.)*

### 2.3 Ed25519 Signed Exam Results (`EXAMRESULT1`)
- `exam-admin publish-result` signs `b"EXAMRESULT1." || serde_json::to_vec(&result)` using the organizer's Ed25519 private key into a `SignedResultEnvelope` (`.examresult`).
- `exam-service` verifies the signature against `token_verifying_key_base64` before accepting or persisting any result into `state/result_history.json`, preventing students from forging scores or altering feedback locally.

---

## 3. Anti-Clock-Tampering, Clipboard Clear & Delivery Receipts

- **Monotonic Timer (`std::time::Instant`):** On `Start`, `SessionCoordinator` records `started_instant` alongside `started_utc`. Remaining seconds and expiration are computed exclusively from `started_instant.elapsed().as_secs()`, making OS clock rollbacks completely ineffective. On every monitor tick, wall-clock vs monotonic drift exceeding **30 seconds** records `AuditEventKind::ClockTamperingDetected` in the hash-chained `audit.jsonl`.
- **Clipboard Clear on Start:** Immediately upon session start, `exam-service` clears the OS clipboard (Windows `Set-Clipboard`, Linux `wl-copy`/`xclip`/`xsel`, macOS `pbcopy < /dev/null`) and logs `AuditEventKind::ClipboardCleared`.
- **Tamper-Evident Delivery Receipt (`RCPT-XXXXXXXX`):** Computed deterministically from the encrypted bundle's `SHA-256` hash (`format_receipt_code`), saved to `<workspace_root>/receipt_<exam_id>.txt`, and displayed in `exam-cli submit` and `exam-cli status` so candidates have verifiable proof of submission.

---

## 4. Cross-Platform Full Lockdown (`LockdownProvider`)

Before enabling lockdown, `exam-service` requires explicit candidate consent (`I AGREE` / `--accept-lockdown`) and writes a pre-lockdown snapshot to `state/lockdown_snapshot.json`:

| Platform | Network Block | USB Mass Storage Block | Bluetooth Block | Uninstall Failsafe |
| :--- | :--- | :--- | :--- | :--- |
| **Windows** | Windows Firewall inbound/outbound block in group `ExamCliLockdown` | `HKLM\...\Services\USBSTOR` `Start=4` | `sc stop bthserv` & `start= disabled` | `Uninstall-ExamCli.ps1` removes `ExamCliLockdown` rules & restores `USBSTOR`/`bthserv` (`Start=3`) |
| **Linux** | `nftables` / `iptables` table/chain `examcli_lockdown` | Sysfs USB `authorized_default=0` | `rfkill block bluetooth` | `installer/linux/uninstall.sh` flushes `examcli_lockdown`, runs `rfkill unblock bluetooth`, restores `authorized_default=1` |
| **macOS** | `pfctl` anchor `com.examcli.lockdown` | USB storage restriction | `blueutil` / `ControllerPowerState=0` | `installer/macos/uninstall.sh` runs `pfctl -a com.examcli.lockdown -F all` & restores Bluetooth |

Lockdown is cleanly rolled back automatically on `Submitted`, `Expired`, or `Invalidated`.

---

## 5. Cross-Platform Anti-VM, Anti-Sandbox & Anti-RDP (`EnvironmentProbe`)

Checked **before exam start** (`EnvironmentBlocked`) and **periodically during active exams** (immediate `Invalidated` + `EnvironmentViolationDetected`):

- **Windows:** BIOS/Board Registry (`VMware`, `VirtualBox`/`VBOX`, `Hyper-V`/`Virtual Machine`, `QEMU`, `KVM`, `Parallels`, `Xen`, `Bochs`), Windows Sandbox (`WDAGUtilityAccount`), RDP/ICA (`SESSIONNAME`, `SM_REMOTESESSION`), and remote tools (`AnyDesk`, `TeamViewer`, `RustDesk`, `Parsec`, `remoting_host`, `tvnserver`/`winvnc`, `Ammyy`, `Splashtop`).
- **Linux:** DMI vendor/product files (`/sys/class/dmi/id/*`), `systemd-detect-virt`, remote shell (`SSH_CONNECTION`), and `ps -eo comm` remote-access process scan.
- **macOS:** `sysctl` / `ioreg` hypervisor (`VMM`) checks, Apple Screen Sharing / Remote Desktop (`screensharingd`, `ARDAgent`), and `ps -eo comm` remote-access process scan.

*(Developer testing supports `--no-lockdown` and `--allow-vm` in `exam-service --console`.)*

---

## 6. Filesystem Isolation, IPC Security & Audit Chain

- **Windows NTFS ACLs:** Inheritance disabled on `C:\ProgramData\ExamCli\{state,logs,bundles,results,config.json}` and base `C:\ExamWorkspace` (`SYSTEM` + `Administrators` FullControl only; zero access for `Users`/`Everyone`/`Authenticated Users`). Per-session workspace grants active candidate `Modify` only, then freezes `Read-Only` on submit/expiry. Auditable via `installer/Test-ExamCliAcl.ps1`.
- **Linux & macOS POSIX Permissions:** Config (`0600`), state/bundles/results/logs (`0700` owned by `root`), workspaces root (`0711` traverse-only so candidates cannot list other sessions), IPC socket (`0660`), and `systemd` hardening (`UMask=0077`, `PrivateTmp`, `ProtectKernelLogs`, `RestrictRealtime`, `LockPersonality`, `MemoryDenyWriteExecute`).
- **IPC Framing:** 4-byte BE length-prefixed JSON capped at **64 KiB** (`MAX_MESSAGE_SIZE`); Windows Named Pipe rejects remote clients (`PIPE_REJECT_REMOTE_CLIENTS`).
- **Hash-Chained Audit Log:** Every security and lifecycle event is appended to `logs/audit.jsonl` with `entry_hash = SHA-256(prev_hash || canonical_json)` and verifiable via `AuditLog::verify_chain`.

---

## 7. Operational Hardening Recommendations

1. **Non-Privileged Candidate Accounts (Mandatory):** Candidates must never have local Administrator (`sudo` / `Administrators`) privileges.
2. **Application Allowlisting:** Use AppLocker / WDAC (Windows), `fapolicyd` (Linux), or MDM restrictions (macOS) to allow only approved compilers/IDEs and `exam-cli`.
3. **Firmware & Disk Encryption:** Enable BIOS/UEFI passwords, Secure Boot, disable USB boot, and enable BitLocker / LUKS / FileVault.
4. **Key Separation:** Keep `ed25519_signing_key.b64` and `x25519_private_key.b64` strictly offline on the organizer machine; deploy only public keys to lab workstations.
