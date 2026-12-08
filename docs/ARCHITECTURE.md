# System Architecture — Exam.Cli

This document describes the cross-platform architecture (**Windows, Linux, and macOS**), crate boundaries, session lifecycle state machine, IPC transport abstraction, asymmetric cryptographic flows, and in-app result history architecture of **Exam.Cli**.

---

## 1. High-Level Overview

`Exam.Cli` is a Rust workspace of **five crates** with strict unidirectional dependencies. Security-critical operations (Ed25519 signed token verification, Anti-VM/Sandbox/RDP detection, monotonic timing, OS-level network/USB/Bluetooth lockdown, clipboard clearing, read-only workspace freezing, X25519+AES-256-GCM hybrid `.exambundle` packaging, and signed result verification) run inside a privileged background service (`exam-service`). Candidates interact through a thin, stateless CLI (`exam-cli`), while organizers manage asymmetric keys, language-agnostic exam definitions, candidate-bound tokens, bundle decryption/verification, and signed result publishing through `exam-admin`.

```mermaid
flowchart LR
    subgraph OrganizerSpace["Organizer Workstation (Private Keys Held Here Only)"]
        ADMIN["exam-admin\n(Ed25519 Sign Tokens/Results,\nX25519 Decrypt .exambundle,\nExport CSV/JSON/HTML)"]
    end

    subgraph CandidateSpace["Candidate Session (Standard User)"]
        CLI["exam-cli\n(Thin Stateless CLI:\nexams, start, check, submit, result)"]
        WS["Session Workspace\n(Win: C:\\ExamWorkspace\\...\nLinux: /var/lib/exam-cli/workspaces/...\nmacOS: /Users/Shared/ExamWorkspace/...)"]
    end

    subgraph PrivilegedSpace["Privileged Daemon / Service (Public Keys Only)"]
        SVC["exam-service\n(Win SCM / Linux systemd / macOS launchd)"]
        IPC["IPC Server\n(Win Named Pipe / Unix Domain Socket)"]
        PROBE["Cross-Platform Anti-VM /\nSandbox / RDP Probe"]
        LOCK["Cross-Platform Lockdown\n(Firewall/nft/pfctl, USB, BT)"]
        TIMER["Monotonic Timer (Instant)\n&amp; Clock-Drift Watchdog"]
        CRYPTO["Ed25519 Verifier &amp;\nX25519+AES-256-GCM Bundler"]
        STATE["Protected Data Store\n(state, logs, bundles, results,\nresult_history.json)"]
    end

    ADMIN -.->|"EXAM2.&lt;payload&gt;.&lt;ed25519_sig&gt;\n&amp; .examresult"| CLI
    CLI <-->|"4-byte BE Length-Prefixed JSON\n(exam-protocol)"| IPC
    IPC <--> SVC
    SVC --> PROBE
    SVC --> LOCK
    SVC --> TIMER
    SVC --> CRYPTO
    SVC <--> STATE
    SVC -->|"Provision, Check, Freeze RO\n&amp; Write receipt_*.txt"| WS
    STATE -.->|".exambundle (v2 X25519)"| ADMIN
```

---

## 2. Workspace Crates & Component Boundaries

### Dependency Graph

```mermaid
graph TD
    CLI["exam-cli\n(Candidate CLI)"]
    SVC["exam-service\n(Privileged Daemon/Service)"]
    ADMIN["exam-admin\n(Organizer Console)"]
    PROTO["exam-protocol\n(IPC Contract Library)"]
    DOMAIN["exam-domain\n(Pure Core Domain Library)"]

    CLI --> PROTO
    SVC --> PROTO
    SVC --> DOMAIN
    ADMIN --> DOMAIN
```

Key isolation invariants:
- **`exam-cli` never depends on `exam-domain` or `exam-service`.** No cryptographic keys, state formats, or enforcement internals exist in the candidate CLI binary.
- **`exam-domain` has zero OS or network dependencies**, enabling deterministic testing of state transitions, monotonic elapsed-time math, receipt formatting, and token/result schemas.
- **`exam-admin` shares `exam-domain`** to guarantee byte-for-byte compatibility on `SignedTokenPayload`, `SignedResultEnvelope`, `ExamLanguage`, and `.exambundle` manifests.

### Crate Responsibilities

| Crate | Path | Responsibility |
| :--- | :--- | :--- |
| **`exam-domain`** | `crates/exam-domain` | Pure core domain: `SessionState`, `ExamLanguage`, `ScheduledExam` & `ExamAvailability`, `ExamDependency`, `SignedTokenPayload`, `ExamConfig`, `ExamSession` (with monotonic `remaining_seconds_from_elapsed` / `is_expired_by_elapsed` and `receipt_code`), `format_receipt_code`, `ExamResultRecord` / `SignedResultEnvelope`, `AuditEventKind` (`ClockTamperingDetected`, `ClipboardCleared`, `ResultRecorded`, etc.), `EnvironmentViolation`, and `DomainError`. |
| **`exam-protocol`** | `crates/exam-protocol` | Versioned IPC contract (`CURRENT_PROTOCOL_VERSION = 1.0`), cross-platform `default_ipc_endpoint()` (Windows Named Pipe vs Unix Domain Socket), 4-byte BE length-prefixed JSON framing (`<= 64 KiB`), requests (`ListExams`, `Start`, `Status`, `Info`, `Check`, `Recover`, `Submit`, `GetResults`, `Ping`), responses (`Exams`, `Started`, `Status`, `Info`, `CheckResult`, `Recovered`, `Submitted`, `Results`, `Pong`, `Error`), DTOs (`WorkspaceCheckDto`, `ExamResultDto`, `SessionSnapshot`, `ExamPublicInfo`), and `ProtocolErrorCode`. |
| **`exam-service`** | `crates/exam-service` | Cross-platform background service (Windows SCM, Linux `systemd`, macOS `launchd`, plus `--console`), unified IPC server (`named_pipe.rs` / `unix_socket.rs`), compile-time typestate `StartPipeline`, pre-start server clock sync + monotonic timer watchdog, `Ed25519` (`EXAM2.*` & `EXAMRESULT1`) + `X25519` hybrid v2 `.exambundle` encryption, `EnvironmentProbe` (VM/Sandbox/RDP/Remote Tools + Local LLM process/port probe), `GpuAnomalyTracker` (baseline + 10m warn / 20m terminate), `LockdownProvider`, continuous clipboard guard (`block_clipboard_during_exam`), offline `Request::Check`, receipt file generation, `audit.jsonl` bundling + build attestation, and persistent `state/result_history.json`. |
| **`exam-cli`** | `crates/exam-cli` | Stateless candidate CLI (`exams`, `start`, `watch`, `status`, `info`, `check`, `recover`, `submit`, `result`, `update`, `ping`) supporting `--pipe`/`--socket`, `--watch`, and `--json`. Enforces pre-start lockdown consent (`I AGREE` / `--accept-lockdown`), renders live ticking countdowns & `RCPT-XXXXXXXX` receipts, exports results (`table`/`json`/`csv`/`html`), and includes a SHA-256 verified self-updater (`update`). |
| **`exam-admin`** | `crates/exam-admin` | Organizer console (`init-keys`, `create-exam`, `issue-token`, `list-tokens`, `verify-bundle`, `publish-result`, `export-results`). Holds Ed25519 & X25519 private keys, issues `EXAM2.*` tokens (optionally pinned via `--required-build-id`), strictly verifies/decrypts v2/v1 `.exambundle` files (including `--sha256sums`, `--expected-build-id`, `audit.jsonl` hash-chain, and rejecting `UNOFFICIAL-DEV-BUILD`/`debug` by default), signs `.examresult` envelopes, and exports aggregate reports (`csv`/`json`/`html`). |

---

## 3. Cross-Platform Architecture Matrix

| Subsystem | Windows 11 / 10 | Linux | macOS |
| :--- | :--- | :--- | :--- |
| **Service Manager** | Windows SCM (`ExamCliService`, `LocalSystem`) | `systemd` (`exam-service.service`, hardened unit) | `launchd` (`com.examcli.service.plist`, LaunchDaemon) |
| **IPC Endpoint** | Named Pipe `\\.\pipe\ExamCliService` | Unix Socket `/run/exam-cli/service.sock` (`0660`) | Unix Socket `/var/run/exam-cli/service.sock` (`0660`) |
| **Config File** | `C:\ProgramData\ExamCli\config.json` | `/etc/exam-cli/config.json` (`0600`) | `/Library/Application Support/ExamCli/config.json` (`0600`) |
| **Protected Data** | `C:\ProgramData\ExamCli\{state,logs,bundles,results}` | `/var/lib/exam-cli/{state,bundles,results}` & `/var/log/exam-cli` (`0700`) | `/Library/Application Support/ExamCli/{state,bundles,results}` & `/var/log/exam-cli` (`0700`) |
| **Workspace Root** | `C:\ExamWorkspace` | `/var/lib/exam-cli/workspaces` (`0711` traverse-only) | `/Users/Shared/ExamWorkspace` (`0711`) |
| **Lockdown Provider** | Windows Firewall (`ExamCliLockdown`), `USBSTOR`, `bthserv` | `nftables`/`iptables` (`examcli_lockdown`), `rfkill`, USB `authorized_default=0` | `pfctl` anchor `com.examcli.lockdown`, Bluetooth (`blueutil`/`ControllerPowerState`), USB |
| **Anti-VM / RDP Probe** | BIOS Registry, `WDAGUtilityAccount`, `RDP-`/`SM_REMOTESESSION`, process scan | `/sys/class/dmi/id/*`, `systemd-detect-virt`, `SSH_CONNECTION`, `ps -eo comm` | `sysctl`/`ioreg` (`VMM`), `screensharingd`/`ARDAgent`, `ps -eo comm` |
| **Clipboard Clear** | `Set-Clipboard` / empty clip | `wl-copy` / `xclip` / `xsel` | `pbcopy < /dev/null` |
| **Installer Package** | `installer/*.ps1` | `installer/linux/{install.sh,uninstall.sh,exam-service.service}` | `installer/macos/{install.sh,uninstall.sh,com.examcli.service.plist}` |

---

## 4. Session Lifecycle State Machine

```mermaid
stateDiagram-v2
    [*] --> Pending: EXAM2/EXAM1 token verified &amp; burned, Anti-VM passed

    Pending --> Running: Workspace &amp; deps provisioned, Clipboard cleared, Lockdown enabled, Monotonic timer started
    Pending --> Invalidated: Provisioning / Lockdown failure or security violation
    Pending --> Interrupted: Unexpected service/OS shutdown

    Running --> Submitted: Candidate submits early (exam-cli submit)
    Running --> Expired: Monotonic timer reaches duration_secs
    Running --> Interrupted: Unexpected service/OS crash or End Task / SIGKILL
    Running --> Invalidated: Mid-exam VM/RDP/Remote tool or tampering detected

    Interrupted --> Running: allow_recovery == true &amp; within window (recover)
    Interrupted --> Expired: Deadline passed during outage
    Interrupted --> Invalidated: allow_recovery == false (default) or tampering

    Submitted --> Finalized: Read-Only freeze, v2 .exambundle encrypted, Receipt written, Lockdown disabled
    Expired --> Finalized: Read-Only freeze, v2 .exambundle encrypted, Receipt written, Lockdown disabled

    Finalized --> [*]
    Invalidated --> [*]
```

---

## 5. End-to-End Execution, Offline Check & Result History Flows

### 5.1 Exam Start, Monotonic Timing & Submission
1. **Discovery (`exam-cli exams`):** Lists upcoming, active, and ended exams with language and source file info.
2. **Pre-Start Consent (`exam-cli start`):** Displays lockdown/anti-cheat warning and requires `I AGREE` (or `--accept-lockdown`) before sending `Request::Start`.
3. **Compile-Time Typestate Start Pipeline (`exam-service`):**
   - `StartPipeline<Init>` -> `ConsentVerified` -> `EnvironmentVerified` (Anti-VM/Sandbox/RDP + Local LLM processes & ports `11434`/`1234`) -> `TokenVerified` (pre-start server time sync + `EXAM2`/`EXAM1` verification + `--required-build-id` check + token burn) -> `WorkspaceProvisioned` -> `LockdownActivated` -> `ClipboardCleared` -> `CompletedStartPipeline`.
   - Each stage updates a running `pipeline_digest` bound to `EXAM_OFFICIAL_BUILD_ID` and runtime `service_binary_sha256`.
   - Active background monitoring runs continuously: monotonic timer (`std::time::Instant`), continuous clipboard guard (`block_clipboard_during_exam`), periodic Anti-VM/RDP/Local-LLM checks, and `GpuAnomalyTracker` (baseline + sustained >= 70% GPU & VRAM spike: warning at 10m, termination at 20m, resetting on normal samples).
4. **Offline Pre-Submission Check (`exam-cli check`):** Sends `Request::Check` to verify all `packaging_order` files exist, are non-empty, computes their `SHA-256` hashes, and runs offline syntax verification (e.g., `python -m py_compile` for Python) while network lockdown remains active.
5. **Freeze, Hybrid v2 Encryption, Attestation, Receipt & Unlock:**
   - On `submit` or monotonic timer expiry, recursively freezes workspace files to **Read-Only** (`WorkspaceLockedReadOnly`, rejecting symlinks/junctions via `symlink_metadata()`).
   - Packs files in `packaging_order` + `audit.jsonl` + `manifest.json` (including `build_id`, `build_profile`, `service_binary_sha256`, `pipeline_digest`, `lockdown_enforced`, `anti_vm_passed`, `clock_tampering_detected`, `environment_violations_detected`) into a ZIP and encrypts with **X25519 + AES-256-GCM (v2)** using the organizer's public key and `AAD = "{session_id}:{exam_id}:{candidate_id}"`.
   - Computes `receipt_code = RCPT-XXXXXXXX` from `bundle_hash`, writes `<workspace_root>/receipt_<exam_id>.txt`, disables lockdown cleanly, and returns `bundle_path` + `receipt_code`.
   - Organizers verify with `exam-admin verify-bundle --sha256sums SHA256SUMS-<os>.txt --expected-build-id <OFFICIAL-BUILD-ID>`, which validates the X25519/AES-GCM AAD, manifest hashes, `audit.jsonl` hash-chain, and rejects `UNOFFICIAL-DEV-BUILD` / `debug` builds by default.

### 5.2 In-App Signed Results & Persistent Local History
1. Organizer signs exam results using Ed25519 (`exam-admin publish-result`) into `.examresult` files (`SignedResultEnvelope` signed over `"EXAMRESULT1." || canonical_result_json`).
2. Student runs `exam-cli result [--exam <ID>] [--receipt <CODE>] [--import <FILE>] [--format table|json|csv|html] [--out <FILE>]`.
3. `exam-service` loads `data_dir/results/*.examresult` and any `--import` file, verifies each Ed25519 signature against `token_verifying_key_base64`, assigns `viewed_at` to new results (`[NEW]`, `from_history: false`), persists them permanently into `state/result_history.json` (`AuditEventKind::ResultRecorded`), and returns cached results (`[HISTORY]`, `from_history: true`) on all future queries.
