<p align="center">
  <img src="assets/logo.svg" alt="Exam.Cli Logo" width="600" />
</p>

<p align="center">
  <strong>Secure, cross-platform offline practical exam runner in Rust.</strong><br />
  Process-isolated background service · Asymmetric Ed25519 + X25519 cryptography · Hardware &amp; network lockdown · Anti-VM/RDP enforcement · Verifiable receipts &amp; signed results.
</p>

<p align="center">
  <a href="https://github.com/codeoops-dev/Exam.Cli/actions/workflows/ci.yml"><img src="https://github.com/codeoops-dev/Exam.Cli/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <img src="https://img.shields.io/badge/Rust-2021-orange?logo=rust" alt="Rust" />
  <img src="https://img.shields.io/badge/Platforms-Windows%20%7C%20Linux%20%7C%20macOS-blue" alt="Platforms" />
  <img src="https://img.shields.io/badge/Crypto-Ed25519%20%2B%20X25519-10b981" alt="Crypto" />
  <img src="https://img.shields.io/badge/License-MIT-6366f1" alt="License" />
</p>

---

## Why Exam.Cli?

Running practical programming exams on real developer workstations is notoriously hard: students need their local compilers and editors, yet closing a terminal shouldn't stop the exam timer, rolling back the OS clock shouldn't buy extra time, and inspecting a lab PC must never leak private signing or decryption keys.

**Exam.Cli** solves this with a strict privilege-separated architecture across **Windows 11/10, Linux, and macOS**:

- A privileged background daemon (`exam-service`) owns the authoritative monotonic timer, OS firewall/USB/Bluetooth lockdown, Anti-VM/Sandbox/RDP checks, workspace ACLs, and bundle encryption — holding **public keys only**.
- A thin, stateless CLI (`exam-cli`) gives students a fast, distraction-free workflow with a live ticking countdown (`--watch`), offline pre-submission checks (`check`), delivery receipts (`RCPT-XXXXXXXX`), and persistent signed results (`result`).
- An offline organizer console (`exam-admin`) keeps all **private keys** off student machines, issues candidate-bound signed tokens, strictly verifies and decrypts `.exambundle` submissions, and publishes signed `.examresult` reports.

---

## Visual Preview

### Candidate Experience (`exam-cli`)
<p align="center">
  <img src="assets/preview-cli.svg" alt="Exam.Cli Candidate Terminal Preview" width="860" />
</p>

### Organizer Verification &amp; Student Result Reports (`exam-admin` &amp; `exam-cli result`)
<p align="center">
  <img src="assets/preview-results.svg" alt="Organizer Verification and Student Result Report Preview" width="880" />
</p>

---

## Key Features

- **Language-Agnostic Practical Exams:** Built-in templates and workflows for **Python** (`solution.py`), **C#** (`Exam.cs`), **C++** (`main.cpp`), **Java**, **JavaScript/TypeScript**, **Rust**, **Go**, or custom languages — complete with Markdown prompt files (`QUESTIONS.md`) and pre-installed dependency/library bundles.
- **Zero-Private-Key Asymmetric Cryptography:**
  - **Ed25519 Signed Tokens (`EXAM2.*`):** One-time tokens bound to candidate, exam, language, files, and schedule window. Student machines only hold the public verifying key.
  - **X25519 + AES-256-GCM Hybrid v2 `.exambundle`:** Ephemeral per-submission encryption using only the organizer's X25519 public key and `AAD = "{session_id}:{exam_id}:{candidate_id}"`. Only the organizer's offline private key can decrypt submissions.
- **Full Hardware &amp; Network Lockdown:** Blocks inbound/outbound network traffic (Windows Firewall `ExamCliLockdown`, Linux `nftables`/`iptables`, macOS `pfctl`), USB mass storage, and Bluetooth for the exam duration — with automatic snapshot rollback on completion or uninstall.
- **Anti-VM, Anti-Sandbox &amp; Anti-RDP/Remote-Tool Protection:** Blocks VMware, VirtualBox, Hyper-V, QEMU/KVM, Parallels, Xen, Bochs, Windows Sandbox (`WDAGUtilityAccount`), RDP/SSH/Screen Sharing, and remote control tools (AnyDesk, TeamViewer, RustDesk, Parsec, Chrome Remote Desktop, VNC, Ammyy, Splashtop) both pre-start and mid-exam.
- **Continuous Clipboard Guard (v0.2.0):** Editor-agnostic clipboard protection (`block_clipboard_during_exam`) clears the OS clipboard on exam start and continuously neutralizes external copy-paste throughout the session — works seamlessly with any IDE or editor (VS Code, Visual Studio, PyCharm, Vim, etc.).
- **Local LLM &amp; AI Assistant Detection (v0.2.0):** Blocks local inference servers and AI-assisted editors both pre-start and mid-exam — detecting `ollama`, `llama-server`, `lmstudio`, `jan`, `gpt4all`, `koboldcpp`, `vllm`, `localai`, `cursor`, and `windsurf`, plus localhost ports `11434` and `1234`.
- **Fair Sustained GPU + VRAM Anomaly Monitor (v0.2.0):** Tracks GPU utilization and VRAM baseline via `GpuAnomalyTracker` (`gpu_sustained_limit_secs = 1200` / 20 minutes of continuous GPU &gt;= 70% **and** VRAM spike). Resets immediately on normal samples so brief OS/UI/IDE spikes never cause false positives; logs a warning at 10 minutes and terminates/invalidates at 20 minutes.
- **Strict Official GitHub Build Enforcement (v0.2.0):** Organizers can pin tokens to an official CI build (`exam-admin issue-token --required-build-id <OFFICIAL-BUILD-ID>`) and verify submissions directly against GitHub Release checksums (`exam-admin verify-bundle --sha256sums SHA256SUMS-windows.txt --expected-build-id <OFFICIAL-BUILD-ID>`). `UNOFFICIAL-DEV-BUILD` and `debug` binaries are rejected by default unless `--allow-dev-bundle` is explicitly passed.
- **Monotonic Countdown &amp; Pre-Start Server Time Sync:** Validates exam schedule windows against an authoritative server clock (`GET /api/v1/time` or HTTP `Date`) before lockdown begins, then counts down offline using `std::time::Instant` so OS clock rollbacks cannot extend exam time (drifts > 30s log `ClockTamperingDetected`).
- **Accidental Terminal Close Recovery:** Closing `exam-cli` never stops or interrupts the exam. Reopen any terminal and run `exam-cli watch` or `exam-cli recover --watch` to reattach to the live countdown. Force-killing (`End Task` / `SIGKILL`) `exam-service` immediately invalidates non-recoverable exams and burns the token permanently.
- **Compile-Time Typestate Pipeline &amp; Build Attestation:** Release binaries strip all dev bypass flags (`--no-lockdown`, `--allow-vm`, demo mode), enforce a compile-time sequential `StartPipeline`, embed `EXAM_OFFICIAL_BUILD_ID` + self-binary `SHA-256`, and bundle a hash-chained `audit.jsonl` inside every `.exambundle` for strict `exam-admin verify-bundle` attestation.
- **Offline Pre-Submission Check &amp; Clipboard Clear:** Automatically clears the clipboard on exam start and lets candidates run `exam-cli check` offline (verifying required files, SHA-256 hashes, and syntax via `python -m py_compile`) before submitting.
- **Persistent In-App Results (`table` / `json` / `csv` / `html`):** Organizers publish Ed25519-signed `.examresult` files (`exam-admin publish-result` / `export-results`); students view and export them anytime via `exam-cli result`, automatically cached in `state/result_history.json`.
- **Built-In Self-Updater (`exam-cli update`):** Checks GitHub Releases, refuses to run while an exam is active, verifies `SHA256SUMS-<os>.txt` strictly before replacing the binary.

---

## Installation

### Docker / GitHub Container Registry (`ghcr.io`)

```bash
# Pull the official organizer & runner container image
docker pull ghcr.io/codeoops-dev/exam-cli:latest

# Run exam-admin commands directly in Docker
docker run --rm -v "$PWD:/work" -w /work ghcr.io/codeoops-dev/exam-cli:latest --help
```

### From Source (All Platforms)

```bash
RUSTFLAGS="-D warnings" cargo test --workspace
cargo build --release --workspace
```

### Windows 11 / 10 (PowerShell as Administrator)

```powershell
# Preview changes (dry-run)
.\installer\Install-ExamCli.ps1 -BinSourceDir .\target\release -WhatIf

# Install ExamCliService (SCM), binaries, C:\ExamWorkspace, and hardened NTFS ACLs
.\installer\Install-ExamCli.ps1 `
    -BinSourceDir .\target\release `
    -WorkspaceRoot "C:\ExamWorkspace"

# Audit NTFS permissions
.\installer\Test-ExamCliAcl.ps1 -DataDir "C:\ProgramData\ExamCli" -WorkspaceRoot "C:\ExamWorkspace"

# Safe uninstall (also cleans up any leftover Firewall/USB/Bluetooth lockdown rules)
.\installer\Uninstall-ExamCli.ps1
```

### Linux (`systemd`)

```bash
sudo ./installer/linux/install.sh --bin-dir ./target/release

# Uninstall (flushes examcli_lockdown nftables/iptables, unblocks Bluetooth, restores USB)
sudo ./installer/linux/uninstall.sh
```

### macOS (`launchd`)

```bash
sudo ./installer/macos/install.sh --bin-dir ./target/release

# Uninstall (flushes com.examcli.lockdown pfctl anchor & restores Bluetooth)
sudo ./installer/macos/uninstall.sh
```

---

## Student Guide (`exam-cli`)

`exam-cli` communicates with `exam-service` over the platform's default IPC endpoint (`\\.\pipe\ExamCliService` on Windows, `/run/exam-cli/service.sock` on Linux, `/var/run/exam-cli/service.sock` on macOS). Override with `--pipe` / `--socket` or output machine-readable JSON with `--json`.

```bash
# 1. Check service health & view scheduled/active exams
exam-cli ping
exam-cli exams

# 2. Start an exam with a live ticking countdown (prompts for 'I AGREE' lockdown consent)
exam-cli start --token "EXAM2.<payload>.<signature>" --candidate student-01 --watch

# 3. Closed the terminal by accident? Reattach to the countdown anytime:
exam-cli watch
exam-cli status
exam-cli info
exam-cli recover --watch

# 4. Run offline file & syntax verification before submitting
exam-cli check

# 5. Submit early (freezes workspace Read-Only, encrypts .exambundle, unlocks network, prints RCPT-XXXXXXXX)
exam-cli submit

# 6. View & export Ed25519-signed exam results (automatically cached in local history)
exam-cli result --import ./student-01_PY-202.examresult
exam-cli result --exam PY-202 --format html --out ./my-result.html

# 7. Check for or install signed CLI updates (blocked during active exams)
exam-cli update --check
exam-cli update
```

---

## Organizer Guide (`exam-admin`)

Run `exam-admin` exclusively on a trusted organizer workstation so private keys never leave your control.

```bash
# 1. Generate Ed25519 signing keypair + X25519 bundle keypair
#    Deploy ONLY the public keys into lab workstation config.json files.
exam-admin init-keys --out ./keys

# 2. Create a language-agnostic exam definition (e.g., Python)
exam-admin create-exam \
  --id PY-202 \
  --title "Python Data Structures" \
  --language python \
  --duration 1800 \
  --source-file solution.py \
  --prompt-file QUESTIONS.md \
  --deps-dir ./starter-libs \
  --out ./py202-exam.json

# 3. Issue a candidate-bound Ed25519 one-time token pinned to an official CI build
exam-admin issue-token \
  --exam ./py202-exam.json \
  --signing-key ./keys/ed25519_signing_key.b64 \
  --candidate-id student-01 \
  --candidate-name "Ada Lovelace" \
  --required-build-id "OFFICIAL-v0.2.0-<sha>" \
  --valid-hours 4 \
  --registry ./registry.json

exam-admin list-tokens --registry ./registry.json

# 4. Strictly decrypt & attest a student's .exambundle against official SHA256SUMS
exam-admin verify-bundle \
  --bundle ./submissions/student-01_PY-202_<session_id>.exambundle \
  --bundle-key ./keys/x25519_private_key.b64 \
  --session-id <SESSION_UUID> \
  --exam-id PY-202 \
  --candidate-id student-01 \
  --expected-order "solution.py,QUESTIONS.md" \
  --expected-build-id "OFFICIAL-v0.2.0-<sha>" \
  --sha256sums ./SHA256SUMS-windows.txt \
  --extract-to ./verified/student-01

# 5. Publish Ed25519-signed results & export aggregate grading reports
exam-admin publish-result \
  --signing-key ./keys/ed25519_signing_key.b64 \
  --exam-id PY-202 \
  --candidate-id student-01 \
  --receipt-code RCPT-C269AAFA \
  --score 95 --max-score 100 --passed true \
  --feedback "Excellent O(n log n) solution and clean edge-case handling." \
  --out ./results/student-01_PY-202.examresult

exam-admin export-results --dir ./results --format html --out ./results/report.html
```

---

## CLI `--help` &amp; Quick Reference

Every binary ships with built-in `--help` documentation for all subcommands and flags:

```bash
exam-cli --help       # Candidate CLI: exams, start, watch, status, info, check, recover, submit, result, update, ping
exam-admin --help     # Organizer Console: init-keys, create-exam, issue-token, list-tokens, verify-bundle, publish-result, export-results
exam-service --help   # Privileged Daemon: --console, --config <path>, --pipe <endpoint>, --data-dir <path>
```

| Binary | Key Subcommands &amp; Flags |
| :--- | :--- |
| **`exam-cli`** | Global: `--pipe` / `--socket <ENDPOINT>`, `--json`<br />`exams` · `start --token <EXAM2> [--candidate <ID>] [--accept-lockdown] [--watch]` · `watch` · `status [--watch]` · `info` · `check` · `recover [--watch]` · `submit` · `result [--exam <ID>] [--receipt <CODE>] [--import <FILE>] [--format table\|json\|csv\|html] [--out <FILE>]` · `update [--check] [--repo <OWNER/REPO>] [--force]` · `ping` |
| **`exam-admin`** | `init-keys --out <DIR>` · `create-exam --id <ID> --title <T> --language <LANG> --duration <SECS> [--source-file] [--prompt-file] [--deps-dir] --out <FILE>` · `issue-token --exam <FILE> --signing-key <KEY> --candidate-id <ID> --candidate-name <NAME> [--required-build-id <OFFICIAL-ID>] [--registry <FILE>]` · `list-tokens --registry <FILE>` · `verify-bundle --bundle <FILE> --bundle-key <KEY> --session-id <UUID> --exam-id <ID> --candidate-id <ID> [--expected-build-id <ID>] [--expected-binary-sha256 <HEX>] [--sha256sums <FILE>] [--allow-dev-bundle] [--extract-to <DIR>]` · `publish-result` · `export-results` |
| **`exam-service`** | `--console` (foreground mode for `systemd`/`launchd`/local testing) · `--config <PATH>` · `--pipe <ENDPOINT>` · `--data-dir <PATH>` *(debug builds only: `--no-lockdown`, `--allow-vm`; stripped from `--release`)* |

---

## Workspace Layout

```text
Exam.Cli/
├── Cargo.toml                         # 5-crate Rust workspace
├── assets/                            # Logo & terminal/result SVG previews
├── crates/
│   ├── exam-domain/                   # OS-independent core domain, state machine, monotonic timer, receipts & results
│   ├── exam-protocol/                 # Versioned IPC contract (Named Pipe / Unix Socket, 64 KiB framed JSON)
│   ├── exam-service/                  # Privileged daemon (Ed25519/X25519, typestate pipeline, lockdown, Anti-VM/RDP)
│   ├── exam-cli/                      # Thin stateless candidate CLI (+ live watch & SHA-256 verified self-updater)
│   └── exam-admin/                    # Organizer console (keys, exams, signed tokens, strict bundle verifier, results)
├── installer/
│   ├── Install-ExamCli.ps1            # Windows SCM service, C:\ExamWorkspace & hardened NTFS ACLs
│   ├── Uninstall-ExamCli.ps1          # Windows safe uninstall + lockdown cleanup
│   ├── New-ExamWorkspace.ps1          # Per-session isolated NTFS workspace provisioning
│   ├── Test-ExamCliAcl.ps1            # Automated Windows NTFS ACL audit
│   ├── linux/                         # systemd unit + install.sh / uninstall.sh
│   └── macos/                         # launchd plist + install.sh / uninstall.sh
├── .github/workflows/                 # Cross-platform CI (ci.yml) & attested release builds (release.yml)
└── docs/                              # Architecture, Security, Security Audit, Server Contract & Roadmap
```

---

## Honest Security Model

Exam.Cli is designed with defense-in-depth and **zero private keys on student workstations**, while remaining honest about OS trust boundaries:

- **What Exam.Cli enforces:** Non-privileged candidates cannot forge `EXAM2.*` tokens or `.examresult` files, cannot decrypt `.exambundle` archives, cannot extend time by rolling back the OS clock, cannot bypass firewall/USB/Bluetooth lockdown, cannot run inside VMs/Sandbox/RDP/remote tools, and cannot tamper with `audit.jsonl` or workspace files after expiry without failing `exam-admin verify-bundle`.
- **OS boundary:** Any user with local **Administrator / `root`** privileges on a workstation can defeat local OS controls. Lab deployments **must** run candidates under standard non-admin accounts, pair with firmware/Secure Boot/disk encryption, and verify official `SHA256SUMS` / `--expected-build-id` from CI releases.

---

## Documentation

- [System Architecture (`docs/ARCHITECTURE.md`)](docs/ARCHITECTURE.md) — 5-crate dependency graph, cross-platform matrix, state machine, IPC framing, and asymmetric v2 flows.
- [Security Architecture &amp; Threat Model (`docs/SECURITY.md`)](docs/SECURITY.md) — Ed25519/X25519 crypto, lockdown providers, Anti-VM/Sandbox/RDP detection, anti-clock-tampering, and hardening.
- [Security Audit (`docs/SECURITY-AUDIT.md`)](docs/SECURITY-AUDIT.md) — Public release threat analysis, typestate pipeline, and attestation guarantees.
- [Central Server Contract (`docs/SERVER-CONTRACT.md`)](docs/SERVER-CONTRACT.md) — Optional HTTPS JSON API (`/tokens/consume`, `/starter-bundle`, `/events`, `/submit`) and offline queue behavior.
- [Delivery Roadmap (`docs/ROADMAP.md`)](docs/ROADMAP.md) — Phased implementation and production rollout plan.
