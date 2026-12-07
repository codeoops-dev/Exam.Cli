# Delivery Roadmap — Exam.Cli

This roadmap outlines the phased engineering plan for building, hardening, and deploying **Exam.Cli** on Windows 11 laboratory workstations.

---

## Phase 1: Core Domain & IPC Protocol (`exam-domain`, `exam-protocol`)

**Goal:** Establish OS-independent, 100% unit-tested foundations for exam rules and client-service communication.

- [x] Define `SessionState` lifecycle enum (`Pending`, `Running`, `Submitted`, `Expired`, `Interrupted`, `Finalized`, `Invalidated`) with strict `can_transition_to` and `is_terminal` guards.
- [x] Implement `ExamSession`, `ExamConfig`, redacted `ExamToken`, `AuditEvent` / `AuditEventKind`, and `DomainError` with deterministic `DateTime<Utc>` injection.
- [x] Define versioned IPC contract in `exam-protocol` (`ProtocolVersion`, `DEFAULT_PIPE_NAME = \\.\pipe\ExamCliService`, `RequestEnvelope`, `ResponseEnvelope`, `SessionSnapshot`, `ExamPublicInfo`, `ProtocolErrorCode`).
- [x] Implement request validation and size-bounded framing (`<= 64 KiB`) with full unit test coverage.

---

## Phase 2: Windows Service & Named Pipe IPC (`exam-service`, `exam-cli`)

**Goal:** Deliver end-to-end decoupled execution where closing the CLI never interrupts an active exam.

- [ ] Implement `exam-service` Windows Service host (`windows-service` crate / SCM lifecycle hooks) plus `--console` mode for local development.
- [ ] Implement Windows Named Pipe server (`\\.\pipe\ExamCliService`) dispatching `Start`, `Status`, `Info`, `Recover`, `Submit`, and `Ping`.
- [ ] Implement authoritative background timer with atomic state persistence under `C:\ProgramData\ExamCli\state\`.
- [ ] Implement `exam-cli` binary (`start`, `status`, `info`, `recover`, `submit`) with clean Persian/English terminal output and optional `--json` mode.
- [ ] Implement crash/restart detection and controlled `Interrupted` -> `Running` / `Expired` / `Invalidated` recovery workflow.

---

## Phase 3: NTFS ACL & Encryption Hardening

**Goal:** Enforce strict local isolation and cryptographic integrity against standard-user tampering.

- [ ] Integrate programmatic NTFS ACL provisioning and post-expiration read-only lockout inside `exam-service` (aligned with `installer/New-ExamWorkspace.ps1`).
- [ ] Harden Named Pipe DACL (reject remote clients, prevent pipe-name squatting, bind sessions to client SID).
- [ ] Implement file harvesting with symlink/reparse-point rejection, deterministic archiving, and `SHA-256` integrity manifest generation.
- [ ] Implement `AES-256-GCM` bundle encryption with per-session DEK wrapped by the server's public key and memory zeroization (`zeroize`).
- [ ] Implement hash-chained, tamper-evident audit logging under `C:\ProgramData\ExamCli\logs\`.

---

## Phase 4: Central Server Integration & Installer Packaging

**Goal:** Connect `exam-service` to the central exam server and streamline lab-wide deployment.

- [ ] Implement HTTPS client in `exam-service` conforming to [docs/SERVER-CONTRACT.md](SERVER-CONTRACT.md) (`/tokens/consume`, `/starter-bundle`, `/events`, `/submit`).
- [ ] Implement durable offline submission queue (`C:\ProgramData\ExamCli\bundles\pending\`) with exponential backoff retries across reboots.
- [x] Deliver PowerShell 5.1+ deployment and audit scripts in `installer/`:
  - `Install-ExamCli.ps1` (service registration, ACLs, PATH, `-WhatIf`)
  - `Uninstall-ExamCli.ps1` (safe removal with default data preservation)
  - `New-ExamWorkspace.ps1` (isolated per-session workspace provisioning)
  - `Test-ExamCliAcl.ps1` (automated NTFS security audit)
- [ ] Add end-to-end integration tests simulating offline expiration, restart recovery, and delayed submission sync.

---

## Phase 5: Proctoring Telemetry & Production Hardening

**Goal:** Prepare for large-scale university/certification exam rollouts.

- [ ] Add optional process/network policy telemetry events (e.g., clock skew alerts, repeated invalid CLI attempts) synced via `/sessions/{session_id}/events`.
- [ ] Add code-signing pipeline (Authenticode) for `exam-service.exe`, `exam-cli.exe`, and PowerShell installer scripts.
- [ ] Provide MSI / Intune / GPO deployment templates and sample AppLocker / Windows Defender Firewall policies.
- [ ] Conduct red-team lab testing under non-admin Windows 11 accounts and publish a signed security audit checklist.
