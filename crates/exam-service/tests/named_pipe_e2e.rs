//! End-to-end Windows Named Pipe integration tests exercising the full `exam-service`
//! IPC protocol (`ListExams`, `Ping`, `Start`, `Status`, `Info`, `Recover`, `Submit`),
//! lockdown acceptance & dry-run enforcement, signed token verification, consumed-token
//! replay rejection, read-only freeze, AES-256-GCM `.exambundle` round-trip, and
//! independent expiration auto-finalization.

#![cfg(windows)]

use std::fs;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use exam_protocol::{
    ProtocolErrorCode, Request, RequestEnvelope, Response, SessionStatusDto,
};
use exam_service::coordinator::{
    bundle_aad, CoordinatorOptions, LocalOfflineServer, SessionCoordinator,
};
use exam_service::ipc::{run_pipe_server, send_request_over_pipe};
use exam_service::platform::DryRunLockdownProvider;
use exam_service::security::{decrypt_bundle, encode_key_base64, generate_key, AllowAllProbe};
use exam_service::service::{run_service_runtime_with_providers, ServiceConfig};
use exam_service::storage::{AuditLog, BundleManifest};
use tokio::sync::watch;
use uuid::Uuid;
use zip::ZipArchive;

fn unique_pipe_name() -> String {
    format!(r"\\.\pipe\ExamCliTest_{}", Uuid::new_v4().simple())
}

#[allow(clippy::permissions_set_readonly_false)]
fn clear_readonly_recursive(dir: &Path) {
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                clear_readonly_recursive(&p);
            } else if let Ok(meta) = fs::metadata(&p) {
                let mut perms = meta.permissions();
                if perms.readonly() {
                    perms.set_readonly(false);
                    let _ = fs::set_permissions(&p, perms);
                }
            }
        }
    }
}

#[tokio::test]
async fn e2e_named_pipe_full_lifecycle_and_replay_rejection() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let pipe_name = unique_pipe_name();
    let key = generate_key();
    let key_b64 = encode_key_base64(&key);

    let server = Arc::new(LocalOfflineServer::new(3600, true));
    let lockdown = Arc::new(DryRunLockdownProvider::new());
    let opts = CoordinatorOptions {
        bundle_key_base64: Some(key_b64),
        enforce_lockdown: true,
        enforce_anti_vm: false,
        auto_open_source_file: false,
        ..CoordinatorOptions::default()
    };
    let coordinator = Arc::new(
        SessionCoordinator::with_options(
            tmp.path(),
            opts,
            server,
            Arc::new(AllowAllProbe),
            lockdown.clone(),
        )
        .expect("coordinator"),
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let monitor_handle =
        coordinator.spawn_expiration_monitor(Duration::from_millis(100), shutdown_rx.clone());
    let pipe_handle = {
        let pipe = pipe_name.clone();
        let coord = Arc::clone(&coordinator);
        let rx = shutdown_rx.clone();
        tokio::spawn(async move { run_pipe_server(pipe, coord, rx).await })
    };

    tokio::time::sleep(Duration::from_millis(50)).await;

    // 1. Ping & ListExams
    let ping_resp = send_request_over_pipe(&pipe_name, &RequestEnvelope::new(Request::Ping))
        .await
        .expect("ping");
    assert!(matches!(ping_resp.payload, Response::Pong { .. }));

    let exams_resp =
        send_request_over_pipe(&pipe_name, &RequestEnvelope::new(Request::ListExams))
            .await
            .expect("list exams");
    match exams_resp.payload {
        Response::Exams(exams) => assert!(!exams.is_empty()),
        other => panic!("expected Exams, got {other:?}"),
    }

    // 2. Status while idle
    let idle_resp = send_request_over_pipe(&pipe_name, &RequestEnvelope::new(Request::Status))
        .await
        .expect("idle status");
    match idle_resp.payload {
        Response::Status(snap) => assert_eq!(snap.status, SessionStatusDto::Idle),
        other => panic!("expected idle status, got {other:?}"),
    }

    // 3. Start without accept_lockdown is rejected
    let token = "E2E-EXAM-2026-TOKEN01";
    let rejected_start = send_request_over_pipe(
        &pipe_name,
        &RequestEnvelope::new(Request::Start {
            token: token.to_string(),
            candidate_id: Some("candidate.42".to_string()),
            accept_lockdown: false,
        }),
    )
    .await
    .expect("start without lockdown acceptance");
    assert!(matches!(
        rejected_start.payload,
        Response::Error {
            code: ProtocolErrorCode::LockdownNotAccepted,
            ..
        }
    ));

    // 4. Start exam session with accept_lockdown: true
    let start_resp = send_request_over_pipe(
        &pipe_name,
        &RequestEnvelope::new(Request::Start {
            token: token.to_string(),
            candidate_id: Some("candidate.42".to_string()),
            accept_lockdown: true,
        }),
    )
    .await
    .expect("start");

    let (session_id, workspace_path) = match start_resp.payload {
        Response::Started(snap) => {
            assert_eq!(snap.status, SessionStatusDto::Running);
            assert_eq!(snap.candidate_id.as_deref(), Some("candidate.42"));
            assert_eq!(snap.language, "python");
            assert_eq!(snap.source_filename, "solution.py");
            assert_eq!(snap.prompt_filename, "QUESTIONS.md");
            assert!(snap.lockdown_active);
            (
                snap.session_id.expect("session_id"),
                PathBuf::from(snap.workspace_path.expect("workspace_path")),
            )
        }
        other => panic!("expected Started, got {other:?}"),
    };
    assert!(lockdown.is_active());

    // Verify Python starter file & prompt were provisioned
    let source_path = workspace_path.join("solution.py");
    assert!(source_path.exists());
    assert!(workspace_path.join("QUESTIONS.md").exists());
    fs::write(&source_path, b"def solve():\n    return 42\n").expect("write solution");

    // 5. Status while running
    let status_resp = send_request_over_pipe(&pipe_name, &RequestEnvelope::new(Request::Status))
        .await
        .expect("status");
    match status_resp.payload {
        Response::Status(snap) => {
            assert_eq!(snap.status, SessionStatusDto::Running);
            assert_eq!(snap.session_id, Some(session_id));
            assert!(snap.remaining_seconds.unwrap_or(0) > 0);
        }
        other => panic!("expected Running status, got {other:?}"),
    }

    // 6. Info
    let info_resp = send_request_over_pipe(&pipe_name, &RequestEnvelope::new(Request::Info))
        .await
        .expect("info");
    match info_resp.payload {
        Response::Info(info) => {
            assert_eq!(info.status, SessionStatusDto::Running);
            assert_eq!(info.language, "python");
            assert_eq!(info.source_filename, "solution.py");
            assert!(info.lockdown_active);
        }
        other => panic!("expected Info, got {other:?}"),
    }

    // 7. Recover while running re-attaches cleanly
    let recover_resp = send_request_over_pipe(&pipe_name, &RequestEnvelope::new(Request::Recover))
        .await
        .expect("recover");
    match recover_resp.payload {
        Response::Recovered {
            recovered,
            snapshot,
            ..
        } => {
            assert!(recovered);
            assert_eq!(snapshot.status, SessionStatusDto::Running);
        }
        other => panic!("expected Recovered, got {other:?}"),
    }

    // 7.5 Offline Check over Named Pipe
    let check_resp = send_request_over_pipe(&pipe_name, &RequestEnvelope::new(Request::Check))
        .await
        .expect("check");
    match check_resp.payload {
        Response::CheckResult(report) => {
            assert!(report.ready_to_submit);
            assert!(report.files.iter().all(|f| f.exists && f.non_empty));
        }
        other => panic!("expected CheckResult, got {other:?}"),
    }

    // 8. Submit and verify read-only freeze, lockdown release, receipt_code, and AES-256-GCM `.exambundle` round-trip
    let submit_resp = send_request_over_pipe(&pipe_name, &RequestEnvelope::new(Request::Submit))
        .await
        .expect("submit");
    let bundle_path = match submit_resp.payload {
        Response::Submitted {
            session_id: sid,
            bundle_hash,
            bundle_path,
            receipt_code,
            ..
        } => {
            assert_eq!(sid, session_id);
            assert!(bundle_hash.is_some());
            assert!(receipt_code
                .as_deref()
                .is_some_and(|c| c.starts_with("RCPT-")));
            PathBuf::from(bundle_path.expect("bundle_path"))
        }
        other => panic!("expected Submitted, got {other:?}"),
    };

    assert!(!lockdown.is_active());
    assert!(fs::metadata(&source_path).unwrap().permissions().readonly());
    assert!(bundle_path.to_string_lossy().ends_with(".exambundle"));

    let persisted = coordinator
        .current_session()
        .await
        .expect("persisted session");
    let encrypted = fs::read(&bundle_path).expect("read encrypted bundle");
    let aad = bundle_aad(&persisted.session);
    let decrypted_zip = decrypt_bundle(&key, &encrypted, &aad).expect("decrypt bundle");

    let mut archive = ZipArchive::new(Cursor::new(decrypted_zip)).expect("open decrypted zip");
    let mut solution_content = String::new();
    archive
        .by_name("solution.py")
        .expect("solution.py in zip")
        .read_to_string(&mut solution_content)
        .expect("read solution.py");
    assert_eq!(solution_content, "def solve():\n    return 42\n");
    let manifest: BundleManifest =
        serde_json::from_reader(archive.by_name("manifest.json").expect("manifest.json"))
            .expect("parse manifest");
    assert_eq!(manifest.language, "python");
    assert_eq!(manifest.source_filename, "solution.py");
    assert_eq!(manifest.files[0].relative_path, "solution.py");

    // 9. Replay of consumed token must be rejected with TokenConsumed
    let replay_resp = send_request_over_pipe(
        &pipe_name,
        &RequestEnvelope::new(Request::Start {
            token: token.to_string(),
            candidate_id: Some("candidate.42".to_string()),
            accept_lockdown: true,
        }),
    )
    .await
    .expect("replay request");
    match replay_resp.payload {
        Response::Error { code, .. } => assert_eq!(code, ProtocolErrorCode::TokenConsumed),
        other => panic!("expected TokenConsumed error, got {other:?}"),
    }

    // 10. Verify tamper-evident audit log chain
    let audit_path = coordinator.audit_log_path().await;
    let verified_entries = AuditLog::verify_chain(&audit_path).expect("audit chain valid");
    assert!(verified_entries >= 10);

    clear_readonly_recursive(&workspace_path);
    let _ = shutdown_tx.send(true);
    pipe_handle.await.expect("pipe task join").expect("pipe ok");
    monitor_handle.await.expect("monitor task join");
}

#[tokio::test]
async fn e2e_service_runtime_auto_finalizes_expired_session_without_clients() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let pipe_name = unique_pipe_name();

    let config = ServiceConfig {
        data_dir: tmp.path().to_path_buf(),
        workspace_root: None,
        pipe_name: pipe_name.clone(),
        server_url: None,
        offline_demo_mode: true,
        bundle_key_base64: None,
        bundle_public_key_base64: None,
        token_signing_key_base64: None,
        token_verifying_key_base64: None,
        timer_tick_ms: 100,
        enforce_lockdown: true,
        enforce_anti_vm: false,
        auto_open_source_file: false,
        clear_clipboard_on_start: false,
        block_clipboard_during_exam: false,
        gpu_sustained_limit_secs: 1200,
        scheduled_exams: Vec::new(),
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server = Arc::new(LocalOfflineServer::new(1, true));
    let lockdown = Arc::new(DryRunLockdownProvider::new());
    let runtime_handle = {
        let ld = lockdown.clone();
        tokio::spawn(async move {
            run_service_runtime_with_providers(
                config,
                server,
                Arc::new(AllowAllProbe),
                ld,
                shutdown_rx,
            )
            .await
        })
    };

    tokio::time::sleep(Duration::from_millis(80)).await;

    let start_resp = send_request_over_pipe(
        &pipe_name,
        &RequestEnvelope::new(Request::Start {
            token: "AUTO-FINALIZE-001".to_string(),
            candidate_id: Some("timed.student".to_string()),
            accept_lockdown: true,
        }),
    )
    .await
    .expect("start");
    let ws = match start_resp.payload {
        Response::Started(snap) => PathBuf::from(snap.workspace_path.unwrap()),
        other => panic!("expected Started, got {other:?}"),
    };

    // Wait with zero connected clients for the 1-second session to expire and auto-finalize
    tokio::time::sleep(Duration::from_millis(1600)).await;

    let status_resp = send_request_over_pipe(&pipe_name, &RequestEnvelope::new(Request::Status))
        .await
        .expect("status after expiry");
    match status_resp.payload {
        Response::Status(snap) => {
            assert_eq!(snap.status, SessionStatusDto::Finalized);
            assert_eq!(snap.remaining_seconds, Some(0));
            assert!(!snap.lockdown_active);
            assert!(snap.bundle_path.is_some());
        }
        other => panic!("expected Finalized status, got {other:?}"),
    }
    assert!(!lockdown.is_active());

    clear_readonly_recursive(&ws);
    let _ = shutdown_tx.send(true);
    runtime_handle
        .await
        .expect("runtime join")
        .expect("runtime ok");
}
