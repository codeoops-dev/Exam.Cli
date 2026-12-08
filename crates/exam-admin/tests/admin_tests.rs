use std::fs;
use std::io::Write;

use chrono::{Duration, TimeZone, Utc};
use exam_admin::bundle::{
    build_encrypted_bundle, build_encrypted_bundle_v2, parse_exam_service_sha256_from_sums,
    verify_bundle, AuditLogEntry, BundleError, BundleManifest, ManifestFileEntry,
    VerifyBundleRequest, AUDIT_GENESIS_HASH,
};
use exam_admin::crypto::{
    bundle_aad, decode_key_base64, encrypt_bundle, generate_key, init_keys,
    load_key_from_file_or_b64, sha256_hex, verify_result_envelope, verify_signed_token,
    verify_signed_token_ed25519, CryptoError, ServiceKeysSnippet,
};
use exam_admin::exam::{
    create_exam, load_exam_definition, parse_language, save_exam_definition, CreateExamParams,
};
use exam_admin::registry::TokenRegistry;
use exam_admin::results::{
    export_results, load_results_dir, publish_result, ExportFormat, PublishResultParams,
    ResultsError,
};
use exam_admin::{
    issue_candidate_token, issue_candidate_token_hmac, issue_candidate_token_with_build_id,
};
use exam_domain::{AuditEventKind, DomainError, ExamLanguage, SignedResultEnvelope};
use uuid::Uuid;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

fn sample_time() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 6, 15, 9, 0, 0).unwrap()
}

fn build_valid_audit_jsonl(session_id: Uuid, kinds: &[AuditEventKind]) -> Vec<u8> {
    let mut out = String::new();
    let mut prev_hash = AUDIT_GENESIS_HASH.to_string();
    let base = sample_time();

    for (idx, &kind) in kinds.iter().enumerate() {
        let seq = (idx as u64) + 1;
        let ts = base + Duration::seconds(idx as i64);
        let detail = Some(format!("event-{seq}"));
        let entry_hash = AuditLogEntry::compute_hash(
            seq,
            &ts,
            Some(session_id),
            kind,
            detail.as_deref(),
            &prev_hash,
        );
        let entry = AuditLogEntry {
            seq,
            timestamp: ts,
            session_id: Some(session_id),
            kind,
            detail,
            prev_hash: prev_hash.clone(),
            entry_hash: entry_hash.clone(),
        };
        out.push_str(&serde_json::to_string(&entry).unwrap());
        out.push('\n');
        prev_hash = entry_hash;
    }

    out.into_bytes()
}

fn sample_attested_manifest(
    session_id: Uuid,
    exam_id: &str,
    candidate_id: &str,
    files: Vec<ManifestFileEntry>,
    packaging_order: Vec<String>,
) -> BundleManifest {
    BundleManifest {
        session_id,
        exam_id: exam_id.to_string(),
        candidate_id: candidate_id.to_string(),
        created_at: sample_time(),
        language: Some(ExamLanguage::Python),
        source_filename: Some("solution.py".into()),
        packaging_order,
        build_id: Some("OFFICIAL-v1.0.0-abc12345".into()),
        build_profile: Some("release".into()),
        service_binary_sha256: Some("a".repeat(64)),
        pipeline_digest: Some("b".repeat(64)),
        lockdown_enforced: true,
        anti_vm_passed: true,
        clock_tampering_detected: false,
        environment_violations_detected: false,
        local_ai_detected: false,
        gpu_anomaly_detected: false,
        audit_log_included: true,
        files,
    }
}

#[test]
fn init_keys_creates_asymmetric_keypairs_and_public_only_service_snippet() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let keys = init_keys(tmp.path()).expect("init_keys");

    assert!(keys.signing_private_path.is_file());
    assert!(keys.signing_public_path.is_file());
    assert!(keys.bundle_private_path.is_file());
    assert!(keys.bundle_public_path.is_file());
    assert!(keys.service_keys_path.is_file());

    let signing_priv =
        load_key_from_file_or_b64(keys.signing_private_path.to_str().unwrap()).unwrap();
    let signing_pub =
        load_key_from_file_or_b64(keys.signing_public_path.to_str().unwrap()).unwrap();
    let bundle_priv =
        load_key_from_file_or_b64(keys.bundle_private_path.to_str().unwrap()).unwrap();
    let bundle_pub = load_key_from_file_or_b64(keys.bundle_public_path.to_str().unwrap()).unwrap();

    assert_ne!(signing_priv, signing_pub);
    assert_ne!(bundle_priv, bundle_pub);
    assert_ne!(signing_priv, bundle_priv);

    let snippet_text = fs::read_to_string(&keys.service_keys_path).unwrap();
    assert!(!snippet_text.contains(&keys.signing_private_base64));
    assert!(!snippet_text.contains(&keys.bundle_private_base64));

    let snippet: ServiceKeysSnippet =
        serde_json::from_str(&snippet_text).expect("parse public-only service-keys.json");
    assert_eq!(snippet.token_verifying_key_base64, keys.signing_public_base64);
    assert_eq!(snippet.bundle_public_key_base64, keys.bundle_public_base64);
    assert_eq!(
        decode_key_base64(&snippet.token_verifying_key_base64).unwrap(),
        signing_pub
    );
    assert_eq!(
        decode_key_base64(&snippet.bundle_public_key_base64).unwrap(),
        bundle_pub
    );
}

#[test]
fn create_python_and_csharp_exams_with_dependencies_and_packaging_order() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let deps_dir = tmp.path().join("deps");
    fs::create_dir_all(deps_dir.join("helpers")).unwrap();
    fs::write(
        deps_dir.join("helpers").join("math_utils.py"),
        b"def add(a, b): return a + b\n",
    )
    .unwrap();

    let py_exam = create_exam(
        CreateExamParams {
            exam_id: "PY101-MIDTERM".into(),
            title: "Python Algorithms Midterm".into(),
            language: parse_language("python").unwrap(),
            duration_secs: 3600,
            source_filename: None,
            prompt_filename: None,
            prompt_text: None,
            starter_file: None,
            deps_dir: Some(deps_dir),
            scheduled_start: None,
            scheduled_end: None,
        },
        sample_time(),
    )
    .expect("create python exam");

    assert_eq!(py_exam.language, ExamLanguage::Python);
    assert_eq!(py_exam.source_filename, "solution.py");
    assert_eq!(py_exam.prompt_filename, "QUESTIONS.md");
    assert!(py_exam.starter_code.contains("def solve()"));
    assert_eq!(py_exam.dependencies.len(), 1);
    assert_eq!(
        py_exam.dependencies[0].relative_path,
        "deps/helpers/math_utils.py"
    );
    assert_eq!(
        py_exam.dependencies[0].sha256.as_deref(),
        Some(sha256_hex(b"def add(a, b): return a + b\n").as_str())
    );
    assert_eq!(
        py_exam.packaging_order,
        vec!["solution.py", "QUESTIONS.md", "deps/helpers/math_utils.py"]
    );

    let exam_path = tmp.path().join("py101.exam.json");
    save_exam_definition(&exam_path, &py_exam).expect("save");
    let loaded = load_exam_definition(&exam_path).expect("load");
    assert_eq!(loaded, py_exam);

    let cs_exam = create_exam(
        CreateExamParams {
            exam_id: "CS201-FINAL".into(),
            title: "C# Systems Final".into(),
            language: parse_language("csharp").unwrap(),
            duration_secs: 5400,
            source_filename: None,
            prompt_filename: Some("INSTRUCTIONS.md".into()),
            prompt_text: Some("# Solve all problems in Exam.cs".into()),
            starter_file: None,
            deps_dir: None,
            scheduled_start: None,
            scheduled_end: None,
        },
        sample_time(),
    )
    .expect("create csharp exam");

    assert_eq!(cs_exam.language, ExamLanguage::CSharp);
    assert_eq!(cs_exam.source_filename, "Exam.cs");
    assert_eq!(cs_exam.prompt_filename, "INSTRUCTIONS.md");
    assert!(cs_exam.starter_code.contains("public static class Exam"));
    assert_eq!(cs_exam.packaging_order, vec!["Exam.cs", "INSTRUCTIONS.md"]);
}

#[test]
fn ed25519_exam2_token_issue_verify_tamper_and_expiry_rejection() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let keys = init_keys(tmp.path()).expect("init_keys");
    let other_tmp = tempfile::tempdir().expect("other tempdir");
    let other_keys = init_keys(other_tmp.path()).expect("other init_keys");

    let signing_priv = decode_key_base64(&keys.signing_private_base64).unwrap();
    let signing_pub = decode_key_base64(&keys.signing_public_base64).unwrap();
    let wrong_pub = decode_key_base64(&other_keys.signing_public_base64).unwrap();

    let now = sample_time();
    let exam = create_exam(
        CreateExamParams {
            exam_id: "PY101-FINAL".into(),
            title: "Python Final".into(),
            language: ExamLanguage::Python,
            duration_secs: 3600,
            source_filename: None,
            prompt_filename: None,
            prompt_text: None,
            starter_file: None,
            deps_dir: None,
            scheduled_start: None,
            scheduled_end: None,
        },
        now,
    )
    .expect("exam");

    let issued =
        issue_candidate_token(&exam, &signing_priv, "cand-42", "Ada Lovelace", 4, now)
            .expect("issue EXAM2 token");

    assert!(issued.raw_token.starts_with("EXAM2."));
    assert_eq!(issued.raw_token.split('.').count(), 3);
    assert!(!issued.payload.allow_recovery);

    let verified =
        verify_signed_token_ed25519(&issued.raw_token, &signing_pub, now + Duration::hours(1))
            .expect("valid EXAM2 token");
    assert_eq!(verified, issued.payload);

    assert!(matches!(
        verify_signed_token_ed25519(&issued.raw_token, &wrong_pub, now + Duration::hours(1)),
        Err(CryptoError::InvalidTokenSignature)
    ));

    let parts: Vec<&str> = issued.raw_token.split('.').collect();
    let mut tampered_payload = parts[1].to_string();
    let replacement = if tampered_payload.ends_with('A') {
        'B'
    } else {
        'A'
    };
    tampered_payload.pop();
    tampered_payload.push(replacement);
    let tampered_token = format!("{}.{}.{}", parts[0], tampered_payload, parts[2]);
    assert!(matches!(
        verify_signed_token_ed25519(&tampered_token, &signing_pub, now + Duration::hours(1)),
        Err(CryptoError::InvalidTokenSignature)
    ));

    assert!(matches!(
        verify_signed_token_ed25519(&issued.raw_token, &signing_pub, now + Duration::hours(5)),
        Err(CryptoError::TokenValidation(DomainError::TokenExpired))
    ));
}

#[test]
fn legacy_hmac_exam1_token_issue_verify_and_tamper_rejection() {
    let now = sample_time();
    let signing_key = generate_key();
    let other_key = generate_key();

    let exam = create_exam(
        CreateExamParams {
            exam_id: "PY101-LEGACY".into(),
            title: "Python Legacy".into(),
            language: ExamLanguage::Python,
            duration_secs: 3600,
            source_filename: None,
            prompt_filename: None,
            prompt_text: None,
            starter_file: None,
            deps_dir: None,
            scheduled_start: None,
            scheduled_end: None,
        },
        now,
    )
    .expect("exam");

    let issued =
        issue_candidate_token_hmac(&exam, &signing_key, "cand-42", "Ada Lovelace", 4, now)
            .expect("issue EXAM1 token");

    assert!(issued.raw_token.starts_with("EXAM1."));
    let verified = verify_signed_token(&issued.raw_token, &signing_key, now + Duration::hours(1))
        .expect("valid EXAM1 token");
    assert_eq!(verified, issued.payload);

    assert!(matches!(
        verify_signed_token(&issued.raw_token, &other_key, now + Duration::hours(1)),
        Err(CryptoError::InvalidTokenSignature)
    ));
}

#[test]
fn registry_tracks_multiple_candidates_and_renders_table() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let reg_path = tmp.path().join("registry.json");
    let now = sample_time();
    let keys = init_keys(&tmp.path().join("keys")).unwrap();
    let signing_priv = decode_key_base64(&keys.signing_private_base64).unwrap();

    let py_exam = create_exam(
        CreateExamParams {
            exam_id: "PY101".into(),
            title: "Python Exam".into(),
            language: ExamLanguage::Python,
            duration_secs: 1800,
            source_filename: None,
            prompt_filename: None,
            prompt_text: None,
            starter_file: None,
            deps_dir: None,
            scheduled_start: None,
            scheduled_end: None,
        },
        now,
    )
    .unwrap();

    let t1 = issue_candidate_token(&py_exam, &signing_priv, "stu-001", "Alice", 24, now).unwrap();
    let t2 = issue_candidate_token(&py_exam, &signing_priv, "stu-002", "Bob", 24, now).unwrap();

    let mut reg = TokenRegistry::load_or_default(&reg_path).unwrap();
    reg.push(t1.record.clone());
    reg.push(t2.record.clone());
    reg.save(&reg_path).unwrap();

    let reloaded = TokenRegistry::load(&reg_path).unwrap();
    assert_eq!(reloaded.records.len(), 2);

    let table = reloaded.format_table();
    assert!(table.contains("CANDIDATE ID"));
    assert!(table.contains("stu-001"));
    assert!(table.contains("Alice"));
    assert!(table.contains("stu-002"));
    assert!(table.contains("Bob"));
    assert!(table.contains("solution.py"));
}

#[test]
fn x25519_v2_attested_bundle_passes_and_rejects_tamper_and_wrong_keys() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let keys = init_keys(&tmp.path().join("keys")).unwrap();
    let other_keys = init_keys(&tmp.path().join("other_keys")).unwrap();

    let bundle_priv = decode_key_base64(&keys.bundle_private_base64).unwrap();
    let bundle_pub = decode_key_base64(&keys.bundle_public_base64).unwrap();
    let wrong_priv = decode_key_base64(&other_keys.bundle_private_base64).unwrap();

    let session_id = Uuid::new_v4();
    let exam_id = "PY101-V2".to_string();
    let candidate_id = "stu-v2".to_string();

    let sol_bytes = b"def solve():\n    return 2026\n".to_vec();
    let prompt_bytes = b"# Python V2 Exam\n".to_vec();
    let audit_bytes = build_valid_audit_jsonl(
        session_id,
        &[
            AuditEventKind::SessionCreated,
            AuditEventKind::LockdownEnabled,
            AuditEventKind::SessionStarted,
            AuditEventKind::SessionSubmitted,
            AuditEventKind::SessionFinalized,
        ],
    );

    let manifest = sample_attested_manifest(
        session_id,
        &exam_id,
        &candidate_id,
        vec![
            ManifestFileEntry {
                relative_path: "solution.py".into(),
                size_bytes: sol_bytes.len() as u64,
                sha256: sha256_hex(&sol_bytes),
            },
            ManifestFileEntry {
                relative_path: "QUESTIONS.md".into(),
                size_bytes: prompt_bytes.len() as u64,
                sha256: sha256_hex(&prompt_bytes),
            },
        ],
        vec!["solution.py".into(), "QUESTIONS.md".into()],
    );

    let encrypted_v2 = build_encrypted_bundle_v2(
        &bundle_pub,
        &manifest,
        &[
            ("solution.py".into(), sol_bytes.clone()),
            ("QUESTIONS.md".into(), prompt_bytes.clone()),
            ("audit.jsonl".into(), audit_bytes),
        ],
    )
    .expect("build v2 hybrid bundle");

    assert_eq!(encrypted_v2[0], 2u8);

    let bundle_path = tmp.path().join("stu-v2_PY101.exambundle");
    fs::write(&bundle_path, &encrypted_v2).unwrap();

    // Full strict verification (allow_dev_bundle = false) with expected build_id & binary sha256
    let extract_dir = tmp.path().join("extracted_v2");
    let report = verify_bundle(&VerifyBundleRequest {
        bundle_path: bundle_path.clone(),
        bundle_key: bundle_priv,
        session_id,
        exam_id: exam_id.clone(),
        candidate_id: candidate_id.clone(),
        expected_order: vec!["solution.py".into(), "QUESTIONS.md".into()],
        extract_to: Some(extract_dir.clone()),
        expected_build_id: Some("OFFICIAL-v1.0.0-abc12345".into()),
        expected_binary_sha256: Some("a".repeat(64)),
        allow_dev_bundle: false,
    })
    .expect("strictly attested v2 bundle should pass");

    assert_eq!(report.verified_file_count, 2);
    assert_eq!(report.audit_entries_verified, 5);
    assert_eq!(fs::read(extract_dir.join("solution.py")).unwrap(), sol_bytes);
    assert!(extract_dir.join("audit.jsonl").is_file());

    // Wrong private key must fail
    let err = verify_bundle(&VerifyBundleRequest {
        bundle_path: bundle_path.clone(),
        bundle_key: wrong_priv,
        session_id,
        exam_id: exam_id.clone(),
        candidate_id: candidate_id.clone(),
        expected_order: vec![],
        extract_to: None,
        expected_build_id: None,
        expected_binary_sha256: None,
        allow_dev_bundle: false,
    })
    .unwrap_err();
    assert!(matches!(err, BundleError::Crypto(CryptoError::DecryptionFailed)));

    // Tampered ephemeral public key byte must fail
    let mut tampered_ephem = encrypted_v2.clone();
    tampered_ephem[5] ^= 0x01;
    let tampered_ephem_path = tmp.path().join("tampered_ephem.exambundle");
    fs::write(&tampered_ephem_path, &tampered_ephem).unwrap();
    let err = verify_bundle(&VerifyBundleRequest {
        bundle_path: tampered_ephem_path,
        bundle_key: bundle_priv,
        session_id,
        exam_id: exam_id.clone(),
        candidate_id: candidate_id.clone(),
        expected_order: vec![],
        extract_to: None,
        expected_build_id: None,
        expected_binary_sha256: None,
        allow_dev_bundle: false,
    })
    .unwrap_err();
    assert!(matches!(err, BundleError::Crypto(CryptoError::DecryptionFailed)));

    // Wrong candidate AAD must fail
    let err = verify_bundle(&VerifyBundleRequest {
        bundle_path: bundle_path.clone(),
        bundle_key: bundle_priv,
        session_id,
        exam_id: exam_id.clone(),
        candidate_id: "stu-WRONG".into(),
        expected_order: vec![],
        extract_to: None,
        expected_build_id: None,
        expected_binary_sha256: None,
        allow_dev_bundle: false,
    })
    .unwrap_err();
    assert!(matches!(err, BundleError::Crypto(CryptoError::DecryptionFailed)));

    // --expected-build-id mismatch must fail
    let err = verify_bundle(&VerifyBundleRequest {
        bundle_path: bundle_path.clone(),
        bundle_key: bundle_priv,
        session_id,
        exam_id: exam_id.clone(),
        candidate_id: candidate_id.clone(),
        expected_order: vec![],
        extract_to: None,
        expected_build_id: Some("OFFICIAL-v2.0.0".into()),
        expected_binary_sha256: None,
        allow_dev_bundle: false,
    })
    .unwrap_err();
    assert!(matches!(err, BundleError::AttestationFailed(_)));

    // --expected-binary-sha256 mismatch must fail
    let err = verify_bundle(&VerifyBundleRequest {
        bundle_path,
        bundle_key: bundle_priv,
        session_id,
        exam_id,
        candidate_id,
        expected_order: vec![],
        extract_to: None,
        expected_build_id: None,
        expected_binary_sha256: Some("f".repeat(64)),
        allow_dev_bundle: false,
    })
    .unwrap_err();
    assert!(matches!(err, BundleError::AttestationFailed(_)));
}

#[test]
fn verify_bundle_rejects_broken_audit_chain_clock_tampering_and_unenforced_lockdown() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let keys = init_keys(&tmp.path().join("keys")).unwrap();
    let bundle_priv = decode_key_base64(&keys.bundle_private_base64).unwrap();
    let bundle_pub = decode_key_base64(&keys.bundle_public_base64).unwrap();

    let session_id = Uuid::new_v4();
    let exam_id = "PY101-SEC".to_string();
    let candidate_id = "stu-sec".to_string();
    let sol_bytes = b"print(1)\n".to_vec();
    let files = vec![ManifestFileEntry {
        relative_path: "solution.py".into(),
        size_bytes: sol_bytes.len() as u64,
        sha256: sha256_hex(&sol_bytes),
    }];

    // 1. Broken audit.jsonl hash chain -> MUST FAIL even with allow_dev_bundle=true
    let valid_audit = build_valid_audit_jsonl(
        session_id,
        &[AuditEventKind::SessionCreated, AuditEventKind::SessionStarted],
    );
    let broken_audit = String::from_utf8(valid_audit)
        .unwrap()
        .replace("event-1", "TAMPERED")
        .into_bytes();
    let manifest = sample_attested_manifest(
        session_id,
        &exam_id,
        &candidate_id,
        files.clone(),
        vec!["solution.py".into()],
    );
    let enc_broken = build_encrypted_bundle_v2(
        &bundle_pub,
        &manifest,
        &[
            ("solution.py".into(), sol_bytes.clone()),
            ("audit.jsonl".into(), broken_audit),
        ],
    )
    .unwrap();
    let broken_path = tmp.path().join("broken_audit.exambundle");
    fs::write(&broken_path, &enc_broken).unwrap();

    let err = verify_bundle(&VerifyBundleRequest {
        bundle_path: broken_path,
        bundle_key: bundle_priv,
        session_id,
        exam_id: exam_id.clone(),
        candidate_id: candidate_id.clone(),
        expected_order: vec![],
        extract_to: None,
        expected_build_id: None,
        expected_binary_sha256: None,
        allow_dev_bundle: true,
    })
    .unwrap_err();
    assert!(matches!(err, BundleError::AuditLogInvalid(_)));

    // 2. ClockTamperingDetected in audit.jsonl -> MUST FAIL even with allow_dev_bundle=true
    let clock_tamper_audit = build_valid_audit_jsonl(
        session_id,
        &[
            AuditEventKind::SessionCreated,
            AuditEventKind::ClockTamperingDetected,
        ],
    );
    let enc_clock = build_encrypted_bundle_v2(
        &bundle_pub,
        &manifest,
        &[
            ("solution.py".into(), sol_bytes.clone()),
            ("audit.jsonl".into(), clock_tamper_audit),
        ],
    )
    .unwrap();
    let clock_path = tmp.path().join("clock_tamper.exambundle");
    fs::write(&clock_path, &enc_clock).unwrap();

    let err = verify_bundle(&VerifyBundleRequest {
        bundle_path: clock_path,
        bundle_key: bundle_priv,
        session_id,
        exam_id: exam_id.clone(),
        candidate_id: candidate_id.clone(),
        expected_order: vec![],
        extract_to: None,
        expected_build_id: None,
        expected_binary_sha256: None,
        allow_dev_bundle: true,
    })
    .unwrap_err();
    assert!(matches!(err, BundleError::AuditLogInvalid(_)));

    // 3. lockdown_enforced = false -> MUST FAIL when allow_dev_bundle=false, PASS when allow_dev_bundle=true
    let mut dev_manifest = manifest.clone();
    dev_manifest.lockdown_enforced = false;
    let good_audit = build_valid_audit_jsonl(
        session_id,
        &[AuditEventKind::SessionCreated, AuditEventKind::SessionSubmitted],
    );
    let enc_dev = build_encrypted_bundle_v2(
        &bundle_pub,
        &dev_manifest,
        &[
            ("solution.py".into(), sol_bytes.clone()),
            ("audit.jsonl".into(), good_audit.clone()),
        ],
    )
    .unwrap();
    let dev_path = tmp.path().join("dev.exambundle");
    fs::write(&dev_path, &enc_dev).unwrap();

    let err = verify_bundle(&VerifyBundleRequest {
        bundle_path: dev_path.clone(),
        bundle_key: bundle_priv,
        session_id,
        exam_id: exam_id.clone(),
        candidate_id: candidate_id.clone(),
        expected_order: vec![],
        extract_to: None,
        expected_build_id: None,
        expected_binary_sha256: None,
        allow_dev_bundle: false,
    })
    .unwrap_err();
    assert!(matches!(err, BundleError::AttestationFailed(_)));

    verify_bundle(&VerifyBundleRequest {
        bundle_path: dev_path,
        bundle_key: bundle_priv,
        session_id,
        exam_id: exam_id.clone(),
        candidate_id: candidate_id.clone(),
        expected_order: vec![],
        extract_to: None,
        expected_build_id: None,
        expected_binary_sha256: None,
        allow_dev_bundle: true,
    })
    .expect("dev bundle should pass when --allow-dev-bundle is set");

    // 4. manifest.clock_tampering_detected = true -> ALWAYS FAIL even with allow_dev_bundle=true
    let mut flagged_manifest = manifest;
    flagged_manifest.clock_tampering_detected = true;
    let enc_flagged = build_encrypted_bundle_v2(
        &bundle_pub,
        &flagged_manifest,
        &[
            ("solution.py".into(), sol_bytes),
            ("audit.jsonl".into(), good_audit),
        ],
    )
    .unwrap();
    let flagged_path = tmp.path().join("flagged.exambundle");
    fs::write(&flagged_path, &enc_flagged).unwrap();

    let err = verify_bundle(&VerifyBundleRequest {
        bundle_path: flagged_path,
        bundle_key: bundle_priv,
        session_id,
        exam_id,
        candidate_id,
        expected_order: vec![],
        extract_to: None,
        expected_build_id: None,
        expected_binary_sha256: None,
        allow_dev_bundle: true,
    })
    .unwrap_err();
    assert!(matches!(err, BundleError::AttestationFailed(_)));
}

#[test]
fn verify_bundle_legacy_v1_still_works_and_rejects_tamper_and_corrupt_manifest() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let key = generate_key();
    let session_id = Uuid::new_v4();
    let exam_id = "PY101-V1".to_string();
    let candidate_id = "stu-001".to_string();

    let sol_bytes = b"print('ok')\n".to_vec();
    let manifest = BundleManifest {
        session_id,
        exam_id: exam_id.clone(),
        candidate_id: candidate_id.clone(),
        created_at: sample_time(),
        language: Some(ExamLanguage::Python),
        source_filename: Some("solution.py".into()),
        packaging_order: vec!["solution.py".into()],
        build_id: None,
        build_profile: None,
        service_binary_sha256: None,
        pipeline_digest: None,
        lockdown_enforced: false,
        anti_vm_passed: false,
        clock_tampering_detected: false,
        environment_violations_detected: false,
        local_ai_detected: false,
        gpu_anomaly_detected: false,
        audit_log_included: false,
        files: vec![ManifestFileEntry {
            relative_path: "solution.py".into(),
            size_bytes: sol_bytes.len() as u64,
            sha256: sha256_hex(&sol_bytes),
        }],
    };

    let encrypted =
        build_encrypted_bundle(&key, &manifest, &[("solution.py".into(), sol_bytes.clone())])
            .unwrap();
    assert_eq!(encrypted[0], 1u8);
    let bundle_path = tmp.path().join("valid_v1.exambundle");
    fs::write(&bundle_path, &encrypted).unwrap();

    // Legacy v1 bundle without attestation passes when allow_dev_bundle = true
    let report = verify_bundle(&VerifyBundleRequest {
        bundle_path: bundle_path.clone(),
        bundle_key: key,
        session_id,
        exam_id: exam_id.clone(),
        candidate_id: candidate_id.clone(),
        expected_order: vec!["solution.py".into()],
        extract_to: None,
        expected_build_id: None,
        expected_binary_sha256: None,
        allow_dev_bundle: true,
    })
    .expect("legacy v1 bundle should pass with allow_dev_bundle");
    assert_eq!(report.verified_file_count, 1);

    // Corrupt manifest SHA-256 hash inside validly encrypted ZIP -> FileHashMismatch
    let mut bad_manifest = manifest.clone();
    bad_manifest.files[0].sha256 = "0".repeat(64);
    let bad_hash_enc =
        build_encrypted_bundle(&key, &bad_manifest, &[("solution.py".into(), sol_bytes.clone())])
            .unwrap();
    let bad_hash_path = tmp.path().join("bad_hash.exambundle");
    fs::write(&bad_hash_path, &bad_hash_enc).unwrap();
    let err = verify_bundle(&VerifyBundleRequest {
        bundle_path: bad_hash_path,
        bundle_key: key,
        session_id,
        exam_id: exam_id.clone(),
        candidate_id: candidate_id.clone(),
        expected_order: vec![],
        extract_to: None,
        expected_build_id: None,
        expected_binary_sha256: None,
        allow_dev_bundle: true,
    })
    .unwrap_err();
    assert!(matches!(err, BundleError::FileHashMismatch { .. }));

    // Manifest missing from ZIP -> MissingManifest
    let mut cursor = std::io::Cursor::new(Vec::new());
    {
        let mut zip = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        zip.start_file("solution.py", opts).unwrap();
        zip.write_all(&sol_bytes).unwrap();
        zip.finish().unwrap();
    }
    let aad = bundle_aad(session_id, &exam_id, &candidate_id);
    let no_manifest_enc = encrypt_bundle(&key, &cursor.into_inner(), &aad).unwrap();
    let no_manifest_path = tmp.path().join("no_manifest.exambundle");
    fs::write(&no_manifest_path, &no_manifest_enc).unwrap();
    let err = verify_bundle(&VerifyBundleRequest {
        bundle_path: no_manifest_path,
        bundle_key: key,
        session_id,
        exam_id,
        candidate_id,
        expected_order: vec![],
        extract_to: None,
        expected_build_id: None,
        expected_binary_sha256: None,
        allow_dev_bundle: true,
    })
    .unwrap_err();
    assert!(matches!(err, BundleError::MissingManifest));
}

#[test]
fn publish_result_signs_verifies_rejects_tamper_and_exports_csv_json_html() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let keys = init_keys(&tmp.path().join("keys")).unwrap();
    let signing_priv = decode_key_base64(&keys.signing_private_base64).unwrap();
    let signing_pub = decode_key_base64(&keys.signing_public_base64).unwrap();

    let results_dir = tmp.path().join("results");

    let r1 = publish_result(
        PublishResultParams {
            exam_id: "PY101".into(),
            exam_title: Some("Python Midterm".into()),
            candidate_id: "stu-001".into(),
            candidate_name: Some("Alice, \"The Ace\"".into()),
            score: 95.5,
            max_score: 100.0,
            passed: true,
            status_label: None,
            feedback: Some("Clean code, <great> complexity!".into()),
            receipt_code: Some("RCPT-AABB1122".into()),
        },
        &signing_priv,
        &results_dir,
        sample_time(),
    )
    .expect("publish r1");

    assert_eq!(
        r1.output_path,
        results_dir.join("stu-001_PY101.examresult")
    );
    assert_eq!(r1.envelope.algorithm, "ed25519");
    verify_result_envelope(&r1.envelope, &signing_pub).expect("valid signature");

    let r2 = publish_result(
        PublishResultParams {
            exam_id: "PY101".into(),
            exam_title: Some("Python Midterm".into()),
            candidate_id: "stu-002".into(),
            candidate_name: Some("Bob".into()),
            score: 48.0,
            max_score: 100.0,
            passed: false,
            status_label: Some("NEEDS RETAKE".into()),
            feedback: Some("Missing edge cases".into()),
            receipt_code: None,
        },
        &signing_priv,
        &results_dir,
        sample_time(),
    )
    .expect("publish r2");
    verify_result_envelope(&r2.envelope, &signing_pub).expect("valid signature r2");

    let loaded = load_results_dir(&results_dir, Some(&signing_pub)).expect("load verified");
    assert_eq!(loaded.len(), 2);

    let csv_path = tmp.path().join("report.csv");
    export_results(&loaded, ExportFormat::Csv, &csv_path).expect("export csv");
    let csv_text = fs::read_to_string(&csv_path).unwrap();
    assert!(csv_text.starts_with("result_id,exam_id,exam_title,candidate_id"));
    assert!(csv_text.contains("\"Alice, \"\"The Ace\"\"\""));
    assert!(csv_text.contains("RCPT-AABB1122"));
    assert!(csv_text.contains("NEEDS RETAKE"));

    let json_path = tmp.path().join("report.json");
    export_results(&loaded, ExportFormat::Json, &json_path).expect("export json");
    let parsed_json: Vec<exam_domain::ExamResultRecord> =
        serde_json::from_str(&fs::read_to_string(&json_path).unwrap()).expect("valid json");
    assert_eq!(parsed_json.len(), 2);

    let html_path = tmp.path().join("report.html");
    export_results(&loaded, ExportFormat::Html, &html_path).expect("export html");
    let html_text = fs::read_to_string(&html_path).unwrap();
    assert!(html_text.contains("<!DOCTYPE html>"));
    assert!(html_text.contains("Exam.Cli Results Report"));
    assert!(html_text.contains("&lt;great&gt;"));
    assert!(html_text.contains("badge-pass"));
    assert!(html_text.contains("badge-fail"));

    let mut tampered_env: SignedResultEnvelope =
        serde_json::from_slice(&fs::read(&r2.output_path).unwrap()).unwrap();
    tampered_env.result.score = 100.0;
    fs::write(
        &r2.output_path,
        serde_json::to_string_pretty(&tampered_env).unwrap(),
    )
    .unwrap();

    let err = load_results_dir(&results_dir, Some(&signing_pub)).unwrap_err();
    assert!(matches!(err, ResultsError::SignatureFailed { .. }));

    // Path traversal in candidate_id or exam_id must be rejected by publish_result
    let bad_pub = publish_result(
        PublishResultParams {
            exam_id: "../escape".into(),
            exam_title: None,
            candidate_id: "stu-003".into(),
            candidate_name: None,
            score: 50.0,
            max_score: 100.0,
            passed: false,
            status_label: None,
            feedback: None,
            receipt_code: None,
        },
        &signing_priv,
        &results_dir,
        sample_time(),
    )
    .unwrap_err();
    assert!(matches!(bad_pub, ResultsError::InvalidInput(_)));
}

#[test]
fn verify_bundle_rejects_zip_symlinks_and_windows_drive_prefixes() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let key = generate_key();
    let session_id = Uuid::new_v4();
    let exam_id = "PY101-SEC".to_string();
    let candidate_id = "stu-sec".to_string();
    let aad = bundle_aad(session_id, &exam_id, &candidate_id);

    // 1. ZIP entry with Unix symlink mode (S_IFLNK) -> UnsafeArchivePath
    let mut cursor = std::io::Cursor::new(Vec::new());
    {
        let mut zip = ZipWriter::new(&mut cursor);
        let symlink_opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        zip.add_symlink("evil_link.py", "/etc/passwd", symlink_opts)
            .unwrap();
        zip.finish().unwrap();
    }
    let sym_enc = encrypt_bundle(&key, &cursor.into_inner(), &aad).unwrap();
    let sym_path = tmp.path().join("symlink.exambundle");
    fs::write(&sym_path, &sym_enc).unwrap();

    let err = verify_bundle(&VerifyBundleRequest {
        bundle_path: sym_path,
        bundle_key: key,
        session_id,
        exam_id: exam_id.clone(),
        candidate_id: candidate_id.clone(),
        expected_order: vec![],
        extract_to: None,
        expected_build_id: None,
        expected_binary_sha256: None,
        allow_dev_bundle: true,
    })
    .unwrap_err();
    assert!(matches!(err, BundleError::UnsafeArchivePath(_)));

    // 2. ZIP entry with Windows drive prefix ("C:evil.py") -> UnsafeArchivePath
    let mut cursor2 = std::io::Cursor::new(Vec::new());
    {
        let mut zip = ZipWriter::new(&mut cursor2);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        zip.start_file("C:evil.py", opts).unwrap();
        zip.write_all(b"evil").unwrap();
        zip.finish().unwrap();
    }
    let drive_enc = encrypt_bundle(&key, &cursor2.into_inner(), &aad).unwrap();
    let drive_path = tmp.path().join("drive.exambundle");
    fs::write(&drive_path, &drive_enc).unwrap();

    let err = verify_bundle(&VerifyBundleRequest {
        bundle_path: drive_path,
        bundle_key: key,
        session_id,
        exam_id,
        candidate_id,
        expected_order: vec![],
        extract_to: None,
        expected_build_id: None,
        expected_binary_sha256: None,
        allow_dev_bundle: true,
    })
    .unwrap_err();
    assert!(matches!(err, BundleError::UnsafeArchivePath(_)));
}

#[test]
fn issue_token_with_required_build_id_roundtrips_through_ed25519_verification() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let keys = init_keys(tmp.path()).expect("init_keys");
    let signing_priv = decode_key_base64(&keys.signing_private_base64).unwrap();
    let signing_pub = decode_key_base64(&keys.signing_public_base64).unwrap();

    let now = sample_time();
    let exam = create_exam(
        CreateExamParams {
            exam_id: "PY202-OFFICIAL".into(),
            title: "Official Python Exam".into(),
            language: ExamLanguage::Python,
            duration_secs: 3600,
            source_filename: None,
            prompt_filename: None,
            prompt_text: None,
            starter_file: None,
            deps_dir: None,
            scheduled_start: None,
            scheduled_end: None,
        },
        now,
    )
    .expect("exam");

    let issued = issue_candidate_token_with_build_id(
        &exam,
        &signing_priv,
        "cand-99",
        "Grace Hopper",
        4,
        Some("OFFICIAL-v0.2.0-abc12345".into()),
        now,
    )
    .expect("issue token with required_build_id");

    assert_eq!(
        issued.payload.required_build_id.as_deref(),
        Some("OFFICIAL-v0.2.0-abc12345")
    );

    let verified =
        verify_signed_token_ed25519(&issued.raw_token, &signing_pub, now + Duration::hours(1))
            .expect("verify EXAM2 token");
    assert_eq!(
        verified.required_build_id.as_deref(),
        Some("OFFICIAL-v0.2.0-abc12345")
    );
}

#[test]
fn verify_bundle_enforces_official_release_build_sha256sums_and_rejects_local_ai_and_gpu_anomalies() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let keys = init_keys(&tmp.path().join("keys")).unwrap();
    let bundle_priv = decode_key_base64(&keys.bundle_private_base64).unwrap();
    let bundle_pub = decode_key_base64(&keys.bundle_public_base64).unwrap();

    let session_id = Uuid::new_v4();
    let exam_id = "PY202-SEC".to_string();
    let candidate_id = "stu-99".to_string();
    let sol_bytes = b"print('clean')\n".to_vec();
    let files = vec![ManifestFileEntry {
        relative_path: "solution.py".into(),
        size_bytes: sol_bytes.len() as u64,
        sha256: sha256_hex(&sol_bytes),
    }];
    let good_audit = build_valid_audit_jsonl(
        session_id,
        &[AuditEventKind::SessionCreated, AuditEventKind::SessionSubmitted],
    );

    // 1. UNOFFICIAL-DEV-BUILD / debug profile rejected by default, allowed with --allow-dev-bundle
    let mut unofficial_manifest = sample_attested_manifest(
        session_id,
        &exam_id,
        &candidate_id,
        files.clone(),
        vec!["solution.py".into()],
    );
    unofficial_manifest.build_id = Some("UNOFFICIAL-DEV-BUILD".into());
    unofficial_manifest.build_profile = Some("debug".into());

    let enc_unofficial = build_encrypted_bundle_v2(
        &bundle_pub,
        &unofficial_manifest,
        &[
            ("solution.py".into(), sol_bytes.clone()),
            ("audit.jsonl".into(), good_audit.clone()),
        ],
    )
    .unwrap();
    let unofficial_path = tmp.path().join("unofficial.exambundle");
    fs::write(&unofficial_path, &enc_unofficial).unwrap();

    let err = verify_bundle(&VerifyBundleRequest {
        bundle_path: unofficial_path.clone(),
        bundle_key: bundle_priv,
        session_id,
        exam_id: exam_id.clone(),
        candidate_id: candidate_id.clone(),
        expected_order: vec![],
        extract_to: None,
        expected_build_id: None,
        expected_binary_sha256: None,
        allow_dev_bundle: false,
    })
    .unwrap_err();
    assert!(matches!(err, BundleError::AttestationFailed(_)));

    verify_bundle(&VerifyBundleRequest {
        bundle_path: unofficial_path,
        bundle_key: bundle_priv,
        session_id,
        exam_id: exam_id.clone(),
        candidate_id: candidate_id.clone(),
        expected_order: vec![],
        extract_to: None,
        expected_build_id: None,
        expected_binary_sha256: None,
        allow_dev_bundle: true,
    })
    .expect("unofficial dev bundle passes only with allow_dev_bundle=true");

    // 2. SHA256SUMS-windows.txt parsing & verification (PASS on match, FAIL on mismatch)
    let official_manifest = sample_attested_manifest(
        session_id,
        &exam_id,
        &candidate_id,
        files.clone(),
        vec!["solution.py".into()],
    );
    let enc_official = build_encrypted_bundle_v2(
        &bundle_pub,
        &official_manifest,
        &[
            ("solution.py".into(), sol_bytes.clone()),
            ("audit.jsonl".into(), good_audit.clone()),
        ],
    )
    .unwrap();
    let official_path = tmp.path().join("official.exambundle");
    fs::write(&official_path, &enc_official).unwrap();

    let sums_match_path = tmp.path().join("SHA256SUMS-windows.txt");
    let matching_hash = "A".repeat(64);
    fs::write(
        &sums_match_path,
        format!(
            "{}  exam-cli-windows.exe\n{}  exam-service-windows.exe\n",
            "1".repeat(64),
            matching_hash
        ),
    )
    .unwrap();
    let parsed_hash =
        parse_exam_service_sha256_from_sums(&sums_match_path).expect("parse sha256sums");
    assert_eq!(parsed_hash, "a".repeat(64));

    verify_bundle(&VerifyBundleRequest {
        bundle_path: official_path.clone(),
        bundle_key: bundle_priv,
        session_id,
        exam_id: exam_id.clone(),
        candidate_id: candidate_id.clone(),
        expected_order: vec![],
        extract_to: None,
        expected_build_id: None,
        expected_binary_sha256: Some(parsed_hash),
        allow_dev_bundle: false,
    })
    .expect("matching SHA256SUMS should pass");

    let sums_wrong_path = tmp.path().join("SHA256SUMS-wrong.txt");
    fs::write(
        &sums_wrong_path,
        format!("{}  exam-service-windows.exe\n", "9".repeat(64)),
    )
    .unwrap();
    let wrong_hash = parse_exam_service_sha256_from_sums(&sums_wrong_path).unwrap();
    let err = verify_bundle(&VerifyBundleRequest {
        bundle_path: official_path,
        bundle_key: bundle_priv,
        session_id,
        exam_id: exam_id.clone(),
        candidate_id: candidate_id.clone(),
        expected_order: vec![],
        extract_to: None,
        expected_build_id: None,
        expected_binary_sha256: Some(wrong_hash),
        allow_dev_bundle: false,
    })
    .unwrap_err();
    assert!(matches!(err, BundleError::AttestationFailed(_)));

    // 3. local_ai_detected = true in manifest -> ALWAYS FAIL even with allow_dev_bundle=true
    let mut ai_manifest = official_manifest.clone();
    ai_manifest.local_ai_detected = true;
    let enc_ai = build_encrypted_bundle_v2(
        &bundle_pub,
        &ai_manifest,
        &[
            ("solution.py".into(), sol_bytes.clone()),
            ("audit.jsonl".into(), good_audit.clone()),
        ],
    )
    .unwrap();
    let ai_path = tmp.path().join("local_ai.exambundle");
    fs::write(&ai_path, &enc_ai).unwrap();
    let err = verify_bundle(&VerifyBundleRequest {
        bundle_path: ai_path,
        bundle_key: bundle_priv,
        session_id,
        exam_id: exam_id.clone(),
        candidate_id: candidate_id.clone(),
        expected_order: vec![],
        extract_to: None,
        expected_build_id: None,
        expected_binary_sha256: None,
        allow_dev_bundle: true,
    })
    .unwrap_err();
    assert!(matches!(err, BundleError::AttestationFailed(_)));

    // 4. gpu_anomaly_detected = true in manifest -> ALWAYS FAIL even with allow_dev_bundle=true
    let mut gpu_manifest = official_manifest.clone();
    gpu_manifest.gpu_anomaly_detected = true;
    let enc_gpu = build_encrypted_bundle_v2(
        &bundle_pub,
        &gpu_manifest,
        &[
            ("solution.py".into(), sol_bytes.clone()),
            ("audit.jsonl".into(), good_audit),
        ],
    )
    .unwrap();
    let gpu_path = tmp.path().join("gpu_anomaly.exambundle");
    fs::write(&gpu_path, &enc_gpu).unwrap();
    let err = verify_bundle(&VerifyBundleRequest {
        bundle_path: gpu_path,
        bundle_key: bundle_priv,
        session_id,
        exam_id: exam_id.clone(),
        candidate_id: candidate_id.clone(),
        expected_order: vec![],
        extract_to: None,
        expected_build_id: None,
        expected_binary_sha256: None,
        allow_dev_bundle: true,
    })
    .unwrap_err();
    assert!(matches!(err, BundleError::AttestationFailed(_)));

    // 5. AuditEventKind::LocalAiDetected in audit.jsonl -> ALWAYS FAIL
    let ai_audit = build_valid_audit_jsonl(
        session_id,
        &[AuditEventKind::SessionCreated, AuditEventKind::LocalAiDetected],
    );
    let enc_ai_audit = build_encrypted_bundle_v2(
        &bundle_pub,
        &official_manifest,
        &[
            ("solution.py".into(), sol_bytes.clone()),
            ("audit.jsonl".into(), ai_audit),
        ],
    )
    .unwrap();
    let ai_audit_path = tmp.path().join("ai_audit.exambundle");
    fs::write(&ai_audit_path, &enc_ai_audit).unwrap();
    let err = verify_bundle(&VerifyBundleRequest {
        bundle_path: ai_audit_path,
        bundle_key: bundle_priv,
        session_id,
        exam_id: exam_id.clone(),
        candidate_id: candidate_id.clone(),
        expected_order: vec![],
        extract_to: None,
        expected_build_id: None,
        expected_binary_sha256: None,
        allow_dev_bundle: true,
    })
    .unwrap_err();
    assert!(matches!(err, BundleError::AuditLogInvalid(_)));

    // 6. AuditEventKind::GpuAnomalyDetected in audit.jsonl -> ALWAYS FAIL
    let gpu_audit = build_valid_audit_jsonl(
        session_id,
        &[
            AuditEventKind::SessionCreated,
            AuditEventKind::GpuAnomalyDetected,
        ],
    );
    let enc_gpu_audit = build_encrypted_bundle_v2(
        &bundle_pub,
        &official_manifest,
        &[
            ("solution.py".into(), sol_bytes),
            ("audit.jsonl".into(), gpu_audit),
        ],
    )
    .unwrap();
    let gpu_audit_path = tmp.path().join("gpu_audit.exambundle");
    fs::write(&gpu_audit_path, &enc_gpu_audit).unwrap();
    let err = verify_bundle(&VerifyBundleRequest {
        bundle_path: gpu_audit_path,
        bundle_key: bundle_priv,
        session_id,
        exam_id,
        candidate_id,
        expected_order: vec![],
        extract_to: None,
        expected_build_id: None,
        expected_binary_sha256: None,
        allow_dev_bundle: true,
    })
    .unwrap_err();
    assert!(matches!(err, BundleError::AuditLogInvalid(_)));
}
