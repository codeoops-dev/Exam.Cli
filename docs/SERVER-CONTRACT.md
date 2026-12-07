# Central Server HTTP/HTTPS API Contract — Exam.Cli

This document specifies the JSON-over-HTTPS contract between **`exam-service`** (the Windows Service) and the **Central Exam Server**.

All endpoints are served under `/api/v1` over **TLS 1.2+ (HTTPS)**. `exam-cli` never communicates with the central server directly.

---

## 1. Common Conventions

### Headers

| Header | Required | Description |
| :--- | :---: | :--- |
| `Content-Type` | Yes (for JSON bodies) | `application/json; charset=utf-8` |
| `Accept` | Yes | `application/json` |
| `X-ExamCli-Client-Version` | Yes | Service semver, e.g., `0.1.0` |
| `X-ExamCli-Machine-Id` | Yes | Stable host identifier (e.g., hashed machine GUID) |
| `Idempotency-Key` | Recommended / Required on mutations | UUID v4 generated per logical operation for safe retries |
| `Authorization` | Per endpoint | `Bearer <session_upload_token>` for post-start session endpoints (`/events`, `/submit`) |

### Standard Error Response Schema

All `4xx` and `5xx` responses return a consistent JSON body:

```json
{
  "error": {
    "code": "TOKEN_ALREADY_CONSUMED",
    "message": "The provided one-time token has already been used.",
    "request_id": "9f3d2a4c-8b1e-4d5f-a6c2-112233445566",
    "retryable": false
  }
}
```

---

## 2. Endpoints

### 2.1 Consume One-Time Token

`POST /api/v1/tokens/consume`

Validates a candidate's single-use exam token and **atomically consumes it**. Returns the exam metadata, starter bundle location/checksum, server encryption public key (for encrypting the final submission), and a scoped session bearer token for subsequent service-to-server calls.

#### Request Body

```json
{
  "token": "EXM-2026-9F4K-82LM-Q7ZP",
  "candidate_id": "student-40123456",
  "machine_id": "sha256:8c7e1a...f04b",
  "windows_user": "LAB\\student01",
  "client_timestamp_utc": "2026-12-07T08:00:00Z"
}
```

#### Response (`200 OK`)

```json
{
  "session_id": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
  "exam": {
    "exam_id": "CS201-MIDTERM-2026",
    "title": "Data Structures Midterm (C#)",
    "duration_secs": 5400,
    "allowed_files": ["Exam.cs", "Helpers.cs", "README.txt"],
    "allow_recovery": true,
    "allow_early_submit": true
  },
  "starter_bundle": {
    "url": "https://exam.example.edu/api/v1/exams/CS201-MIDTERM-2026/starter-bundle",
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "size_bytes": 4096,
    "format": "zip"
  },
  "encryption": {
    "algorithm": "AES-256-GCM",
    "key_wrap_algorithm": "RSA-OAEP-SHA256",
    "key_id": "exam-key-2026-q4",
    "public_key_pem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----"
  },
  "session_auth": {
    "bearer_token": "eyJhbGciOiJFUzI1NiIs...",
    "expires_at": "2026-12-07T12:00:00Z"
  },
  "server_time_utc": "2026-12-07T08:00:01Z"
}
```

#### Status Codes

| Status | Error Code | Meaning |
| :--- | :--- | :--- |
| `200 OK` | — | Token validated and atomically consumed. |
| `400 Bad Request` | `INVALID_TOKEN_FORMAT` | Malformed token or missing required fields. |
| `401 Unauthorized` | `INVALID_TOKEN` | Token does not exist or has expired before use. |
| `409 Conflict` | `TOKEN_ALREADY_CONSUMED` | Token was already consumed by this or another machine. |
| `429 Too Many Requests` | `RATE_LIMITED` | Too many invalid token attempts from this workstation. |
| `503 Service Unavailable` | `SERVER_UNAVAILABLE` | Temporary server outage (safe to retry if not yet consumed). |

> **Idempotency:** If the client retries with the **same `Idempotency-Key` and `machine_id`** within a short window (e.g., 60s) due to a network drop after the server committed consumption, the server should return the original `200 OK` payload rather than `409 Conflict`.

---

### 2.2 Download Starter Bundle

`GET /api/v1/exams/{exam_id}/starter-bundle`

Downloads the initial exam workspace archive (e.g., containing `Exam.cs`, template project files, or instructions).

#### Request Headers
- `Authorization: Bearer <session_auth.bearer_token>`

#### Response (`200 OK`)
- `Content-Type: application/zip` (or `application/octet-stream`)
- `X-Content-SHA256: <hex-encoded SHA-256>`
- `Content-Length: <bytes>`
- Body: Raw starter bundle archive bytes.

#### Client Verification Rules
1. `exam-service` computes the SHA-256 digest of the downloaded bytes and verifies it matches **both** `starter_bundle.sha256` from `/tokens/consume` and `X-Content-SHA256`.
2. On checksum mismatch, the download is discarded, an integrity audit event is logged, and the session is not transitioned to `Running`.
3. Archive extraction rejects any entry with path traversal (`..`), absolute paths, or symlinks.

#### Status Codes
- `200 OK`: Bundle returned.
- `401 Unauthorized` / `403 Forbidden`: Invalid or expired session bearer token.
- `404 Not Found`: Exam or starter bundle not found.

---

### 2.3 Sync Audit Events (Optional)

`POST /api/v1/sessions/{session_id}/events`

Uploads batches of tamper-evident session lifecycle and security audit events to the central server for live proctoring dashboards or post-exam forensics.

#### Request Headers
- `Authorization: Bearer <session_auth.bearer_token>`
- `Idempotency-Key: <uuid>`

#### Request Body

```json
{
  "session_id": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
  "events": [
    {
      "sequence": 1,
      "timestamp_utc": "2026-12-07T08:00:02Z",
      "kind": "SessionStarted",
      "detail": "Workspace provisioned and timer started",
      "prev_hash": "0000000000000000000000000000000000000000000000000000000000000000",
      "entry_hash": "a1b2c3d4..."
    },
    {
      "sequence": 2,
      "timestamp_utc": "2026-12-07T09:30:00Z",
      "kind": "SessionExpired",
      "detail": "Authoritative service timer reached ends_at",
      "prev_hash": "a1b2c3d4...",
      "entry_hash": "e5f60718..."
    }
  ]
}
```

#### Response (`202 Accepted`)

```json
{
  "session_id": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
  "accepted_count": 2,
  "highest_sequence": 2
}
```

#### Status Codes
- `202 Accepted`: Batch accepted (duplicates by `sequence` are ignored idempotently).
- `401 Unauthorized`: Invalid bearer token.
- `404 Not Found`: Unknown `session_id`.
- `422 Unprocessable Entity`: Invalid event schema or broken hash chain.

---

### 2.4 Submit Encrypted Final Bundle

`POST /api/v1/sessions/{session_id}/submit`

Uploads the candidate's encrypted final exam bundle along with its integrity metadata and wrapped encryption key.

#### Request Headers
- `Authorization: Bearer <session_auth.bearer_token>`
- `Idempotency-Key: <uuid>`
- `Content-Type: multipart/form-data` (or `application/json` with base64 payload for small bundles; `multipart/form-data` is recommended for larger projects).

#### Multipart Form Fields
1. `metadata` (`application/json`):
```json
{
  "session_id": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
  "exam_id": "CS201-MIDTERM-2026",
  "candidate_id": "student-40123456",
  "final_state": "Expired",
  "started_at_utc": "2026-12-07T08:00:02Z",
  "ended_at_utc": "2026-12-07T09:30:00Z",
  "manifest_sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  "bundle_sha256": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
  "encryption": {
    "algorithm": "AES-256-GCM",
    "key_id": "exam-key-2026-q4",
    "wrapped_dek_base64": "MIIBIjANBgkqhkiG9w0B...",
    "nonce_base64": "9xK2mP7qR4sT1vW8"
  }
}
```
2. `bundle` (`application/octet-stream`): The raw AES-256-GCM encrypted bundle file (`<session_id>.enc`).

#### Response (`200 OK` or `201 Created`)

```json
{
  "session_id": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
  "receipt_id": "rcpt-20261207-004819",
  "verified_bundle_sha256": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
  "received_at_utc": "2026-12-07T09:30:03Z",
  "status": "ACCEPTED"
}
```

#### Status Codes
- `200 OK` / `201 Created`: Bundle received, `bundle_sha256` verified, and persisted on server.
- `400 Bad Request`: Checksum mismatch between `metadata.bundle_sha256` and uploaded `bundle` bytes.
- `401 Unauthorized`: Invalid or expired bearer token.
- `409 Conflict`: A different bundle hash was already finalized for this `session_id` (same hash + same `Idempotency-Key` returns `200 OK` idempotently).
- `413 Payload Too Large`: Bundle exceeds server size limit.
- `5xx`: Transient server error — client retains bundle in offline queue and retries.

---

## 3. Idempotency & Offline Resilience Behavior

Exam labs frequently experience temporary network drops or intentionally disconnect workstations after exam start:

1. **Offline Execution After Start:** Once `POST /tokens/consume` and `GET /starter-bundle` succeed, **no network connectivity is required** during the exam. The service manages timing, workspace locking, and encryption completely offline.
2. **Durable Local Finalization First:** Before attempting `POST /sessions/{session_id}/submit`, `exam-service` writes the encrypted bundle and submission metadata atomically to `C:\ProgramData\ExamCli\bundles\pending\`.
3. **Exponential Backoff Retry Queue:** If the server is unreachable or returns `429`/`5xx`, the submission remains in the pending queue. `exam-service` retries automatically with exponential backoff + jitter (e.g., 15s, 30s, 60s, up to 15 minutes) across service restarts until a `200`/`201` receipt is obtained.
4. **Manual Offline Collection Fallback:** Because the encrypted bundle and metadata are durably stored in `C:\ProgramData\ExamCli\bundles\` (readable by `Administrators`), a proctor can still collect the encrypted `.enc` file via USB/management tool if network connectivity is permanently lost.
5. **Audit Event Queue:** Unsent audit events remain in `C:\ProgramData\ExamCli\logs\` and are flushed opportunistically when connectivity is restored.
