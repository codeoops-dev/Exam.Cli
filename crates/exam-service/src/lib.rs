//! Background Windows Service implementation for **Exam.Cli**.
//!
//! Coordinates the authoritative exam lifecycle, independent expiration timer,
//! Windows Named Pipe IPC server, tamper-evident audit logging, atomic state
//! persistence, and AES-256-GCM encrypted submission bundling.

pub mod coordinator;
pub mod ipc;
pub mod platform;
pub mod security;
pub mod service;
pub mod storage;
