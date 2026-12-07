use std::fmt;

use serde::{Deserialize, Serialize};

/// Current wire protocol version spoken by this crate.
pub const CURRENT_PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::new(1, 0);

/// Default Windows Named Pipe path used for IPC between `exam-cli` and `exam-service`.
pub const DEFAULT_PIPE_NAME: &str = r"\\.\pipe\ExamCliService";

/// Default Linux Unix Domain Socket path used for IPC between `exam-cli` and `exam-service`.
pub const DEFAULT_LINUX_SOCKET_PATH: &str = "/run/exam-cli/service.sock";

/// Default macOS Unix Domain Socket path used for IPC between `exam-cli` and `exam-service`.
pub const DEFAULT_MACOS_SOCKET_PATH: &str = "/var/run/exam-cli/service.sock";

/// Returns the platform-appropriate default IPC endpoint path.
pub const fn default_ipc_endpoint() -> &'static str {
    #[cfg(windows)]
    {
        DEFAULT_PIPE_NAME
    }
    #[cfg(target_os = "macos")]
    {
        DEFAULT_MACOS_SOCKET_PATH
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        DEFAULT_LINUX_SOCKET_PATH
    }
}

/// Semantic major.minor version for the Exam.Cli IPC wire protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ProtocolVersion {
    pub major: u16,
    pub minor: u16,
}

impl ProtocolVersion {
    /// Creates a new protocol version.
    pub const fn new(major: u16, minor: u16) -> Self {
        Self { major, minor }
    }

    /// Returns `true` if `self` and `other` can safely exchange messages.
    ///
    /// Compatibility rules:
    /// - Major version `0` requires an exact `major` and `minor` match.
    /// - Major version `>= 1` requires the same `major` version; minor versions are
    ///   treated as wire-compatible within the same major series.
    pub const fn is_compatible_with(&self, other: &ProtocolVersion) -> bool {
        if self.major == 0 || other.major == 0 {
            self.major == other.major && self.minor == other.minor
        } else {
            self.major == other.major
        }
    }
}

impl Default for ProtocolVersion {
    fn default() -> Self {
        CURRENT_PROTOCOL_VERSION
    }
}

impl fmt::Display for ProtocolVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}
