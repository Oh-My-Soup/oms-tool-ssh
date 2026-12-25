//! Typed errors of the SSH tool and their mapping to [`SdkError`].

use oms_sdk::{SdkError, sanitize_terminal_text};
use oms_wire::WireError;
use thiserror::Error;

/// Typed security, validation, host-key, and transport errors inside `oms-tool-ssh`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SshError {
    #[error("invalid SSH argument: {0}")]
    InvalidArgument(String),

    #[error("SSH session not found: {0}")]
    NotFound(String),

    #[error("SSH option/command injection blocked: {0}")]
    OptionInjectionBlocked(String),

    #[error("dangerous SSH config directive rejected: {0}")]
    DangerousConfigDirective(String),

    #[error("raw secret or credential leak blocked (R19): {0}")]
    RawSecretRejected(String),

    #[error(
        "UnknownHostKey: host `{host}:{port}` has no pinned entry in known_hosts. New hosts are never trusted automatically: the user must check the host key and add it, for example by connecting once with `ssh`"
    )]
    UnknownHostKey { host: String, port: u16 },

    #[error("RevokedHostKey: host `{host}:{port}` matched a @revoked entry in known_hosts")]
    RevokedHostKey { host: String, port: u16 },

    #[error(
        "HostKeyMismatch: MITM or key change detected for `{host}:{port}` (expected {expected:?}, presented {presented})"
    )]
    HostKeyMismatch {
        host: String,
        port: u16,
        expected: Vec<String>,
        presented: String,
    },

    #[error("SSH capability or port-forward policy denied: {0}")]
    CapabilityDenied(String),

    #[error("SSH operation cancelled: {0}")]
    Cancelled(String),

    #[error("SSH transport error: {0}")]
    Transport(String),

    /// A remote command did not end in time. It may still run.
    #[error("SSH command timed out: {0}")]
    TimedOut(String),

    /// The connection ended while a remote command ran. It may still run.
    #[error("SSH connection lost: {0}")]
    ConnectionLost(String),

    /// A compare-and-swap (CAS) remote file update observed a different SHA-256 digest.
    #[error(
        "CAS hash mismatch for remote path `{path}` (expected {expected}, actual {actual:?}); remote file was not modified"
    )]
    CasHashMismatch {
        path: String,
        expected: String,
        actual: Option<String>,
    },
}

impl From<SshError> for SdkError {
    fn from(err: SshError) -> Self {
        match err {
            SshError::InvalidArgument(msg) => SdkError::InvalidArgument(msg),
            SshError::NotFound(msg) => SdkError::NotFound(msg),
            SshError::OptionInjectionBlocked(msg)
            | SshError::DangerousConfigDirective(msg)
            | SshError::RawSecretRejected(msg)
            | SshError::CapabilityDenied(msg) => SdkError::CapabilityDenied(msg),
            host_err @ (SshError::UnknownHostKey { .. }
            | SshError::RevokedHostKey { .. }
            | SshError::HostKeyMismatch { .. }) => SdkError::CapabilityDenied(host_err.to_string()),
            SshError::Cancelled(msg) => SdkError::Cancelled(msg),
            // It can quote the error output of the remote host.
            SshError::Transport(msg) => SdkError::Internal(sanitize_terminal_text(&msg)),
            SshError::TimedOut(msg) => SdkError::TimedOut(sanitize_terminal_text(&msg)),
            SshError::ConnectionLost(msg) => {
                SdkError::ConnectionLost(WireError::ConnectionClosed(sanitize_terminal_text(&msg)))
            }
            cas_err @ SshError::CasHashMismatch { .. } => {
                SdkError::FenceConflict(sanitize_terminal_text(&cas_err.to_string()))
            }
        }
    }
}
