//! Core domain types, redacted `AuthMethod` credentials, port-forwarding specs,
//! session descriptions, and error mappings for `oms-tool-ssh`
//! (RFC-0001 v5 §4.2, §4.3, §4.4 Slot 3, R13, R19, B5, Phase 3).

use std::fmt;

use oms_contracts::SecretHandleId;
use oms_sdk::SdkError;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Canonical tool identifier advertised by [`crate::SshTool`].
pub const SSH_TOOL_ID: &str = "ssh";

/// Opaque program handle representing the confined OpenSSH `ssh` client binary.
pub const OPENSSH_CLIENT_HANDLE: &str = "openssh-client";

/// Default SSH TCP port when omitted.
pub const DEFAULT_SSH_PORT: u16 = 22;

/// Maximum allowed length for a session name (matching upstream `MAX_SESSION_NAME`).
pub const MAX_SESSION_NAME_LEN: usize = 128;

/// Default remote command execution timeout in milliseconds (30 seconds).
pub const DEFAULT_EXEC_TIMEOUT_MS: u64 = 30_000;

/// Maximum remote command execution timeout in milliseconds (5 minutes).
pub const MAX_EXEC_TIMEOUT_MS: u64 = 300_000;

/// Default combined stdout/stderr capture limit in bytes (64 KiB).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 64 * 1024;

/// Hard upper bound on combined stdout/stderr capture in bytes (512 KiB).
pub const MAX_OUTPUT_BYTES_CAP: usize = 512 * 1024;

/// Operations supported by [`crate::SshTool`] (`op` field).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SshOp {
    Connect,
    Disconnect,
    List,
    Forward,
    Unforward,
    Exec,
}

impl SshOp {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Connect => "connect",
            Self::Disconnect => "disconnect",
            Self::List => "list",
            Self::Forward => "forward",
            Self::Unforward => "unforward",
            Self::Exec => "exec",
        }
    }
}

/// Authentication binding using exclusively opaque [`SecretHandleId`] handles (RFC-0001 R19).
///
/// Raw private key bytes and raw passwords are never accepted, stored, or echoed.
/// Custom [`fmt::Debug`] and [`fmt::Display`] implementations redact even the opaque
/// [`SecretHandleId`] string so handle identifiers never leak into debug logs or tool output.
#[derive(Clone, PartialEq, Eq)]
pub enum AuthMethod {
    /// Authenticate using an authorized local SSH agent (`SSH_AUTH_SOCK`).
    Agent,
    /// Authenticate using a host-brokered private key identified by an opaque [`SecretHandleId`].
    KeyHandle(SecretHandleId),
    /// Authenticate using a host-brokered password identified by an opaque [`SecretHandleId`].
    PasswordHandle(SecretHandleId),
}

impl AuthMethod {
    /// Public non-sensitive authentication label (`"agent"`, `"key"`, or `"password"`),
    /// matching upstream `SSHSessionInfo["auth"]`.
    pub const fn public_kind(&self) -> &'static str {
        match self {
            Self::Agent => "agent",
            Self::KeyHandle(_) => "key",
            Self::PasswordHandle(_) => "password",
        }
    }

    /// Borrow the underlying opaque [`SecretHandleId`] strictly for internal broker/capability checks.
    pub fn secret_handle(&self) -> Option<&SecretHandleId> {
        match self {
            Self::Agent => None,
            Self::KeyHandle(handle) | Self::PasswordHandle(handle) => Some(handle),
        }
    }
}

impl fmt::Debug for AuthMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Agent => f.write_str("AuthMethod::Agent"),
            Self::KeyHandle(_) => f.write_str("AuthMethod::KeyHandle([REDACTED])"),
            Self::PasswordHandle(_) => f.write_str("AuthMethod::PasswordHandle([REDACTED])"),
        }
    }
}

impl fmt::Display for AuthMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.public_kind())
    }
}

/// Validated remote SSH endpoint (`[user@]host[:port]`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SshEndpoint {
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    pub port: u16,
    /// Whether `port` was explicitly specified (or resolved to a non-default port) for display formatting.
    #[serde(default)]
    pub explicit_port: bool,
}

impl SshEndpoint {
    /// Format `[user@]host[:port]` matching upstream `formatSshAddress`.
    pub fn format_address(&self) -> String {
        let host_part = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let user_prefix = match &self.username {
            Some(username) => format!("{username}@"),
            None => String::new(),
        };
        let port_suffix = if self.explicit_port || self.port != DEFAULT_SSH_PORT {
            format!(":{}", self.port)
        } else {
            String::new()
        };
        format!("{user_prefix}{host_part}{port_suffix}")
    }

    /// Canonical `tcp://host:port` origin used for [`oms_contracts::CapabilitySpec::NetworkConnect`] matching.
    pub fn network_origin(&self) -> String {
        let host_part = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        format!("tcp://{host_part}:{}", self.port)
    }
}

/// Probed remote OS and shell facts (matching upstream `SSHHostInfo`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshHostInfo {
    pub os: String,
    pub shell: String,
    #[serde(default)]
    pub compat_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compat_shell: Option<String>,
}

impl SshHostInfo {
    pub fn linux_bash() -> Self {
        Self {
            os: "linux".to_owned(),
            shell: "bash".to_owned(),
            compat_enabled: false,
            compat_shell: None,
        }
    }

    pub fn windows_compat_bash() -> Self {
        Self {
            os: "windows".to_owned(),
            shell: "cmd".to_owned(),
            compat_enabled: true,
            compat_shell: Some("bash".to_owned()),
        }
    }

    pub fn windows_cmd() -> Self {
        Self {
            os: "windows".to_owned(),
            shell: "cmd".to_owned(),
            compat_enabled: false,
            compat_shell: None,
        }
    }
}

/// Format remote host OS/shell info matching upstream `describeHostInfo`:
/// `"linux/bash"`, `"windows/cmd"`, `"windows/powershell"`, `"windows/bash (compat)"`, or `"probing"`.
pub fn describe_host_info(info: Option<&SshHostInfo>) -> String {
    let Some(info) = info else {
        return "probing".to_owned();
    };
    if info.os == "windows" {
        if info.compat_enabled {
            let compat = info.compat_shell.as_deref().unwrap_or("bash");
            return format!("windows/{compat} (compat)");
        }
        let sh = if info.shell == "powershell" {
            "powershell"
        } else {
            "cmd"
        };
        return format!("windows/{sh}");
    }
    format!("{}/{}", info.os, info.shell)
}

/// Port forward tunnel direction (`-L`, `-R`, `-D`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SshForwardType {
    Local,
    Remote,
    Dynamic,
}

impl SshForwardType {
    pub const fn flag(self) -> &'static str {
        match self {
            Self::Local => "-L",
            Self::Remote => "-R",
            Self::Dynamic => "-D",
        }
    }
}

/// Canonical validated SSH port forward specification (matching upstream `SSHPortForward`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshPortForward {
    #[serde(rename = "type")]
    pub forward_type: SshForwardType,
    pub flag: String,
    pub spec: String,
    pub bind_address: String,
    pub listen_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_port: Option<u16>,
}

/// Public session summary returned by [`crate::SshTool`] (never contains secret handles or raw secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshSessionInfo {
    pub name: String,
    pub address: String,
    pub auth: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_info: Option<SshHostInfo>,
    pub ad_hoc: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forwards: Vec<SshPortForward>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_key_fingerprint: Option<String>,
}

/// Format an [`SshSessionInfo`] summary line matching upstream `describeSession`.
pub fn describe_session(session: &SshSessionInfo) -> String {
    let forwards_suffix = if session.forwards.is_empty() {
        String::new()
    } else {
        let specs = session
            .forwards
            .iter()
            .map(|forward| format!("{} {}", forward.flag, forward.spec))
            .collect::<Vec<_>>()
            .join(", ");
        format!(" · forwards: {specs}")
    };
    let origin_kind = if session.ad_hoc {
        "open session"
    } else {
        "configured host"
    };
    format!(
        "{} → {} · {} auth · {} · {}{}",
        session.name,
        session.address,
        session.auth,
        describe_host_info(session.host_info.as_ref()),
        origin_kind,
        forwards_suffix
    )
}

/// Outcome of a remote command executed over [`crate::SshTransport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshExecOutcome {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
    pub truncated: bool,
}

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
        "UnknownHostKey: host `{host}:{port}` has no pinned entry in verified known_hosts (TOFU disabled; fail-closed)"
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
            SshError::Transport(msg) => SdkError::Internal(msg),
        }
    }
}
