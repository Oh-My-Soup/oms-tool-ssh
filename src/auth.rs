//! Authentication methods that hold opaque credential handles, never raw secrets.

use std::fmt;

use oms_contracts::SecretHandleId;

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
