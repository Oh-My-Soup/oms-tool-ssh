//! Validated address of a remote SSH server.

use serde::{Deserialize, Serialize};

/// Default SSH TCP port when omitted.
pub const DEFAULT_SSH_PORT: u16 = 22;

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

    /// Whether both lead to the same server, also with other users.
    pub(crate) fn is_same_host(&self, other: &Self) -> bool {
        self.port == other.port && self.host.eq_ignore_ascii_case(&other.host)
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
