//! Port forward specifications: parsing them and checking them against the forward policy.

use oms_contracts::CapabilitySpec;
use serde::{Deserialize, Serialize};

use super::{
    capability_grants::verify_network_connect_capability, control_chars::validate_no_control_chars,
    destination::parse_port_str, identifiers::validate_ssh_host,
};
use crate::error::SshError;

/// Policy flags governing SSH port-forward validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PortForwardPolicy {
    /// Allow binding local/remote forward listeners on non-loopback addresses (e.g. `0.0.0.0`).
    /// Defaults to `false` (fail-closed).
    pub allow_non_loopback_binds: bool,
    /// Allow binding forward listeners on privileged ports `< 1024`.
    /// Defaults to `false` (fail-closed).
    pub allow_privileged_ports: bool,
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

impl SshPortForward {
    /// Host and port that a local forward reaches from the server. `None` for loopback targets and
    /// other kinds of forward. An IPv6 host has brackets.
    pub(crate) fn remote_target(&self) -> Option<(String, u16)> {
        let (host, port) = (self.target_host.as_deref()?, self.target_port?);
        if self.forward_type != SshForwardType::Local || is_loopback_host(host) {
            return None;
        }
        let bare = host
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .unwrap_or(host);
        let host = if bare.contains(':') {
            format!("[{bare}]")
        } else {
            bare.to_owned()
        };
        Some((host, port))
    }
}

/// Structured port-forward parameters matching upstream `SshParams`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructuredForwardInput {
    pub forward_type: Option<SshForwardType>,
    pub local_port: Option<u16>,
    pub local_host: Option<String>,
    pub remote_port: Option<u16>,
    pub remote_host: Option<String>,
}

fn format_forward_host(raw: &str) -> Result<String, SshError> {
    let trimmed = raw.trim();
    let effective = if trimmed.is_empty() {
        "127.0.0.1"
    } else {
        trimmed
    };
    let bare = validate_ssh_host(effective)?;
    if bare.contains(':') {
        Ok(format!("[{bare}]"))
    } else {
        Ok(bare)
    }
}

fn split_forward_tokens(spec: &str) -> Result<Vec<String>, SshError> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_brackets = false;
    for ch in spec.chars() {
        match ch {
            '[' => {
                if in_brackets {
                    return Err(SshError::InvalidArgument(
                        "nested `[` in port forward specification".to_owned(),
                    ));
                }
                in_brackets = true;
                cur.push(ch);
            }
            ']' => {
                if !in_brackets {
                    return Err(SshError::InvalidArgument(
                        "unmatched `]` in port forward specification".to_owned(),
                    ));
                }
                in_brackets = false;
                cur.push(ch);
            }
            ':' if !in_brackets => {
                tokens.push(std::mem::take(&mut cur));
            }
            _ => cur.push(ch),
        }
    }
    if in_brackets {
        return Err(SshError::InvalidArgument(
            "unclosed `[` in port forward specification".to_owned(),
        ));
    }
    tokens.push(cur);
    Ok(tokens)
}

/// Parse a shorthand port-forward string (e.g. `"8080:127.0.0.1:80"`, `"L:8080:localhost:80"`,
/// `"R:9000:localhost:3000"`, `"D:1080"`, `"-D 127.0.0.1:1080"`), matching upstream `parsePortForward`.
pub fn parse_port_forward_str(
    input: &str,
    default_type: SshForwardType,
) -> Result<SshPortForward, SshError> {
    validate_no_control_chars(input, "port forward spec")?;
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(SshError::InvalidArgument(
            "port forward specification must not be empty".to_owned(),
        ));
    }

    let (fwd_type, rest_raw) = if let Some(rest) = trimmed
        .strip_prefix("-L")
        .or_else(|| trimmed.strip_prefix("-l"))
    {
        (SshForwardType::Local, rest.trim())
    } else if let Some(rest) = trimmed
        .strip_prefix("-R")
        .or_else(|| trimmed.strip_prefix("-r"))
    {
        (SshForwardType::Remote, rest.trim())
    } else if let Some(rest) = trimmed
        .strip_prefix("-D")
        .or_else(|| trimmed.strip_prefix("-d"))
    {
        (SshForwardType::Dynamic, rest.trim())
    } else if let Some((prefix, after)) = trimmed.split_once(':') {
        match prefix.to_ascii_lowercase().as_str() {
            "l" | "local" => (SshForwardType::Local, after.trim()),
            "r" | "remote" => (SshForwardType::Remote, after.trim()),
            "d" | "dynamic" => (SshForwardType::Dynamic, after.trim()),
            _ => (default_type, trimmed),
        }
    } else {
        (default_type, trimmed)
    };

    let parts = split_forward_tokens(rest_raw)?;
    match fwd_type {
        SshForwardType::Dynamic => match parts.as_slice() {
            [port_str] => {
                let listen_port = parse_port_str(port_str, "dynamic listen")?;
                let bind_address = "127.0.0.1".to_owned();
                Ok(SshPortForward {
                    forward_type: SshForwardType::Dynamic,
                    flag: "-D".to_owned(),
                    spec: format!("{bind_address}:{listen_port}"),
                    bind_address,
                    listen_port,
                    target_host: None,
                    target_port: None,
                })
            }
            [bind_raw, port_str] => {
                let bind_address = format_forward_host(bind_raw)?;
                let listen_port = parse_port_str(port_str, "dynamic listen")?;
                Ok(SshPortForward {
                    forward_type: SshForwardType::Dynamic,
                    flag: "-D".to_owned(),
                    spec: format!("{bind_address}:{listen_port}"),
                    bind_address,
                    listen_port,
                    target_host: None,
                    target_port: None,
                })
            }
            _ => Err(SshError::InvalidArgument(format!(
                "invalid dynamic SSH forward `{input}`: expected `[bind_address:]port` (e.g. `D:1080`)"
            ))),
        },

        SshForwardType::Local | SshForwardType::Remote => {
            let flag = fwd_type.flag().to_owned();
            match parts.as_slice() {
                [lport_str, thost_raw, tport_str] => {
                    let listen_port = parse_port_str(lport_str, "listen")?;
                    let bind_address = "127.0.0.1".to_owned();
                    let target_host = format_forward_host(thost_raw)?;
                    let target_port = parse_port_str(tport_str, "target")?;
                    Ok(SshPortForward {
                        forward_type: fwd_type,
                        flag,
                        spec: format!("{bind_address}:{listen_port}:{target_host}:{target_port}"),
                        bind_address,
                        listen_port,
                        target_host: Some(target_host),
                        target_port: Some(target_port),
                    })
                }
                [bind_raw, lport_str, thost_raw, tport_str] => {
                    let bind_address = format_forward_host(bind_raw)?;
                    let listen_port = parse_port_str(lport_str, "listen")?;
                    let target_host = format_forward_host(thost_raw)?;
                    let target_port = parse_port_str(tport_str, "target")?;
                    Ok(SshPortForward {
                        forward_type: fwd_type,
                        flag,
                        spec: format!("{bind_address}:{listen_port}:{target_host}:{target_port}"),
                        bind_address,
                        listen_port,
                        target_host: Some(target_host),
                        target_port: Some(target_port),
                    })
                }
                _ => Err(SshError::InvalidArgument(format!(
                    "invalid SSH port forward `{input}`: expected `[bind_address:]port:host:hostport`"
                ))),
            }
        }
    }
}

/// Parse a structured [`StructuredForwardInput`] into a canonical [`SshPortForward`].
pub fn parse_port_forward_structured(
    input: &StructuredForwardInput,
    default_type: SshForwardType,
) -> Result<SshPortForward, SshError> {
    let fwd_type = input.forward_type.unwrap_or(default_type);
    match fwd_type {
        SshForwardType::Dynamic => {
            let local_port = input.local_port.ok_or_else(|| {
                SshError::InvalidArgument(
                    "dynamic SSH port forward (-D) requires `local_port`".to_owned(),
                )
            })?;
            if local_port == 0 {
                return Err(SshError::InvalidArgument(
                    "dynamic SSH `local_port` must be 1..=65535".to_owned(),
                ));
            }
            let bind_address =
                format_forward_host(input.local_host.as_deref().unwrap_or("127.0.0.1"))?;
            Ok(SshPortForward {
                forward_type: SshForwardType::Dynamic,
                flag: "-D".to_owned(),
                spec: format!("{bind_address}:{local_port}"),
                bind_address,
                listen_port: local_port,
                target_host: None,
                target_port: None,
            })
        }
        SshForwardType::Local => {
            let local_port = input.local_port.ok_or_else(|| {
                SshError::InvalidArgument(
                    "local SSH port forward (-L) requires both `local_port` and `remote_port`"
                        .to_owned(),
                )
            })?;
            let remote_port = input.remote_port.ok_or_else(|| {
                SshError::InvalidArgument(
                    "local SSH port forward (-L) requires both `local_port` and `remote_port`"
                        .to_owned(),
                )
            })?;
            if local_port == 0 || remote_port == 0 {
                return Err(SshError::InvalidArgument(
                    "SSH port numbers must be 1..=65535".to_owned(),
                ));
            }
            let local_host =
                format_forward_host(input.local_host.as_deref().unwrap_or("127.0.0.1"))?;
            let remote_host =
                format_forward_host(input.remote_host.as_deref().unwrap_or("127.0.0.1"))?;
            Ok(SshPortForward {
                forward_type: SshForwardType::Local,
                flag: "-L".to_owned(),
                spec: format!("{local_host}:{local_port}:{remote_host}:{remote_port}"),
                bind_address: local_host,
                listen_port: local_port,
                target_host: Some(remote_host),
                target_port: Some(remote_port),
            })
        }
        SshForwardType::Remote => {
            let local_port = input.local_port.ok_or_else(|| {
                SshError::InvalidArgument(
                    "remote SSH port forward (-R) requires both `local_port` and `remote_port`"
                        .to_owned(),
                )
            })?;
            let remote_port = input.remote_port.ok_or_else(|| {
                SshError::InvalidArgument(
                    "remote SSH port forward (-R) requires both `local_port` and `remote_port`"
                        .to_owned(),
                )
            })?;
            if local_port == 0 || remote_port == 0 {
                return Err(SshError::InvalidArgument(
                    "SSH port numbers must be 1..=65535".to_owned(),
                ));
            }
            let local_host =
                format_forward_host(input.local_host.as_deref().unwrap_or("127.0.0.1"))?;
            let remote_host =
                format_forward_host(input.remote_host.as_deref().unwrap_or("127.0.0.1"))?;
            Ok(SshPortForward {
                forward_type: SshForwardType::Remote,
                flag: "-R".to_owned(),
                spec: format!("{remote_host}:{remote_port}:{local_host}:{local_port}"),
                bind_address: remote_host,
                listen_port: remote_port,
                target_host: Some(local_host),
                target_port: Some(local_port),
            })
        }
    }
}

/// Returns `true` if `addr` is strictly a loopback address (`127.0.0.1`, `localhost`, `::1`, `[::1]`).
pub fn is_loopback_host(addr: &str) -> bool {
    matches!(
        addr.trim().to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "::1" | "[::1]"
    )
}

/// Enforce port-forward security policy:
/// - Rejects non-loopback `bind_address` (`0.0.0.0`, `[::]`, external interfaces) unless granted.
/// - Rejects privileged `listen_port < 1024` unless granted.
/// - Validates `NetworkConnect` capability when `-L` forwards to a non-loopback third-party target host.
pub fn enforce_port_forward_policy(
    forward: &SshPortForward,
    policy: PortForwardPolicy,
    enforce_capabilities: bool,
    granted_capabilities: &[CapabilitySpec],
) -> Result<(), SshError> {
    if !policy.allow_non_loopback_binds && !is_loopback_host(&forward.bind_address) {
        return Err(SshError::CapabilityDenied(format!(
            "port forward `{} {}` binds non-loopback address `{}`; only loopback binds (127.0.0.1 / ::1 / localhost) are permitted unless explicitly granted",
            forward.flag, forward.spec, forward.bind_address
        )));
    }

    if !policy.allow_privileged_ports && forward.listen_port < 1024 {
        return Err(SshError::CapabilityDenied(format!(
            "port forward `{} {}` listens on privileged port {} (< 1024), which is denied unless explicitly granted",
            forward.flag, forward.spec, forward.listen_port
        )));
    }

    if enforce_capabilities && forward.forward_type == SshForwardType::Local {
        if let (Some(target_host), Some(target_port)) = (&forward.target_host, forward.target_port)
        {
            if !is_loopback_host(target_host) {
                let bare_target = target_host
                    .strip_prefix('[')
                    .and_then(|rest| rest.strip_suffix(']'))
                    .unwrap_or(target_host);
                verify_network_connect_capability(bare_target, target_port, granted_capabilities)?;
            }
        }
    }

    Ok(())
}
