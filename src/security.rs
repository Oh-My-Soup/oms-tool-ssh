//! SSH security hardening: zero option-injection / command-injection validators,
//! destination & port-forward parsers, loopback/privileged-port enforcement, and
//! `NetworkConnect` / `SecretUse` capability checks (RFC-0001 v5 §4.3, R19, B5).

use oms_contracts::{CapabilitySpec, NetworkProtocol, SecretHandleId};

use crate::types::{
    DEFAULT_SSH_PORT, MAX_SESSION_NAME_LEN, SshError, SshForwardType, SshPortForward,
};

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

/// Parsed `[user@]host[:port]` destination components.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDestination {
    pub host: String,
    pub username: Option<String>,
    pub port: Option<u16>,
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

fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

/// Reject NUL, raw ESC, C0/C1 control characters, and Unicode bidirectional overrides.
pub fn validate_no_control_chars(value: &str, field: &str) -> Result<(), SshError> {
    for ch in value.chars() {
        let cp = ch as u32;
        if ch == '\0' {
            return Err(SshError::OptionInjectionBlocked(format!(
                "{field} contains forbidden NUL byte"
            )));
        }
        if ch == '\x1b' {
            return Err(SshError::OptionInjectionBlocked(format!(
                "{field} contains forbidden ESC escape sequence"
            )));
        }
        if is_bidi_control(ch) {
            return Err(SshError::OptionInjectionBlocked(format!(
                "{field} contains forbidden Unicode bidirectional control U+{cp:04X}"
            )));
        }
        if cp < 0x20 || cp == 0x7f || (0x80..=0x9f).contains(&cp) {
            return Err(SshError::OptionInjectionBlocked(format!(
                "{field} contains forbidden control character U+{cp:04X}"
            )));
        }
    }
    Ok(())
}

/// Strictly validate an SSH hostname, IPv4/IPv6 literal, or host alias.
///
/// Blocks option injection (`-oProxyCommand=...`, `-F...`, `--...`), whitespace, control
/// characters, and shell/URI metacharacters. Returns the canonical bare hostname (stripping
/// outer `[` `]` from IPv6 literals after verifying IPv6 character syntax).
pub fn validate_ssh_host(raw: &str) -> Result<String, SshError> {
    validate_no_control_chars(raw, "SSH host")?;
    if raw.is_empty() {
        return Err(SshError::InvalidArgument(
            "SSH host must not be empty".to_owned(),
        ));
    }
    if raw.starts_with('-') || raw.trim_start().starts_with('-') {
        return Err(SshError::OptionInjectionBlocked(format!(
            "SSH host `{raw}` starts with `-` (potential option injection such as -oProxyCommand)"
        )));
    }
    if raw.chars().any(char::is_whitespace) {
        return Err(SshError::OptionInjectionBlocked(
            "SSH host must not contain whitespace".to_owned(),
        ));
    }
    if raw.len() > 253 {
        return Err(SshError::InvalidArgument(
            "SSH host exceeds 253 characters".to_owned(),
        ));
    }

    // Handle bracketed or unbracketed IPv6 literal (`[::1]` or `::1` or `2001:db8::1`).
    let candidate = if let Some(inner) = raw
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    {
        if inner.is_empty() || inner.starts_with('-') {
            return Err(SshError::OptionInjectionBlocked(
                "invalid bracketed IPv6 SSH host".to_owned(),
            ));
        }
        if !inner
            .chars()
            .all(|ch| ch.is_ascii_hexdigit() || ch == ':' || ch == '.')
            || !inner.contains(':')
        {
            return Err(SshError::InvalidArgument(format!(
                "invalid bracketed IPv6 literal `{raw}`"
            )));
        }
        return Ok(inner.to_owned());
    } else {
        raw
    };

    if candidate.contains(':') {
        // Unbracketed IPv6 literal must contain >= 2 colons and only hex digits / colons / dots.
        let colon_count = candidate.bytes().filter(|&byte| byte == b':').count();
        if colon_count >= 2
            && candidate
                .chars()
                .all(|ch| ch.is_ascii_hexdigit() || ch == ':' || ch == '.')
        {
            return Ok(candidate.to_owned());
        }
        return Err(SshError::InvalidArgument(format!(
            "invalid colon in SSH host `{raw}`"
        )));
    }

    if !candidate
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
    {
        return Err(SshError::OptionInjectionBlocked(format!(
            "SSH host `{raw}` contains forbidden metacharacters"
        )));
    }

    Ok(candidate.to_owned())
}

/// Strictly validate an SSH login username.
///
/// Rejects leading `-` (`-oProxyCommand=...`), whitespace, control characters, and shell metacharacters.
pub fn validate_ssh_user(raw: &str) -> Result<String, SshError> {
    validate_no_control_chars(raw, "SSH user")?;
    if raw.is_empty() {
        return Err(SshError::InvalidArgument(
            "SSH username must not be empty".to_owned(),
        ));
    }
    if raw.starts_with('-') || raw.trim_start().starts_with('-') {
        return Err(SshError::OptionInjectionBlocked(format!(
            "SSH username `{raw}` starts with `-` (potential option injection)"
        )));
    }
    if raw.chars().any(char::is_whitespace) {
        return Err(SshError::OptionInjectionBlocked(
            "SSH username must not contain whitespace".to_owned(),
        ));
    }
    if raw.len() > 64 {
        return Err(SshError::InvalidArgument(
            "SSH username exceeds 64 characters".to_owned(),
        ));
    }
    if !raw
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
    {
        return Err(SshError::OptionInjectionBlocked(format!(
            "SSH username `{raw}` contains forbidden characters"
        )));
    }
    Ok(raw.to_owned())
}

/// Strictly validate a logical SSH session name (used in `name`, `ssh://<name>/...`, and `exec`).
pub fn validate_session_name(raw: &str) -> Result<String, SshError> {
    validate_no_control_chars(raw, "SSH session name")?;
    if raw.is_empty() {
        return Err(SshError::InvalidArgument(
            "SSH session name must not be empty".to_owned(),
        ));
    }
    if raw.starts_with('-') || raw.trim_start().starts_with('-') {
        return Err(SshError::OptionInjectionBlocked(format!(
            "SSH session name `{raw}` must not start with `-`"
        )));
    }
    if raw.len() > MAX_SESSION_NAME_LEN {
        return Err(SshError::InvalidArgument(format!(
            "SSH session name exceeds {MAX_SESSION_NAME_LEN} characters"
        )));
    }
    if raw
        .chars()
        .any(|ch| ch.is_whitespace() || matches!(ch, '/' | '\\' | '?' | '#'))
    {
        return Err(SshError::InvalidArgument(format!(
            "SSH session name `{raw}` must not contain whitespace, slashes, `?`, or `#`"
        )));
    }
    if !raw.chars().all(|ch| {
        ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | '@' | ':' | '[' | ']')
    }) {
        return Err(SshError::OptionInjectionBlocked(format!(
            "SSH session name `{raw}` contains forbidden metacharacters"
        )));
    }
    Ok(raw.to_owned())
}

/// Parse and validate a `[user@]host[:port]` SSH destination string.
pub fn parse_ssh_destination(raw: &str) -> Result<ParsedDestination, SshError> {
    validate_no_control_chars(raw, "SSH destination")?;
    if raw.is_empty() {
        return Err(SshError::InvalidArgument(
            "SSH destination must not be empty".to_owned(),
        ));
    }
    if raw.starts_with('-') || raw.trim_start().starts_with('-') {
        return Err(SshError::OptionInjectionBlocked(format!(
            "SSH destination `{raw}` starts with `-` (option injection blocked)"
        )));
    }
    if raw.chars().any(char::is_whitespace) {
        return Err(SshError::OptionInjectionBlocked(
            "SSH destination must not contain whitespace".to_owned(),
        ));
    }

    let (username, rest) = match raw.rsplit_once('@') {
        Some(("", _)) => {
            return Err(SshError::InvalidArgument(format!(
                "invalid SSH destination `{raw}`: empty username before `@`"
            )));
        }
        Some((user_raw, after_at)) => {
            if user_raw.contains(':') || user_raw.contains('@') {
                return Err(SshError::RawSecretRejected(
                    "passwords or multi-hop `@` authorities are forbidden in SSH destination strings"
                        .to_owned(),
                ));
            }
            let validated_user = validate_ssh_user(user_raw)?;
            (Some(validated_user), after_at)
        }
        None => (None, raw),
    };

    if rest.is_empty() {
        return Err(SshError::InvalidArgument(format!(
            "invalid SSH destination `{raw}`: missing host"
        )));
    }

    let (host_part, port) = if let Some(after_open) = rest.strip_prefix('[') {
        let (ipv6, remainder) = after_open
            .find(']')
            .and_then(|close_idx| rest.split_at_checked(close_idx + 2))
            .ok_or_else(|| {
                SshError::InvalidArgument(format!(
                    "invalid SSH destination `{raw}`: unclosed IPv6 `[` bracket"
                ))
            })?;
        let parsed_port = if remainder.is_empty() {
            None
        } else if let Some(port_str) = remainder.strip_prefix(':') {
            Some(parse_port_str(port_str, "destination")?)
        } else {
            return Err(SshError::InvalidArgument(format!(
                "invalid trailing characters after IPv6 literal in `{raw}`"
            )));
        };
        (ipv6, parsed_port)
    } else if let Some((host_slice, port_slice)) = rest.rsplit_once(':') {
        if host_slice.contains(':') {
            // Multiple colons without brackets -> unbracketed IPv6 literal with no port.
            (rest, None)
        } else {
            let parsed_port = parse_port_str(port_slice, "destination")?;
            (host_slice, Some(parsed_port))
        }
    } else {
        (rest, None)
    };

    let host = validate_ssh_host(host_part)?;
    Ok(ParsedDestination {
        host,
        username,
        port,
    })
}

pub fn parse_port_str(raw: &str, label: &str) -> Result<u16, SshError> {
    if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(SshError::InvalidArgument(format!(
            "invalid SSH {label} port `{raw}`: must be an integer 1..=65535"
        )));
    }
    let port: u16 = raw.parse().map_err(|_| {
        SshError::InvalidArgument(format!("SSH {label} port `{raw}` out of range 1..=65535"))
    })?;
    if port == 0 {
        return Err(SshError::InvalidArgument(format!(
            "SSH {label} port must be between 1 and 65535 (0 is forbidden)"
        )));
    }
    Ok(port)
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

/// Verify that `(resolved_host, resolved_port)` is authorized by an explicit
/// [`CapabilitySpec::NetworkConnect`] grant (`protocol == Tcp`).
pub fn verify_network_connect_capability(
    resolved_host: &str,
    resolved_port: u16,
    granted_capabilities: &[CapabilitySpec],
) -> Result<(), SshError> {
    let bare = resolved_host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(resolved_host);
    let host_fmt = if bare.contains(':') {
        format!("[{bare}]")
    } else {
        bare.to_owned()
    };

    let expected_tcp = format!("tcp://{host_fmt}:{resolved_port}");
    let expected_ssh = format!("ssh://{host_fmt}:{resolved_port}");
    let expected_bare = format!("{host_fmt}:{resolved_port}");
    let expected_default_host =
        (resolved_port == DEFAULT_SSH_PORT).then(|| format!("tcp://{host_fmt}"));
    let wildcard_port = format!("tcp://*:{resolved_port}");

    let allowed = granted_capabilities.iter().any(|cap| match cap {
        CapabilitySpec::NetworkConnect {
            origin,
            protocol: NetworkProtocol::Tcp,
            ..
        } => {
            origin.eq_ignore_ascii_case(&expected_tcp)
                || origin.eq_ignore_ascii_case(&expected_ssh)
                || origin.eq_ignore_ascii_case(&expected_bare)
                || expected_default_host
                    .as_deref()
                    .is_some_and(|expected| origin.eq_ignore_ascii_case(expected))
                || origin == &wildcard_port
                || origin == "tcp://*:*"
        }
        _ => false,
    });

    if !allowed {
        return Err(SshError::CapabilityDenied(format!(
            "NetworkConnect capability not granted for SSH destination `{expected_tcp}`"
        )));
    }
    Ok(())
}

/// Optionally verify [`CapabilitySpec::SecretUse`] when `require_secret_use_cap` is enabled.
pub fn verify_secret_use_capability(
    secret_handle: &SecretHandleId,
    destination_origin: &str,
    granted_capabilities: &[CapabilitySpec],
) -> Result<(), SshError> {
    let allowed = granted_capabilities.iter().any(|cap| match cap {
        CapabilitySpec::SecretUse {
            secret_handle: granted_handle,
            destination_origin: granted_origin,
            ..
        } => {
            granted_handle == secret_handle
                && (granted_origin.eq_ignore_ascii_case(destination_origin)
                    || granted_origin == "*")
        }
        _ => false,
    });

    if !allowed {
        return Err(SshError::CapabilityDenied(format!(
            "SecretUse capability not granted for destination `{destination_origin}`"
        )));
    }
    Ok(())
}
