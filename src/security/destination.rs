//! Parser for `[user@]host[:port]` destinations and port numbers.

use super::{
    control_chars::validate_no_control_chars,
    identifiers::{validate_ssh_host, validate_ssh_user},
};
use crate::error::SshError;

/// Parsed `[user@]host[:port]` destination components.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDestination {
    pub host: String,
    pub username: Option<String>,
    pub port: Option<u16>,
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
