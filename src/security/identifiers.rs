//! Validation of host names, user names and session names.

use super::control_chars::validate_no_control_chars;
use crate::error::SshError;

/// Maximum allowed length for a session name (matching upstream `MAX_SESSION_NAME`).
pub const MAX_SESSION_NAME_LEN: usize = 128;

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
