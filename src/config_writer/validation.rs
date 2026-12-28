//! Fail-closed field validators for `ssh.json` host entries blocking option injection,
//! dangerous OpenSSH directives, `%`-token expansion, and plaintext credentials.

use std::collections::BTreeSet;

use base64::Engine as _;

use super::{
    MAX_DESCRIPTION_LEN, MAX_HOST_ALIAS_LEN, MAX_PATH_VALUE_LEN, MAX_TAG_LEN, MAX_TAGS_PER_HOST,
    SshConfigWriterError,
};
use crate::{
    error::SshError,
    security::{validate_no_control_chars, validate_ssh_host, validate_ssh_user},
};

/// Dangerous OpenSSH directive keys normalized to lowercase ASCII without `_`, `-`, or spaces.
///
/// Checked strictly against structured JSON keys (top-level and host-entry keys), never by
/// substring-scanning ordinary hostnames, paths, descriptions, or tags.
const FORBIDDEN_DIRECTIVE_KEYS: &[&str] = &[
    "proxycommand",
    "localcommand",
    "permitlocalcommand",
    "remotecommand",
    "knownhostscommand",
    "pkcs11provider",
    "securitykeyprovider",
    "matchexec",
    "match",
    "include",
];

/// Field keys indicating plaintext credentials or secret material that must never be stored.
const FORBIDDEN_CREDENTIAL_KEYS: &[&str] = &[
    "password",
    "passwd",
    "pass",
    "passphrase",
    "secret",
    "secretkey",
    "privatekey",
    "rawkey",
    "token",
    "accesstoken",
    "authtoken",
    "apikey",
    "credential",
    "credentials",
];

/// Strictly validate a host alias suitable for `ssh.json`.
pub fn validate_host_alias(raw: &str) -> Result<(), SshConfigWriterError> {
    if raw.is_empty() {
        return Err(SshConfigWriterError::InvalidAlias(
            "host alias must not be empty".to_owned(),
        ));
    }
    reject_raw_credential_text(raw, "SSH host alias")?;
    validate_no_control_chars(raw, "SSH host alias")
        .map_err(|err| SshConfigWriterError::OptionInjectionBlocked(err.to_string()))?;
    if raw.starts_with('-') || raw.trim_start().starts_with('-') {
        return Err(SshConfigWriterError::OptionInjectionBlocked(format!(
            "host alias `{raw}` must not start with `-`"
        )));
    }
    if raw.contains('%') {
        return Err(SshConfigWriterError::OptionInjectionBlocked(format!(
            "host alias `{raw}` must not contain OpenSSH `%` tokens"
        )));
    }
    if raw.chars().any(char::is_whitespace) {
        return Err(SshConfigWriterError::OptionInjectionBlocked(
            "host alias must not contain whitespace".to_owned(),
        ));
    }
    if raw.len() > MAX_HOST_ALIAS_LEN {
        return Err(SshConfigWriterError::InvalidAlias(format!(
            "host alias exceeds {MAX_HOST_ALIAS_LEN} bytes"
        )));
    }
    if raw.starts_with('.') {
        return Err(SshConfigWriterError::InvalidAlias(format!(
            "host alias `{raw}` must not start with `.`"
        )));
    }
    if !raw
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
    {
        return Err(SshConfigWriterError::OptionInjectionBlocked(format!(
            "host alias `{raw}` contains forbidden characters"
        )));
    }
    Ok(())
}

pub(super) fn validate_host_address(raw: &str) -> Result<(), SshConfigWriterError> {
    if raw.is_empty() {
        return Err(SshConfigWriterError::InvalidHost(
            "hostname must not be empty".to_owned(),
        ));
    }
    reject_raw_credential_text(raw, "SSH host")?;
    if let Some((userinfo, _rest)) = raw.split_once('@') {
        if userinfo.contains(':') {
            return Err(SshConfigWriterError::RawCredentialRejected(
                "embedded `user:password@host` credentials are forbidden in `host`".to_owned(),
            ));
        }
    }
    validate_no_control_chars(raw, "SSH host")
        .map_err(|err| SshConfigWriterError::OptionInjectionBlocked(err.to_string()))?;
    if raw.starts_with('-') || raw.trim_start().starts_with('-') {
        return Err(SshConfigWriterError::OptionInjectionBlocked(format!(
            "hostname `{raw}` must not start with `-`"
        )));
    }
    if raw.contains('%') {
        return Err(SshConfigWriterError::OptionInjectionBlocked(format!(
            "hostname `{raw}` must not contain OpenSSH `%` tokens"
        )));
    }
    let canonical = validate_ssh_host(raw).map_err(map_host_ssh_error)?;
    if canonical.contains(':') {
        canonical.parse::<std::net::Ipv6Addr>().map_err(|_| {
            SshConfigWriterError::InvalidHost(format!("invalid IPv6 address `{raw}`"))
        })?;
    } else if canonical.starts_with('.') || canonical.contains("..") {
        return Err(SshConfigWriterError::InvalidHost(format!(
            "hostname `{raw}` contains invalid dot segments"
        )));
    }
    Ok(())
}

pub(super) fn validate_username_field(raw: &str) -> Result<(), SshConfigWriterError> {
    if raw.is_empty() {
        return Err(SshConfigWriterError::InvalidUsername(
            "username must not be empty".to_owned(),
        ));
    }
    reject_raw_credential_text(raw, "SSH username")?;
    validate_no_control_chars(raw, "SSH username")
        .map_err(|err| SshConfigWriterError::OptionInjectionBlocked(err.to_string()))?;
    if raw.starts_with('-') || raw.trim_start().starts_with('-') {
        return Err(SshConfigWriterError::OptionInjectionBlocked(format!(
            "username `{raw}` must not start with `-`"
        )));
    }
    if raw.contains('%') {
        return Err(SshConfigWriterError::OptionInjectionBlocked(format!(
            "username `{raw}` must not contain OpenSSH `%` tokens"
        )));
    }
    validate_ssh_user(raw).map(|_| ()).map_err(|err| match err {
        SshError::OptionInjectionBlocked(msg) => SshConfigWriterError::OptionInjectionBlocked(msg),
        other => SshConfigWriterError::InvalidUsername(other.to_string()),
    })
}

pub(super) fn validate_config_path_field(
    raw: &str,
    field: &'static str,
) -> Result<(), SshConfigWriterError> {
    if raw.is_empty() {
        return Err(SshConfigWriterError::InvalidPathField {
            field,
            reason: "path must not be empty".to_owned(),
        });
    }
    if raw.len() > MAX_PATH_VALUE_LEN {
        return Err(SshConfigWriterError::InvalidPathField {
            field,
            reason: format!("path exceeds {MAX_PATH_VALUE_LEN} bytes"),
        });
    }
    reject_raw_credential_text(raw, field)?;
    validate_no_control_chars(raw, field)
        .map_err(|err| SshConfigWriterError::OptionInjectionBlocked(err.to_string()))?;
    if raw.starts_with('-') || raw.trim_start().starts_with('-') {
        return Err(SshConfigWriterError::OptionInjectionBlocked(format!(
            "`{field}` must not start with `-`"
        )));
    }
    if raw.chars().any(char::is_whitespace) {
        return Err(SshConfigWriterError::OptionInjectionBlocked(format!(
            "`{field}` must not contain whitespace"
        )));
    }
    if raw.contains('%') {
        return Err(SshConfigWriterError::OptionInjectionBlocked(format!(
            "`{field}` must not contain OpenSSH `%` tokens"
        )));
    }
    if raw.starts_with('~') && !raw.starts_with("~/") {
        return Err(SshConfigWriterError::InvalidPathField {
            field,
            reason: "only `~/` home-relative paths are allowed (named `~user` paths are rejected)"
                .to_owned(),
        });
    }
    if raw.ends_with('/') || raw.ends_with('\\') || raw.split(['/', '\\']).next_back() == Some(".")
    {
        return Err(SshConfigWriterError::InvalidPathField {
            field,
            reason: "path must point to a file, not a directory".to_owned(),
        });
    }
    for ch in raw.chars() {
        if matches!(
            ch,
            ';' | '|'
                | '&'
                | '$'
                | '`'
                | '('
                | ')'
                | '{'
                | '}'
                | '<'
                | '>'
                | '!'
                | '*'
                | '?'
                | '\''
                | '"'
                | '#'
                | '='
        ) || (!cfg!(windows) && ch == '\\')
        {
            return Err(SshConfigWriterError::OptionInjectionBlocked(format!(
                "`{field}` contains forbidden metacharacter `{ch}`"
            )));
        }
    }
    for component in raw.split(['/', '\\']) {
        if component == ".." {
            return Err(SshConfigWriterError::OptionInjectionBlocked(format!(
                "`{field}` must not contain `..` path traversal components"
            )));
        }
    }
    Ok(())
}

pub(super) fn validate_sha256_fingerprint(raw: &str) -> Result<(), SshConfigWriterError> {
    let _canonical = canonicalize_sha256_fingerprint(raw)?;
    Ok(())
}

pub(super) fn canonicalize_sha256_fingerprint(raw: &str) -> Result<String, SshConfigWriterError> {
    const MAX_FINGERPRINT_LEN: usize = "SHA256:".len() + 44;

    if raw.is_empty() {
        return Err(SshConfigWriterError::InvalidFingerprint(
            "host_key_fingerprint must not be empty".to_owned(),
        ));
    }
    if raw.len() > MAX_FINGERPRINT_LEN {
        return Err(SshConfigWriterError::InvalidFingerprint(format!(
            "host_key_fingerprint exceeds canonical length of {MAX_FINGERPRINT_LEN} bytes"
        )));
    }
    reject_raw_credential_text(raw, "host_key_fingerprint")?;
    validate_no_control_chars(raw, "host_key_fingerprint")
        .map_err(|err| SshConfigWriterError::OptionInjectionBlocked(err.to_string()))?;
    if raw.chars().any(char::is_whitespace) || raw.contains('%') || raw.starts_with('-') {
        return Err(SshConfigWriterError::OptionInjectionBlocked(
            "host_key_fingerprint contains forbidden characters".to_owned(),
        ));
    }
    let Some(encoded) = raw.strip_prefix("SHA256:") else {
        return Err(SshConfigWriterError::InvalidFingerprint(
            "host_key_fingerprint must start with `SHA256:`".to_owned(),
        ));
    };
    let unpadded = match encoded.len() {
        43 if !encoded.contains('=') => encoded,
        44 => {
            let Some(head) = encoded.strip_suffix('=') else {
                return Err(SshConfigWriterError::InvalidFingerprint(
                    "44-character SHA256 fingerprint must end with a single `=` pad".to_owned(),
                ));
            };
            if head.contains('=') {
                return Err(SshConfigWriterError::InvalidFingerprint(
                    "SHA256 fingerprint contains invalid `=` padding".to_owned(),
                ));
            }
            head
        }
        _ => {
            return Err(SshConfigWriterError::InvalidFingerprint(
                "SHA256 fingerprint must be 43 unpadded (or 44 single-padded) base64 characters"
                    .to_owned(),
            ));
        }
    };
    let decoded = base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(unpadded)
        .map_err(|err| {
            SshConfigWriterError::InvalidFingerprint(format!("invalid base64 fingerprint: {err}"))
        })?;
    if decoded.len() != 32 {
        return Err(SshConfigWriterError::InvalidFingerprint(
            "SHA256 host_key_fingerprint must decode to exactly 32 bytes".to_owned(),
        ));
    }
    Ok(format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(decoded)
    ))
}

pub(super) fn validate_description_field(raw: &str) -> Result<(), SshConfigWriterError> {
    if raw.len() > MAX_DESCRIPTION_LEN {
        return Err(SshConfigWriterError::InvalidMetadata {
            field: "description",
            reason: format!("exceeds {MAX_DESCRIPTION_LEN} bytes"),
        });
    }
    reject_raw_credential_text(raw, "description")?;
    validate_no_control_chars(raw, "description")
        .map_err(|err| SshConfigWriterError::OptionInjectionBlocked(err.to_string()))?;
    if contains_openssh_percent_token(raw) {
        return Err(SshConfigWriterError::OptionInjectionBlocked(
            "description must not contain OpenSSH `%` expansion tokens".to_owned(),
        ));
    }
    if raw.contains("$(") || raw.contains("${") {
        return Err(SshConfigWriterError::OptionInjectionBlocked(
            "description must not contain shell expansion sequences".to_owned(),
        ));
    }
    for ch in raw.chars() {
        if matches!(ch, '`' | ';' | '|' | '&' | '<' | '>' | '\\') {
            return Err(SshConfigWriterError::OptionInjectionBlocked(format!(
                "description contains forbidden shell metacharacter `{ch}`"
            )));
        }
    }
    Ok(())
}

pub(super) fn validate_tags_field(tags: &[String]) -> Result<(), SshConfigWriterError> {
    if tags.len() > MAX_TAGS_PER_HOST {
        return Err(SshConfigWriterError::InvalidMetadata {
            field: "tags",
            reason: format!("exceeds maximum of {MAX_TAGS_PER_HOST} tags"),
        });
    }
    let mut seen = BTreeSet::new();
    for tag in tags {
        if tag.is_empty() || tag.len() > MAX_TAG_LEN {
            return Err(SshConfigWriterError::InvalidMetadata {
                field: "tags",
                reason: format!("each tag must be 1..={MAX_TAG_LEN} bytes"),
            });
        }
        validate_no_control_chars(tag, "tag")
            .map_err(|err| SshConfigWriterError::OptionInjectionBlocked(err.to_string()))?;
        reject_raw_credential_text(tag, "tag")?;
        if tag.starts_with('-') || tag.contains('%') || tag.chars().any(char::is_whitespace) {
            return Err(SshConfigWriterError::OptionInjectionBlocked(format!(
                "tag `{tag}` contains forbidden option/token characters"
            )));
        }
        if !tag
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | ':'))
        {
            return Err(SshConfigWriterError::OptionInjectionBlocked(format!(
                "tag `{tag}` contains forbidden characters"
            )));
        }
        if !seen.insert(tag.as_str()) {
            return Err(SshConfigWriterError::InvalidMetadata {
                field: "tags",
                reason: format!("duplicate tag `{tag}`"),
            });
        }
    }
    Ok(())
}

pub(super) fn normalize_identifier_ascii(raw: &str) -> String {
    let mut normalized = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            normalized.push(ch.to_ascii_lowercase());
        }
    }
    normalized
}

pub(super) fn reject_dangerous_directives(
    structured_key: &str,
    field: &str,
) -> Result<(), SshConfigWriterError> {
    let compact = normalize_identifier_ascii(structured_key);
    if FORBIDDEN_DIRECTIVE_KEYS.contains(&compact.as_str()) {
        return Err(SshConfigWriterError::DangerousDirectiveRejected(format!(
            "`{field}` contains forbidden SSH directive `{compact}`"
        )));
    }
    Ok(())
}

pub(super) fn is_forbidden_credential_key(key: &str) -> bool {
    let compact = normalize_identifier_ascii(key);
    FORBIDDEN_CREDENTIAL_KEYS.contains(&compact.as_str())
}

pub(super) fn reject_raw_credential_text(
    raw: &str,
    field: &str,
) -> Result<(), SshConfigWriterError> {
    let upper = raw.to_ascii_uppercase();
    if upper.contains("-----BEGIN")
        || upper.contains("PRIVATE KEY")
        || upper.contains("OPENSSH PRIVATE KEY")
    {
        return Err(SshConfigWriterError::RawCredentialRejected(format!(
            "`{field}` appears to contain raw private key material"
        )));
    }
    let lower = raw.to_ascii_lowercase();
    if lower.contains("password=")
        || lower.contains("password:")
        || lower.contains("passwd=")
        || lower.contains("passphrase=")
        || lower.contains("passphrase:")
        || lower.contains("sshpass")
    {
        return Err(SshConfigWriterError::RawCredentialRejected(format!(
            "`{field}` appears to contain plaintext password or passphrase material"
        )));
    }
    Ok(())
}

pub(super) fn map_host_ssh_error(error: SshError) -> SshConfigWriterError {
    match error {
        SshError::OptionInjectionBlocked(msg) => SshConfigWriterError::OptionInjectionBlocked(msg),
        SshError::DangerousConfigDirective(msg) => {
            SshConfigWriterError::DangerousDirectiveRejected(msg)
        }
        SshError::RawSecretRejected(msg) => SshConfigWriterError::RawCredentialRejected(msg),
        other => SshConfigWriterError::InvalidHost(other.to_string()),
    }
}

fn contains_openssh_percent_token(raw: &str) -> bool {
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '%' {
            if let Some(next) = chars.next() {
                if next.is_ascii_alphabetic() || next == '%' || next == '{' {
                    return true;
                }
            }
        }
    }
    false
}
