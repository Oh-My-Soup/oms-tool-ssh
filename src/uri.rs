//! `ssh://<session-name>/<path>` (and single-hop `/ssh:[user@]host[#port]:<path>` TRAMP)
//! internal URI parser and session resolver (faithful to upstream `ssh/remote-path.ts`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{
    endpoint::{DEFAULT_SSH_PORT, SshEndpoint},
    error::SshError,
    security::{
        parse_port_str, parse_ssh_destination, validate_no_control_chars, validate_session_name,
        validate_ssh_host, validate_ssh_user,
    },
    ssh_config::SshConfigFile,
};

/// Parsed syntax of an `ssh://` URI or single-hop `/ssh:` TRAMP path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedSshUri {
    pub raw_authority: String,
    pub host_or_session: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    pub remote_path: String,
    pub home_relative: bool,
}

/// Resolved SSH location binding a session/endpoint to a decoded remote path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedSshLocation {
    pub session_name: String,
    pub endpoint: SshEndpoint,
    pub remote_path: String,
    pub home_relative: bool,
    /// Optional validated `ProxyJump` hops resolved from `~/.ssh/config`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proxy_jump: Vec<SshEndpoint>,
}

fn percent_decode(input: &str) -> Result<String, SshError> {
    let mut remaining = input.as_bytes();
    let mut out = Vec::with_capacity(remaining.len());
    while let Some((&byte, tail)) = remaining.split_first() {
        if byte == b'%' {
            let [high_digit, low_digit, after_escape @ ..] = tail else {
                return Err(SshError::InvalidArgument(format!(
                    "truncated percent-escape in SSH URI `{input}`"
                )));
            };
            let hi = hex_val(*high_digit).ok_or_else(|| {
                SshError::InvalidArgument(format!("invalid percent-escape in `{input}`"))
            })?;
            let lo = hex_val(*low_digit).ok_or_else(|| {
                SshError::InvalidArgument(format!("invalid percent-escape in `{input}`"))
            })?;
            let decoded_byte = (hi << 4) | lo;
            if decoded_byte == 0 {
                return Err(SshError::OptionInjectionBlocked(
                    "percent-encoded NUL byte (%00) is forbidden in SSH URI".to_owned(),
                ));
            }
            out.push(decoded_byte);
            remaining = after_escape;
        } else {
            out.push(byte);
            remaining = tail;
        }
    }
    let decoded = String::from_utf8(out).map_err(|error| {
        SshError::InvalidArgument(format!(
            "SSH URI percent-decoding produced non-UTF-8: {error}"
        ))
    })?;
    // Run full C0/C1/ESC/Unicode-Bidi validation AFTER percent-decoding so `%1b`, `%0a`,
    // `%c2%85`, and `%e2%80%ae` cannot smuggle control characters past pre-decode checks!
    validate_no_control_chars(&decoded, "decoded SSH URI")?;
    Ok(decoded)
}

const fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Parse an `ssh://<session-or-host>/<absolute-path>` URI (or single-hop `/ssh:host:/path` TRAMP string).
pub fn parse_ssh_uri(input: &str) -> Result<ParsedSshUri, SshError> {
    validate_no_control_chars(input, "SSH URI")?;

    if let Some(after_prefix) = input
        .strip_prefix("/ssh:")
        .or_else(|| input.strip_prefix("/SSH:"))
    {
        return parse_tramp_ssh(after_prefix); // after `/ssh:`
    }

    let rest = input
        .strip_prefix("ssh://")
        .or_else(|| input.strip_prefix("SSH://"))
        .ok_or_else(|| {
            SshError::InvalidArgument(format!(
                "expected `ssh://<session-or-host>/<absolute-path>`, got `{input}`"
            ))
        })?;

    if rest.contains('?') {
        return Err(SshError::InvalidArgument(
            "ssh:// does not support URL query strings (`?`); percent-encode literal `?` as `%3F`"
                .to_owned(),
        ));
    }
    if rest.contains('#') {
        return Err(SshError::InvalidArgument(
            "ssh:// does not support URL fragments (`#`); percent-encode literal `#` as `%23`"
                .to_owned(),
        ));
    }

    let (authority_encoded, raw_pathname) = rest
        .find('/')
        .and_then(|slash_idx| rest.split_at_checked(slash_idx))
        .ok_or_else(|| {
            SshError::InvalidArgument(format!(
                "ssh:// URI `{input}` requires an explicit absolute path starting with `/`"
            ))
        })?;

    if authority_encoded.is_empty() {
        return Err(SshError::InvalidArgument(
            "ssh:// requires a session name or host authority".to_owned(),
        ));
    }

    // Check for forbidden password in userinfo BEFORE percent-decoding so encoded session names stay distinct.
    if let Some((userinfo, _)) = authority_encoded.rsplit_once('@') {
        if userinfo.is_empty() {
            return Err(SshError::InvalidArgument(
                "ssh:// URI contains empty username before `@`".to_owned(),
            ));
        }
        if userinfo.contains(':') {
            return Err(SshError::RawSecretRejected(
                "ssh:// forbids embedding passwords in URLs (R19); open a named session with opaque SecretHandleId instead"
                    .to_owned(),
            ));
        }
    }

    let decoded_authority = percent_decode(authority_encoded)?;
    validate_session_name(&decoded_authority)?;

    // Determine whether authority carries explicit literal `user@` or `:port` markers vs an encoded session name.
    let (username, host_or_session, port) = if authority_encoded.contains('@')
        || (authority_encoded.contains(':') && !authority_encoded.ends_with(']'))
    {
        let dest = parse_ssh_destination(&decoded_authority)?;
        (dest.username, dest.host, dest.port)
    } else {
        let host = validate_ssh_host(&decoded_authority)?;
        (None, host, None)
    };

    // Home-relative check happens on raw pathname BEFORE percent-decoding (`/ %7E /` stays literal!).
    let home_relative = raw_pathname == "/~" || raw_pathname.starts_with("/~/");
    if raw_pathname.starts_with("/~") && !home_relative {
        return Err(SshError::InvalidArgument(
            "ssh:// named-user `/~user` paths are unsupported; use `/~/` for the connected account's HOME"
                .to_owned(),
        ));
    }

    let decoded_path = percent_decode(raw_pathname)?;
    if !decoded_path.starts_with('/') {
        return Err(SshError::InvalidArgument(
            "ssh:// requires an absolute path starting with `/`".to_owned(),
        ));
    }

    let remote_path = if home_relative {
        // Strip leading `/~` -> `""` or `"/subpath"` relative to remote `$HOME`.
        let tail = decoded_path.strip_prefix("/~").ok_or_else(|| {
            SshError::InvalidArgument(format!(
                "home-relative SSH path `{decoded_path}` must start with `/~`"
            ))
        })?;
        if tail.is_empty() {
            "~".to_owned()
        } else {
            format!("~{tail}")
        }
    } else {
        decoded_path
    };

    Ok(ParsedSshUri {
        raw_authority: decoded_authority,
        host_or_session,
        username,
        port,
        remote_path,
        home_relative,
    })
}

fn parse_tramp_ssh(after_prefix: &str) -> Result<ParsedSshUri, SshError> {
    let mut in_brackets = false;
    let mut split_parts = None;
    for (idx, ch) in after_prefix.char_indices() {
        match ch {
            '[' => {
                if in_brackets {
                    return Err(SshError::InvalidArgument(
                        "nested `[` in TRAMP SSH authority".to_owned(),
                    ));
                }
                in_brackets = true;
            }
            ']' => {
                if !in_brackets {
                    return Err(SshError::InvalidArgument(
                        "unmatched `]` in TRAMP SSH authority".to_owned(),
                    ));
                }
                in_brackets = false;
            }
            ':' if !in_brackets => {
                split_parts = after_prefix.get(..idx).zip(after_prefix.get(idx + 1..));
                break;
            }
            _ => {}
        }
    }
    let (authority, remote_raw) = split_parts.ok_or_else(|| {
        SshError::InvalidArgument(
            "malformed TRAMP SSH path; expected `/ssh:[user@]host[#port]:/path`".to_owned(),
        )
    })?;
    if in_brackets {
        return Err(SshError::InvalidArgument(
            "unclosed `[` in TRAMP SSH authority".to_owned(),
        ));
    }

    if authority.contains('|') {
        return Err(SshError::InvalidArgument(
            "TRAMP multi-hop (`|`) paths are unsupported".to_owned(),
        ));
    }

    let (username, host_and_port) = match authority.split_once('@') {
        Some((user, rest)) => {
            if user.contains(':') || rest.contains('@') {
                return Err(SshError::RawSecretRejected(
                    "passwords or multiple `@` markers are forbidden in TRAMP SSH paths".to_owned(),
                ));
            }
            (Some(validate_ssh_user(user)?), rest)
        }
        None => (None, authority),
    };

    let (host_str, port) = match host_and_port.split_once('#') {
        Some((host_part, port_part)) => (host_part, Some(parse_port_str(port_part, "TRAMP")?)),
        None => (host_and_port, None),
    };
    let host = validate_ssh_host(host_str)?;
    let home_relative = !remote_raw.starts_with('/');
    if remote_raw.starts_with('~') && remote_raw != "~" && !remote_raw.starts_with("~/") {
        return Err(SshError::InvalidArgument(
            "TRAMP named-user `~user` home paths are unsupported".to_owned(),
        ));
    }

    let canonical_auth = format!(
        "{}{}{}",
        username
            .as_deref()
            .map_or_default(|user| format!("{user}@")),
        host,
        port.map_or_default(|number| format!(":{number}"))
    );

    Ok(ParsedSshUri {
        raw_authority: canonical_auth,
        host_or_session: host,
        username,
        port,
        remote_path: if remote_raw.is_empty() {
            "~".to_owned()
        } else {
            remote_raw.to_owned()
        },
        home_relative,
    })
}

/// Resolve an `ssh://` URI against open session endpoints and an optional `~/.ssh/config`.
pub fn resolve_ssh_uri(
    input: &str,
    open_sessions: &BTreeMap<String, SshEndpoint>,
    ssh_config: Option<&SshConfigFile>,
) -> Result<ResolvedSshLocation, SshError> {
    let parsed = parse_ssh_uri(input)?;

    // 1. Direct match against an open named session without user/port overrides.
    if parsed.username.is_none() && parsed.port.is_none() {
        if let Some(ep) = open_sessions
            .get(&parsed.raw_authority)
            .or_else(|| open_sessions.get(&parsed.host_or_session))
        {
            let proxy_jump =
                resolve_open_session_proxy_jump(ssh_config, &parsed.host_or_session, ep)?;
            return Ok(ResolvedSshLocation {
                session_name: parsed.raw_authority.clone(),
                endpoint: ep.clone(),
                remote_path: parsed.remote_path,
                home_relative: parsed.home_relative,
                proxy_jump,
            });
        }
    } else if open_sessions.contains_key(&parsed.raw_authority) {
        // Exact match when the session's own default name is `user@host:port`.
        let ep = &open_sessions[&parsed.raw_authority];
        let proxy_jump = resolve_open_session_proxy_jump(ssh_config, &parsed.host_or_session, ep)?;
        return Ok(ResolvedSshLocation {
            session_name: parsed.raw_authority.clone(),
            endpoint: ep.clone(),
            remote_path: parsed.remote_path,
            home_relative: parsed.home_relative,
            proxy_jump,
        });
    } else if open_sessions.contains_key(&parsed.host_or_session) {
        return Err(SshError::InvalidArgument(format!(
            "ssh:// user/port overrides are not allowed for open session `{}`; use `ssh://{}/...`",
            parsed.host_or_session, parsed.host_or_session
        )));
    }

    // 2. Fall back to ~/.ssh/config resolution or literal host endpoint.
    let cfg_resolved = match ssh_config {
        Some(cfg) => cfg.resolve_checked(&parsed.host_or_session)?,
        None => crate::ssh_config::ResolvedHostConfig::default(),
    };
    let host = match cfg_resolved.hostname {
        Some(hostname) => validate_ssh_host(&hostname)?,
        None => parsed.host_or_session.clone(),
    };
    let username = parsed.username.or(cfg_resolved.user);
    let explicit_port = parsed.port.is_some() || cfg_resolved.port.is_some();
    let port = parsed
        .port
        .or(cfg_resolved.port)
        .unwrap_or(DEFAULT_SSH_PORT);

    Ok(ResolvedSshLocation {
        session_name: parsed.raw_authority,
        endpoint: SshEndpoint {
            host,
            username,
            port,
            explicit_port,
        },
        remote_path: parsed.remote_path,
        home_relative: parsed.home_relative,
        proxy_jump: cfg_resolved.proxy_jump,
    })
}

fn resolve_open_session_proxy_jump(
    ssh_config: Option<&SshConfigFile>,
    session_alias: &str,
    endpoint: &SshEndpoint,
) -> Result<Vec<SshEndpoint>, SshError> {
    let Some(cfg) = ssh_config else {
        return Ok(Vec::new());
    };
    let by_alias = cfg.resolve_checked(session_alias)?;
    let alias_matches_endpoint = by_alias
        .hostname
        .as_deref()
        .is_none_or(|hn| hn.eq_ignore_ascii_case(&endpoint.host));
    if alias_matches_endpoint && !by_alias.proxy_jump.is_empty() {
        return Ok(by_alias.proxy_jump);
    }
    Ok(cfg.resolve_checked(&endpoint.host)?.proxy_jump)
}
