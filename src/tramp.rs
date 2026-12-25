//! Strict `ssh://` and single-hop TRAMP (`/ssh:[user@]host[#port]:/path`) path parser and
//! validator rejecting control characters, path traversal (`..`), shell metacharacters, and
//! embedded credentials (R19, CS-34, CS-37).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{
    endpoint::{DEFAULT_SSH_PORT, SshEndpoint},
    error::SshError,
    security::{parse_port_str, validate_no_control_chars, validate_ssh_host, validate_ssh_user},
    ssh_config::SshConfigFile,
    uri::{ParsedSshUri, ResolvedSshLocation, parse_ssh_uri, resolve_ssh_uri},
};

/// Maximum permitted raw length of an `ssh://` or TRAMP path string (CS-37).
pub const MAX_TRAMP_PATH_LEN: usize = 4096;

/// Source notation from which a [`TrampPath`] was parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrampPathSyntax {
    /// `ssh://[user@]host[:port]/path`
    SshUri,
    /// `/ssh:[user@]host[#port]:/path`
    Tramp,
}

/// Validated remote SSH file location parsed from either `ssh://[user@]host[:port]/path` or
/// single-hop TRAMP `/ssh:[user@]host[#port]:/path`.
///
/// Guarantees:
/// - No control chars, NUL, ESC, or Unicode bidirectional overrides (before or after percent-decode)
/// - No `..` path traversal segments or backslashes
/// - No shell metacharacters (`` ; | & $ ` ( ) { } < > ! * ? ' " ``)
/// - No embedded passwords (`R19`) or option-injected `-` hosts/usernames
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TrampPath {
    pub syntax: TrampPathSyntax,
    pub raw_authority: String,
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    pub remote_path: String,
    pub home_relative: bool,
}

impl TrampPath {
    /// Detect a TRAMP method prefix (`/<method>:...:`), returning the lowercased method name.
    ///
    /// Returns `None` for ordinary local paths such as `/ssh-tools/file.rs` or `/tmp/a:b`.
    pub fn detect_tramp_method(input: &str) -> Option<String> {
        let rest = input.strip_prefix('/')?;
        let colon_idx = rest.find(':')?;
        let method = rest.get(..colon_idx)?;
        if method.is_empty() {
            return None;
        }
        let valid_method = method == "-"
            || (method
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphabetic)
                && method.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'.' | b'-')
                }));
        if !valid_method {
            return None;
        }

        let after_method = rest.get(colon_idx.saturating_add(1)..)?;
        if after_method.is_empty() {
            return Some(method.to_ascii_lowercase());
        }

        let mut in_brackets = false;
        for (idx, ch) in after_method.char_indices() {
            match ch {
                '/' => {
                    let prefix = after_method.get(..idx).unwrap_or_default();
                    return (in_brackets && prefix.contains(':'))
                        .then(|| method.to_ascii_lowercase());
                }
                '[' => in_brackets = true,
                ']' => in_brackets = false,
                ':' if !in_brackets => return Some(method.to_ascii_lowercase()),
                _ => {}
            }
        }
        (in_brackets && after_method.contains(':')).then(|| method.to_ascii_lowercase())
    }

    /// Returns `true` if `input` is an `ssh://` URI or TRAMP remote path syntax.
    pub fn is_remote_path(input: &str) -> bool {
        let lower_prefix = input
            .get(..6)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("ssh://"));
        lower_prefix || Self::detect_tramp_method(input).is_some()
    }

    /// Parse and strictly validate either `ssh://[user@]host[:port]/path` or
    /// `/ssh:[user@]host[#port]:/path`.
    pub fn parse(input: &str) -> Result<Self, SshError> {
        if input.is_empty() {
            return Err(SshError::InvalidArgument(
                "SSH/TRAMP path must not be empty".to_owned(),
            ));
        }
        if input.len() > MAX_TRAMP_PATH_LEN {
            return Err(SshError::InvalidArgument(format!(
                "SSH/TRAMP path exceeds {MAX_TRAMP_PATH_LEN} byte limit"
            )));
        }
        validate_no_control_chars(input, "SSH/TRAMP path")?;

        if let Some(method) = Self::detect_tramp_method(input) {
            if method != "ssh" {
                return Err(SshError::InvalidArgument(format!(
                    "unsupported TRAMP method `{method}`; only single-hop `/ssh:[user@]host[#port]:/path` is supported"
                )));
            }
            return Self::parse_tramp(input);
        }

        if input
            .get(..6)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("ssh://"))
        {
            let parsed = parse_ssh_uri(input)?;
            return Self::from_parsed_uri(parsed, TrampPathSyntax::SshUri);
        }

        Err(SshError::InvalidArgument(format!(
            "not a valid `ssh://` URI or `/ssh:` TRAMP path: `{input}`"
        )))
    }

    pub(crate) fn parse_tramp(input: &str) -> Result<Self, SshError> {
        if input.is_empty() {
            return Err(SshError::InvalidArgument(
                "SSH/TRAMP path must not be empty".to_owned(),
            ));
        }
        if input.len() > MAX_TRAMP_PATH_LEN {
            return Err(SshError::InvalidArgument(format!(
                "SSH/TRAMP path exceeds {MAX_TRAMP_PATH_LEN} byte limit"
            )));
        }
        validate_no_control_chars(input, "SSH/TRAMP path")?;

        let after_prefix = input
            .strip_prefix("/ssh:")
            .or_else(|| input.strip_prefix("/SSH:"))
            .or_else(|| {
                let rest = input.strip_prefix('/')?;
                let (method, tail) = rest.split_once(':')?;
                method.eq_ignore_ascii_case("ssh").then_some(tail)
            })
            .ok_or_else(|| {
                SshError::InvalidArgument(
                    "malformed TRAMP SSH path; expected `/ssh:[user@]host[#port]:/path`".to_owned(),
                )
            })?;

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
                    split_parts = after_prefix
                        .get(..idx)
                        .zip(after_prefix.get(idx.saturating_add(1)..));
                    break;
                }
                _ => {}
            }
        }

        let (destination, remote_raw) = split_parts.ok_or_else(|| {
            SshError::InvalidArgument(
                "malformed TRAMP SSH path; expected `/ssh:[user@]host[#port]:/path`".to_owned(),
            )
        })?;
        if in_brackets {
            return Err(SshError::InvalidArgument(
                "unclosed `[` in TRAMP SSH authority".to_owned(),
            ));
        }
        if destination.contains('|') {
            return Err(SshError::InvalidArgument(
                "TRAMP multi-hop (`|`) paths are unsupported".to_owned(),
            ));
        }

        // Catch password-style userinfo (`/ssh:user:pass@host:/path`) and unbracketed IPv6
        // (`/ssh:2001:db8::1:/etc/hosts`, `/ssh:user@2001:db8::1:/etc/hosts`) before misparsing.
        let before_slash = remote_raw
            .split_once('/')
            .map_or(remote_raw, |(head, _)| head);
        if !destination.contains('@') && before_slash.contains('@') {
            return Err(SshError::RawSecretRejected(
                "passwords are forbidden in TRAMP SSH paths (R19)".to_owned(),
            ));
        }
        if !destination.contains('[') && before_slash.contains(':') {
            let dest_host = destination
                .split_once('@')
                .map_or(destination, |(_, host_part)| host_part);
            let (ipv6_tail, _) = before_slash.rsplit_once(':').unwrap_or((before_slash, ""));
            let ipv6_tail_no_port = ipv6_tail
                .split_once('#')
                .map_or(ipv6_tail, |(host_part, _)| host_part);
            let maybe_ipv6 = format!("{dest_host}:{ipv6_tail_no_port}");
            let looks_like_ipv6 = maybe_ipv6.parse::<std::net::Ipv6Addr>().is_ok()
                || (maybe_ipv6.matches(':').count() >= 2
                    && maybe_ipv6
                        .chars()
                        .all(|ch| ch.is_ascii_hexdigit() || ch == ':' || ch == '.'));
            if looks_like_ipv6 {
                return Err(SshError::InvalidArgument(
                    "unbracketed IPv6 address in TRAMP authority; use `/ssh:[::1]:/path`"
                        .to_owned(),
                ));
            }
        }

        let (username, host_and_port) = match destination.split_once('@') {
            Some((user, rest)) => {
                if user.contains(':') || rest.contains('@') {
                    return Err(SshError::RawSecretRejected(
                        "passwords or multiple `@` markers are forbidden in TRAMP SSH paths (R19)"
                            .to_owned(),
                    ));
                }
                (Some(validate_ssh_user(user)?), rest)
            }
            None => (None, destination),
        };

        let (host_str, port) = match host_and_port.split_once('#') {
            Some((host_part, port_part)) => {
                if port_part.contains('#') {
                    return Err(SshError::InvalidArgument(
                        "multiple `#` port separators in TRAMP SSH authority".to_owned(),
                    ));
                }
                (host_part, Some(parse_port_str(port_part, "TRAMP")?))
            }
            None => (host_and_port, None),
        };
        let host = validate_ssh_host(host_str)?;

        let remote_path = if remote_raw.is_empty() {
            "~".to_owned()
        } else {
            remote_raw.to_owned()
        };
        let home_relative = !remote_path.starts_with('/');
        validate_remote_path(&remote_path, home_relative)?;

        let host_fmt = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        let raw_authority = format!(
            "{}{}{}",
            username
                .as_deref()
                .map_or_default(|user| format!("{user}@")),
            host_fmt,
            port.map_or_default(|number| format!(":{number}"))
        );

        Ok(Self {
            syntax: TrampPathSyntax::Tramp,
            raw_authority,
            host,
            username,
            port,
            remote_path,
            home_relative,
        })
    }

    /// Convert this validated [`TrampPath`] into a [`ParsedSshUri`] preserving canonical authority.
    pub(crate) fn into_parsed_uri(self) -> ParsedSshUri {
        ParsedSshUri {
            raw_authority: self.raw_authority,
            host_or_session: self.host,
            username: self.username,
            port: self.port,
            remote_path: self.remote_path,
            home_relative: self.home_relative,
        }
    }

    /// Construct a strictly validated [`TrampPath`] from a [`ParsedSshUri`].
    pub fn from_parsed_uri(
        parsed: ParsedSshUri,
        syntax: TrampPathSyntax,
    ) -> Result<Self, SshError> {
        let host = validate_ssh_host(&parsed.host_or_session)?;
        let username = match parsed.username {
            Some(user) => Some(validate_ssh_user(&user)?),
            None => None,
        };
        validate_remote_path(&parsed.remote_path, parsed.home_relative)?;
        Ok(Self {
            syntax,
            raw_authority: parsed.raw_authority,
            host,
            username,
            port: parsed.port,
            remote_path: parsed.remote_path,
            home_relative: parsed.home_relative,
        })
    }

    /// Convert to a literal [`SshEndpoint`] (defaulting omitted port to `22`).
    pub fn to_endpoint(&self) -> SshEndpoint {
        SshEndpoint {
            host: self.host.clone(),
            username: self.username.clone(),
            port: self.port.unwrap_or(DEFAULT_SSH_PORT),
            explicit_port: self.port.is_some(),
        }
    }

    /// Format as a canonical `ssh://[user@]host[:port]/<encoded-path>` URI string.
    pub fn to_ssh_uri(&self) -> String {
        let host_fmt = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let auth = format!(
            "{}{}{}",
            self.username
                .as_deref()
                .map_or_default(|user| format!("{user}@")),
            host_fmt,
            self.port.map_or_default(|number| format!(":{number}"))
        );
        let path_part = if self.home_relative {
            if self.remote_path == "~" {
                "/~".to_owned()
            } else if let Some(tail) = self.remote_path.strip_prefix("~/") {
                format!("/~/{}", encode_ssh_path(tail))
            } else {
                format!("/~/{}", encode_ssh_path(&self.remote_path))
            }
        } else {
            encode_ssh_path(&self.remote_path)
        };
        format!("ssh://{auth}{path_part}")
    }

    /// Format as a canonical single-hop TRAMP `/ssh:[user@]host[#port]:<path>` string.
    pub fn to_tramp_string(&self) -> String {
        let host_fmt = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let user_prefix = self
            .username
            .as_deref()
            .map_or_default(|user| format!("{user}@"));
        let port_suffix = self.port.map_or_default(|number| format!("#{number}"));
        format!(
            "/ssh:{user_prefix}{host_fmt}{port_suffix}:{}",
            self.remote_path
        )
    }

    /// Resolve against active open sessions and optional `~/.ssh/config`.
    pub fn resolve(
        &self,
        open_sessions: &BTreeMap<String, SshEndpoint>,
        ssh_config: Option<&SshConfigFile>,
    ) -> Result<ResolvedSshLocation, SshError> {
        let uri_str = self.to_ssh_uri();
        resolve_ssh_uri(&uri_str, open_sessions, ssh_config)
    }
}

/// Strictly validate a remote POSIX transfer path, rejecting control chars, `..` traversal
/// segments, backslashes, shell metacharacters, named-user `~user`, and leading `-` relative paths.
pub fn validate_remote_path(remote_path: &str, home_relative: bool) -> Result<(), SshError> {
    if remote_path.is_empty() {
        return Err(SshError::InvalidArgument(
            "remote SSH path must not be empty".to_owned(),
        ));
    }
    if remote_path.len() > MAX_TRAMP_PATH_LEN {
        return Err(SshError::InvalidArgument(format!(
            "remote SSH path exceeds {MAX_TRAMP_PATH_LEN} byte limit"
        )));
    }
    validate_no_control_chars(remote_path, "remote SSH path")?;

    if !home_relative && !remote_path.starts_with('/') {
        return Err(SshError::InvalidArgument(format!(
            "absolute remote SSH path `{remote_path}` must start with `/`"
        )));
    }
    if home_relative {
        if remote_path.starts_with('~') && remote_path != "~" && !remote_path.starts_with("~/") {
            return Err(SshError::InvalidArgument(
                "named-user `~user` home paths are unsupported; use `~/` for connected account HOME"
                    .to_owned(),
            ));
        }
        if remote_path.starts_with('-') {
            return Err(SshError::OptionInjectionBlocked(format!(
                "relative remote SSH path `{remote_path}` must not start with `-`"
            )));
        }
    }

    for ch in remote_path.chars() {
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
                | '\\'
                | '!'
                | '*'
                | '?'
                | '\''
                | '"'
        ) {
            return Err(SshError::OptionInjectionBlocked(format!(
                "remote SSH path `{remote_path}` contains forbidden shell metacharacter `{ch}`"
            )));
        }
    }

    for segment in remote_path.split('/') {
        if segment == ".." {
            return Err(SshError::OptionInjectionBlocked(format!(
                "remote SSH path `{remote_path}` contains forbidden path traversal segment `..`"
            )));
        }
    }

    Ok(())
}

/// Percent-encode a literal POSIX filename for an `ssh://` URL while preserving `/` separators
/// and encoding a leading `~` as `%7E` so literal paths cannot opt into `/~/` expansion.
pub fn encode_ssh_path(remote_path: &str) -> String {
    let mut out = String::with_capacity(remote_path.len());
    for (idx, segment) in remote_path.split('/').enumerate() {
        if idx > 0 {
            out.push('/');
        }
        for (byte_idx, byte) in segment.bytes().enumerate() {
            let is_leading_tilde = byte_idx == 0 && byte == b'~';
            let unreserved = byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'-' | b'.' | b'_' | b'~' | b'@' | b':' | b'+' | b'=' | b','
                );
            if unreserved && !is_leading_tilde {
                out.push(char::from(byte));
            } else {
                use std::fmt::Write as _;
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "writing into a String cannot fail"
                )]
                let _ = write!(&mut out, "%{byte:02X}");
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tramp_method_detection_distinguishes_remote_syntax_from_local_paths() {
        assert_eq!(
            TrampPath::detect_tramp_method("/ssh:prod:/etc/hosts").as_deref(),
            Some("ssh")
        );
        assert_eq!(
            TrampPath::detect_tramp_method("/sudo:root@prod:/etc/shadow").as_deref(),
            Some("sudo")
        );
        assert_eq!(
            TrampPath::detect_tramp_method("/ssh:[::1]#2222:/var/log/app.log").as_deref(),
            Some("ssh")
        );
        // Ordinary local paths must NOT be mistaken for TRAMP.
        assert_eq!(TrampPath::detect_tramp_method("/ssh-tools/file.rs"), None);
        assert_eq!(TrampPath::detect_tramp_method("/tmp/foo:bar"), None);
        assert_eq!(TrampPath::detect_tramp_method("/var/log/app.log"), None);
    }

    #[test]
    fn tramp_and_ssh_uri_roundtrip_and_reject_traversal_metachars_and_secrets() {
        let uri = TrampPath::parse("ssh://deploy@prod.example.com:2222/var/log/app.log")
            .expect("valid ssh://");
        assert_eq!(uri.syntax, TrampPathSyntax::SshUri);
        assert_eq!(uri.username.as_deref(), Some("deploy"));
        assert_eq!(uri.host, "prod.example.com");
        assert_eq!(uri.port, Some(2222));
        assert_eq!(uri.remote_path, "/var/log/app.log");
        assert!(!uri.home_relative);
        assert_eq!(
            uri.to_tramp_string(),
            "/ssh:deploy@prod.example.com#2222:/var/log/app.log"
        );

        let tramp = TrampPath::parse("/ssh:deploy@prod.example.com#2222:/var/log/app.log")
            .expect("valid TRAMP");
        assert_eq!(tramp.syntax, TrampPathSyntax::Tramp);
        assert_eq!(tramp.host, "prod.example.com");
        assert_eq!(tramp.port, Some(2222));
        assert_eq!(
            tramp.to_ssh_uri(),
            "ssh://deploy@prod.example.com:2222/var/log/app.log"
        );

        let home_tramp = TrampPath::parse("/ssh:prod:~/src/lib.rs").expect("home TRAMP");
        assert!(home_tramp.home_relative);
        assert_eq!(home_tramp.remote_path, "~/src/lib.rs");
        assert_eq!(home_tramp.to_ssh_uri(), "ssh://prod/~/src/lib.rs");

        // Reject traversal, shell metacharacters, control chars, unsupported methods, and passwords!
        for evil in [
            "ssh://prod/var/../etc/passwd",
            "ssh://prod/var/%2e%2e/etc/passwd",
            "/ssh:prod:/var/../etc/passwd",
            "/ssh:prod:../secret",
            "ssh://prod/tmp/a;id",
            "ssh://prod/tmp/$(whoami)",
            "ssh://prod/tmp/%60id%60",
            "/ssh:prod:/tmp/a|cat",
            "/ssh:prod:/tmp/a&b",
            "/ssh:prod:/tmp/a'b",
            "/ssh:prod:/tmp/a\"b",
            "/ssh:prod:/tmp/a\\b",
            "/ssh:prod:/tmp/a*b",
            "/ssh:prod:/tmp/a?b",
            "/ssh:prod:-rf",
            "/ssh:prod:/tmp/a\nb",
            "/sudo:prod:/etc/shadow",
            "/ssh:hop1|ssh:hop2:/etc/hosts",
            "/ssh:user:secretpass@prod:/etc/hosts",
            "/ssh:2001:db8::1:/etc/hosts",
            "/ssh:-oProxyCommand=sh:/etc/hosts",
        ] {
            assert!(
                TrampPath::parse(evil).is_err(),
                "must fail closed on `{evil}`"
            );
        }
    }
}
