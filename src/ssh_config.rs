//! Pure-Rust `~/.ssh/config` parser and host alias resolver with strict option-injection
//! defenses, dangerous-directive blocking (`ProxyCommand`, `LocalCommand`), and deterministic
//! mapping of `IdentityFile` paths to opaque [`SecretHandleId`] handles (RFC-0001 v5 §4.3, R19, B5).

use std::{
    fmt, fs,
    io::{self, Read as _},
    path::Path,
};

use oms_contracts::SecretHandleId;
use sha2::{Digest, Sha256};

use crate::{
    endpoint::{DEFAULT_SSH_PORT, SshEndpoint},
    error::SshError,
    host_glob::host_glob_matches,
    security::{
        ParsedDestination, SshForwardType, SshPortForward, parse_port_forward_str, parse_port_str,
        parse_ssh_destination, validate_no_control_chars, validate_ssh_host, validate_ssh_user,
    },
};

/// Maximum supported `~/.ssh/config` file size (512 KiB, CS-37).
pub const MAX_SSH_CONFIG_BYTES: usize = 512 * 1024;

/// Maximum number of `ProxyJump` hops permitted for a single host resolution (CS-37).
pub const MAX_PROXY_JUMP_HOPS: usize = 4;

/// Trust provenance of an OpenSSH configuration file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigTrustLevel {
    /// Operator-owned `~/.ssh/config`: dangerous execution directives (`ProxyCommand`, `LocalCommand`)
    /// are stripped/ignored and never executed.
    TrustedUser,
    /// Project-supplied or repository-scoped SSH config: any `ProxyCommand`, `LocalCommand`,
    /// `PermitLocalCommand`, `KnownHostsCommand`, or `Match exec` directive fails closed immediately.
    UntrustedProject,
}

/// Resolved effective SSH parameters for a queried host alias (OpenSSH first-match-wins semantics).
#[derive(Clone, PartialEq, Eq, Default)]
pub struct ResolvedHostConfig {
    /// `HostName` with `%h` and `%%` expanded. Check it with [`validate_ssh_host`] before use: a
    /// value with any other `%` token keeps its `%`, which that check refuses.
    pub hostname: Option<String>,
    pub user: Option<String>,
    pub port: Option<u16>,
    pub identity_key_handle: Option<SecretHandleId>,
    pub forwards: Vec<SshPortForward>,
    /// Validated `ProxyJump` bastion hops (empty when `ProxyJump none` or unspecified).
    pub proxy_jump: Vec<SshEndpoint>,
}

impl fmt::Debug for ResolvedHostConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedHostConfig")
            .field("hostname", &self.hostname)
            .field("user", &self.user)
            .field("port", &self.port)
            .field(
                "identity_key_handle",
                &self.identity_key_handle.as_ref().map(|_| "[REDACTED]"),
            )
            .field("forwards", &self.forwards)
            .field("proxy_jump", &self.proxy_jump)
            .finish()
    }
}

#[derive(Clone)]
struct SshConfigBlock {
    patterns: Vec<String>,
    hostname: Option<String>,
    user: Option<String>,
    port: Option<u16>,
    identity_key_handle: Option<SecretHandleId>,
    forwards: Vec<SshPortForward>,
    /// `None` = unset; `Some(vec![])` = `ProxyJump none`; `Some(hops)` = parsed jump destinations.
    proxy_jump: Option<Vec<ParsedDestination>>,
}

/// Parsed OpenSSH configuration document.
#[derive(Clone, Default)]
pub struct SshConfigFile {
    blocks: Vec<SshConfigBlock>,
    stripped_unsafe_directives: Vec<String>,
}

impl fmt::Debug for SshConfigFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshConfigFile")
            .field("block_count", &self.blocks.len())
            .field(
                "stripped_unsafe_directives",
                &self.stripped_unsafe_directives,
            )
            .finish()
    }
}

impl SshConfigFile {
    /// Load and parse an OpenSSH configuration file from `path` under `trust` with bounded size
    /// (opens once and enforces the byte limit on the open handle to eliminate TOCTOU races).
    pub fn load_from_file(
        path: impl AsRef<Path>,
        trust: ConfigTrustLevel,
    ) -> Result<Self, SshError> {
        let file_path = path.as_ref();
        let file = fs::File::open(file_path).map_err(|error| {
            SshError::Transport(format!(
                "cannot open ssh_config `{}`: {error}",
                file_path.display()
            ))
        })?;
        Self::load_from_open_file(file, file_path, trust)
    }

    /// Load a user `~/.ssh/config` file under [`ConfigTrustLevel::TrustedUser`] if it exists,
    /// returning `Ok(None)` when the file does not exist.
    pub fn load_user_config_if_present(path: impl AsRef<Path>) -> Result<Option<Self>, SshError> {
        let file_path = path.as_ref();
        match fs::File::open(file_path) {
            Ok(file) => {
                Self::load_from_open_file(file, file_path, ConfigTrustLevel::TrustedUser).map(Some)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(SshError::Transport(format!(
                "cannot open ssh_config `{}`: {error}",
                file_path.display()
            ))),
        }
    }

    fn load_from_open_file(
        file: fs::File,
        file_path: &Path,
        trust: ConfigTrustLevel,
    ) -> Result<Self, SshError> {
        let meta = file.metadata().map_err(|error| {
            SshError::Transport(format!(
                "cannot stat ssh_config `{}`: {error}",
                file_path.display()
            ))
        })?;
        if !meta.is_file() {
            return Err(SshError::InvalidArgument(format!(
                "ssh_config path `{}` is not a regular file",
                file_path.display()
            )));
        }
        let max_read = (MAX_SSH_CONFIG_BYTES as u64).saturating_add(1);
        let mut raw_bytes = Vec::new();
        file.take(max_read)
            .read_to_end(&mut raw_bytes)
            .map_err(|error| {
                SshError::Transport(format!(
                    "cannot read ssh_config `{}`: {error}",
                    file_path.display()
                ))
            })?;
        if raw_bytes.len() > MAX_SSH_CONFIG_BYTES {
            return Err(SshError::InvalidArgument(format!(
                "ssh_config `{}` exceeds {MAX_SSH_CONFIG_BYTES} byte limit",
                file_path.display()
            )));
        }
        let content = String::from_utf8(raw_bytes).map_err(|error| {
            SshError::InvalidArgument(format!(
                "ssh_config `{}` is not valid UTF-8: {error}",
                file_path.display()
            ))
        })?;
        Self::parse(&content, trust)
    }

    /// Unsafe directives that were stripped/ignored while parsing under
    /// [`ConfigTrustLevel::TrustedUser`] (e.g. `ProxyCommand`, `LocalCommand`).
    pub fn stripped_unsafe_directives(&self) -> &[String] {
        &self.stripped_unsafe_directives
    }

    /// Parse an OpenSSH `config` text under the given [`ConfigTrustLevel`].
    pub fn parse(content: &str, trust: ConfigTrustLevel) -> Result<Self, SshError> {
        if content.len() > MAX_SSH_CONFIG_BYTES {
            return Err(SshError::InvalidArgument(format!(
                "ssh_config content exceeds {MAX_SSH_CONFIG_BYTES} byte limit"
            )));
        }
        let mut blocks: Vec<SshConfigBlock> = Vec::new();
        let mut stripped_unsafe_directives: Vec<String> = Vec::new();
        // Top-level directives prior to the first `Host` block apply globally (`Host *`).
        let mut current = SshConfigBlock {
            patterns: vec!["*".to_owned()],
            hostname: None,
            user: None,
            port: None,
            identity_key_handle: None,
            forwards: Vec::new(),
            proxy_jump: None,
        };
        let mut current_has_directives = false;
        let mut in_ignored_match = false;

        for (line_idx, raw_line) in content.lines().enumerate() {
            let line_no = line_idx + 1;
            validate_no_control_chars(raw_line, &format!("ssh_config line {line_no}"))?;

            let stripped = strip_config_comment(raw_line);
            let trimmed = stripped.trim();
            if trimmed.is_empty() {
                continue;
            }

            let (key_raw, val_raw) = split_directive(trimmed).ok_or_else(|| {
                SshError::InvalidArgument(format!(
                    "malformed ssh_config directive on line {line_no}"
                ))
            })?;
            let key = key_raw.to_ascii_lowercase();
            let val = unquote_config_value(val_raw.trim())?;

            if val.is_empty() {
                return Err(SshError::InvalidArgument(format!(
                    "empty value for ssh_config directive `{key_raw}` on line {line_no}"
                )));
            }

            // Block dangerous command-execution & arbitrary-file-include directives!
            if matches!(
                key.as_str(),
                "proxycommand"
                    | "localcommand"
                    | "permitlocalcommand"
                    | "knownhostscommand"
                    | "remotecommand"
                    | "pkcs11provider"
                    | "securitykeyprovider"
                    | "include"
            ) {
                match trust {
                    ConfigTrustLevel::UntrustedProject => {
                        return Err(SshError::DangerousConfigDirective(format!(
                            "`{key_raw}` on line {line_no} is forbidden in untrusted project SSH configs"
                        )));
                    }
                    ConfigTrustLevel::TrustedUser => {
                        // Strip/ignore dangerous execution directives; never run ProxyCommand/LocalCommand.
                        stripped_unsafe_directives.push(format!("{key_raw} (line {line_no})"));
                        continue;
                    }
                }
            }

            if key == "match" {
                let tokens = tokenize_whitespace_or_quotes(&val)?;
                let has_exec = tokens.iter().any(|token| is_match_exec_token(token));
                if trust == ConfigTrustLevel::UntrustedProject || has_exec {
                    return Err(SshError::DangerousConfigDirective(format!(
                        "`Match` directive on line {line_no} is rejected by SSH security policy"
                    )));
                }
                // Enter ignored Match block so subsequent directives NEVER leak into the preceding `Host` block!
                in_ignored_match = true;
                continue;
            }

            if key == "host" {
                in_ignored_match = false;
            } else if in_ignored_match {
                continue;
            }

            // Global defense: reject any non-pattern value starting with `-` (option injection).
            if key != "host" {
                let check_val = val.trim_start();
                let unquoted_head = check_val.strip_prefix('"').unwrap_or(check_val);
                if check_val.starts_with('-') || unquoted_head.starts_with('-') {
                    return Err(SshError::OptionInjectionBlocked(format!(
                        "ssh_config `{key_raw}` value `{val}` on line {line_no} starts with `-`"
                    )));
                }
            }

            match key.as_str() {
                "host" => {
                    if current_has_directives || current.patterns != vec!["*".to_owned()] {
                        blocks.push(current);
                    }
                    let patterns = tokenize_whitespace_or_quotes(&val)?;
                    if patterns.is_empty() {
                        return Err(SshError::InvalidArgument(format!(
                            "`Host` directive on line {line_no} requires at least one pattern"
                        )));
                    }
                    for pat in &patterns {
                        let check_pat = pat.strip_prefix('!').unwrap_or(pat);
                        if check_pat.is_empty() || check_pat.starts_with('-') {
                            return Err(SshError::OptionInjectionBlocked(format!(
                                "invalid `Host` pattern `{pat}` on line {line_no}"
                            )));
                        }
                    }
                    current = SshConfigBlock {
                        patterns,
                        hostname: None,
                        user: None,
                        port: None,
                        identity_key_handle: None,
                        forwards: Vec::new(),
                        proxy_jump: None,
                    };
                    current_has_directives = false;
                }

                "hostname" => {
                    let host = if val.contains('%') {
                        // Tokens are expanded in `resolve`, so a bad one affects only hosts that
                        // use this block. The rest of the value is checked here.
                        validate_ssh_host(&val.replace('%', "x")).map_err(|_| {
                            SshError::InvalidArgument(format!(
                                "invalid ssh_config `HostName` value `{val}` on line {line_no}"
                            ))
                        })?;
                        val
                    } else {
                        validate_ssh_host(&val)?
                    };
                    if current.hostname.is_none() {
                        current.hostname = Some(host);
                    }
                    current_has_directives = true;
                }

                "user" => {
                    let user = validate_ssh_user(&val)?;
                    if current.user.is_none() {
                        current.user = Some(user);
                    }
                    current_has_directives = true;
                }

                "port" => {
                    let port = parse_port_str(&val, "ssh_config Port")?;
                    if current.port.is_none() {
                        current.port = Some(port);
                    }
                    current_has_directives = true;
                }

                "identityfile" => {
                    let handle = derive_opaque_identity_handle(&val)?;
                    if current.identity_key_handle.is_none() {
                        current.identity_key_handle = Some(handle);
                    }
                    current_has_directives = true;
                }

                "localforward" => {
                    let fwd = parse_config_forward(&val, SshForwardType::Local, line_no)?;
                    current.forwards.push(fwd);
                    current_has_directives = true;
                }

                "remoteforward" => {
                    let fwd = parse_config_forward(&val, SshForwardType::Remote, line_no)?;
                    current.forwards.push(fwd);
                    current_has_directives = true;
                }

                "dynamicforward" => {
                    let fwd = parse_port_forward_str(&val, SshForwardType::Dynamic)?;
                    current.forwards.push(fwd);
                    current_has_directives = true;
                }

                "proxyjump" => {
                    let parsed_hops = parse_proxy_jump_value(&val, line_no)?;
                    if current.proxy_jump.is_none() {
                        current.proxy_jump = Some(parsed_hops);
                    }
                    current_has_directives = true;
                }

                _ => {
                    // Other benign OpenSSH client options (e.g. ServerAliveInterval) are ignored
                    // after passing control-char and leading-`-` validation.
                }
            }
        }

        if current_has_directives || current.patterns != vec!["*".to_owned()] {
            blocks.push(current);
        }

        Ok(Self {
            blocks,
            stripped_unsafe_directives,
        })
    }

    /// Resolve an alias or hostname against all matching `Host` blocks using OpenSSH
    /// first-match-wins semantics.
    ///
    /// Prefer [`Self::resolve_checked`] before opening connections or computing capabilities so
    /// invalid `%`-expanded hostnames, `ProxyJump` cycles, and hop-limit overflows fail closed.
    pub fn resolve(&self, query_host: &str) -> ResolvedHostConfig {
        let (mut out, raw_proxy_jump) = self.resolve_raw_fields(query_host);
        if let Some(hops) = raw_proxy_jump {
            let mut stack = vec![query_host.to_ascii_lowercase()];
            let mut resolved_hops = Vec::new();
            if self
                .resolve_proxy_jump_hops(&hops, &mut stack, &mut resolved_hops)
                .is_ok()
            {
                out.proxy_jump = resolved_hops;
            }
        }
        out
    }

    /// Resolve and strictly validate an alias or hostname against all matching `Host` blocks,
    /// failing closed on invalid expanded `HostName` `%` tokens, `ProxyJump` cycles, chained
    /// `ProxyJump` chains exceeding [`MAX_PROXY_JUMP_HOPS`], or invalid hop hostnames.
    pub fn resolve_checked(&self, query_host: &str) -> Result<ResolvedHostConfig, SshError> {
        let (mut out, raw_proxy_jump) = self.resolve_raw_fields(query_host);
        if let Some(hn) = &out.hostname {
            out.hostname = Some(validate_ssh_host(hn)?);
        }
        if let Some(hops) = raw_proxy_jump {
            let mut stack = vec![query_host.to_ascii_lowercase()];
            let mut resolved_hops = Vec::new();
            self.resolve_proxy_jump_hops(&hops, &mut stack, &mut resolved_hops)?;
            out.proxy_jump = resolved_hops;
        }
        Ok(out)
    }

    fn resolve_raw_fields(
        &self,
        query_host: &str,
    ) -> (ResolvedHostConfig, Option<Vec<ParsedDestination>>) {
        let mut out = ResolvedHostConfig::default();
        let mut raw_proxy_jump: Option<Vec<ParsedDestination>> = None;
        for block in &self.blocks {
            if host_patterns_match(&block.patterns, query_host) {
                if out.hostname.is_none() {
                    if let Some(hn) = &block.hostname {
                        out.hostname = Some(expand_hostname_tokens(hn, query_host));
                    }
                }
                if out.user.is_none() {
                    out.user.clone_from(&block.user);
                }
                if out.port.is_none() {
                    out.port = block.port;
                }
                if out.identity_key_handle.is_none() {
                    out.identity_key_handle
                        .clone_from(&block.identity_key_handle);
                }
                if raw_proxy_jump.is_none() {
                    raw_proxy_jump.clone_from(&block.proxy_jump);
                }
                for fwd in &block.forwards {
                    if !out.forwards.contains(fwd) {
                        out.forwards.push(fwd.clone());
                    }
                }
            }
        }
        (out, raw_proxy_jump)
    }

    fn resolve_proxy_jump_hops(
        &self,
        hops: &[ParsedDestination],
        stack: &mut Vec<String>,
        out: &mut Vec<SshEndpoint>,
    ) -> Result<(), SshError> {
        for hop in hops {
            let hop_key = hop.host.to_ascii_lowercase();
            if stack.contains(&hop_key) {
                return Err(SshError::InvalidArgument(format!(
                    "ProxyJump cycle detected involving `{}`",
                    hop.host
                )));
            }
            if stack.len() > MAX_PROXY_JUMP_HOPS {
                return Err(SshError::InvalidArgument(format!(
                    "ProxyJump chain exceeds maximum depth of {MAX_PROXY_JUMP_HOPS} hops"
                )));
            }

            stack.push(hop_key);
            let (alias_cfg, alias_jump) = self.resolve_raw_fields(&hop.host);
            let nested_result = match alias_jump {
                Some(nested_hops) if !nested_hops.is_empty() => {
                    self.resolve_proxy_jump_hops(&nested_hops, stack, out)
                }
                _ => Ok(()),
            };
            stack.pop();
            nested_result?;

            if out.len() >= MAX_PROXY_JUMP_HOPS {
                return Err(SshError::InvalidArgument(format!(
                    "resolved ProxyJump chain exceeds maximum of {MAX_PROXY_JUMP_HOPS} hops"
                )));
            }

            let raw_host = alias_cfg.hostname.unwrap_or_else(|| hop.host.clone());
            let validated_host = validate_ssh_host(&raw_host)?;
            let user = hop.username.clone().or(alias_cfg.user);
            let explicit_port = hop.port.is_some() || alias_cfg.port.is_some();
            let port = hop.port.or(alias_cfg.port).unwrap_or(DEFAULT_SSH_PORT);
            out.push(SshEndpoint {
                host: validated_host,
                username: user,
                port,
                explicit_port,
            });
        }
        Ok(())
    }

    /// Return concrete (non-wildcard) host aliases declared in `Host` blocks.
    pub fn concrete_aliases(&self) -> Vec<String> {
        let mut aliases = Vec::new();
        for block in &self.blocks {
            for pat in &block.patterns {
                if !pat.starts_with('!')
                    && !pat.contains('*')
                    && !pat.contains('?')
                    && !aliases.contains(pat)
                {
                    aliases.push(pat.clone());
                }
            }
        }
        aliases
    }
}

/// Expand the tokens OpenSSH accepts in `HostName`: `%h` is the queried host and `%%` is a percent
/// sign. Any other `%` is kept, so [`validate_ssh_host`] refuses the result.
fn expand_hostname_tokens(template: &str, query_host: &str) -> String {
    let mut expanded = String::with_capacity(template.len());
    let mut rest = template;
    while let Some((before, after)) = rest.split_once('%') {
        expanded.push_str(before);
        if let Some(tail) = after.strip_prefix('h') {
            expanded.push_str(query_host);
            rest = tail;
        } else {
            expanded.push('%');
            rest = after.strip_prefix('%').unwrap_or(after);
        }
    }
    expanded.push_str(rest);
    expanded
}

/// Deterministically map an `IdentityFile` path identifier to an opaque [`SecretHandleId`]
/// (`ssh-key-<16-hex-chars>`) without reading private key bytes or exposing raw paths.
pub fn derive_opaque_identity_handle(identity_file_spec: &str) -> Result<SecretHandleId, SshError> {
    let trimmed = identity_file_spec.trim();
    if trimmed.is_empty() {
        return Err(SshError::InvalidArgument(
            "IdentityFile path must not be empty".to_owned(),
        ));
    }
    validate_no_control_chars(trimmed, "IdentityFile")?;
    if trimmed.starts_with('-') {
        return Err(SshError::OptionInjectionBlocked(
            "IdentityFile value must not start with `-`".to_owned(),
        ));
    }
    let digest = Sha256::digest(trimmed.as_bytes());
    #[expect(
        clippy::indexing_slicing,
        reason = "a SHA-256 digest is always 32 bytes"
    )]
    let short_hex = hex::encode(&digest[..8]);
    SecretHandleId::new(format!("ssh-key-{short_hex}"))
        .map_err(|error| SshError::InvalidArgument(error.to_string()))
}

fn parse_config_forward(
    val: &str,
    fwd_type: SshForwardType,
    line_no: usize,
) -> Result<SshPortForward, SshError> {
    // OpenSSH config syntax is `<[bind_addr:]listen_port> <target_host:target_port>`
    // (two whitespace-separated tokens) OR colon-separated shorthand.
    let parts = tokenize_whitespace_or_quotes(val)?;
    match parts.as_slice() {
        [single] => parse_port_forward_str(single, fwd_type),
        [bind_and_port, target_and_port] => {
            let combined = format!("{bind_and_port}:{target_and_port}");
            parse_port_forward_str(&combined, fwd_type)
        }
        _ => Err(SshError::InvalidArgument(format!(
            "invalid `{fwd_type:?}` forward syntax on line {line_no}"
        ))),
    }
}

#[expect(
    clippy::string_slice,
    reason = "`idx` comes from `char_indices` of the same string, so it is a character boundary"
)]
fn strip_config_comment(line: &str) -> &str {
    let mut in_quotes = false;
    for (idx, ch) in line.char_indices() {
        if ch == '"' {
            in_quotes = !in_quotes;
        } else if ch == '#' && !in_quotes {
            return &line[..idx];
        }
    }
    line
}

fn split_directive(trimmed: &str) -> Option<(&str, &str)> {
    let idx = trimmed.find(|ch: char| ch.is_whitespace() || ch == '=')?;
    let (key, after_key) = trimmed.split_at_checked(idx)?;
    let mut rest = after_key.trim_start();
    if let Some(after_eq) = rest.strip_prefix('=') {
        rest = after_eq.trim_start();
    }
    if key.is_empty() {
        return None;
    }
    Some((key, rest))
}

fn unquote_config_value(val: &str) -> Result<String, SshError> {
    let quote_count = val.bytes().filter(|&byte| byte == b'"').count();
    if quote_count % 2 != 0 {
        return Err(SshError::InvalidArgument(
            "unclosed double quote in ssh_config value".to_owned(),
        ));
    }
    let unquoted = val
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .filter(|_| quote_count == 2)
        .unwrap_or(val);
    Ok(unquoted.to_owned())
}

fn tokenize_whitespace_or_quotes(input: &str) -> Result<Vec<String>, SshError> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;

    for ch in input.chars() {
        if ch == '"' {
            in_quotes = !in_quotes;
            continue;
        }
        if ch.is_whitespace() && !in_quotes {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
            continue;
        }
        cur.push(ch);
    }
    if in_quotes {
        return Err(SshError::InvalidArgument(
            "unclosed quote in ssh_config arguments".to_owned(),
        ));
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    Ok(tokens)
}

fn parse_proxy_jump_value(val: &str, line_no: usize) -> Result<Vec<ParsedDestination>, SshError> {
    let trimmed = val.trim();
    if trimmed.eq_ignore_ascii_case("none") {
        return Ok(Vec::new());
    }
    let mut hops = Vec::new();
    for raw_hop in trimmed.split(',') {
        let hop_str = raw_hop.trim();
        if hop_str.is_empty() {
            return Err(SshError::InvalidArgument(format!(
                "empty ProxyJump hop on ssh_config line {line_no}"
            )));
        }
        if hops.len() >= MAX_PROXY_JUMP_HOPS {
            return Err(SshError::InvalidArgument(format!(
                "ProxyJump on ssh_config line {line_no} exceeds maximum of {MAX_PROXY_JUMP_HOPS} hops"
            )));
        }
        hops.push(parse_ssh_destination(hop_str)?);
    }
    if hops.is_empty() {
        return Err(SshError::InvalidArgument(format!(
            "ProxyJump on ssh_config line {line_no} requires at least one jump host or `none`"
        )));
    }
    Ok(hops)
}

fn is_match_exec_token(token: &str) -> bool {
    let without_negation = token.trim_start_matches('!');
    without_negation.eq_ignore_ascii_case("exec")
        || without_negation
            .get(..5)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("exec="))
}

fn host_patterns_match(patterns: &[String], candidate: &str) -> bool {
    let mut matched_positive = false;
    for pat in patterns {
        if let Some(neg) = pat.strip_prefix('!') {
            if host_glob_matches(neg, candidate) {
                return false;
            }
        } else if host_glob_matches(pat, candidate) {
            matched_positive = true;
        }
    }
    matched_positive
}
