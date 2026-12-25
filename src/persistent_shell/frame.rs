//! Per-invocation sentinel nonce generation, POSIX-portable command framing (`\036`/`\037` +
//! private FD 9), incremental chunk-safe [`ShellFrameParser`], and `export -p` state snapshot
//! parsing (CS-34, CS-37, CS-54).

use std::{
    collections::{BTreeMap, hash_map::RandomState},
    fmt,
    hash::{BuildHasher as _, Hasher as _},
    sync::atomic::{AtomicU64, Ordering},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use oms_sdk::is_bidi_control;
use sha2::{Digest as _, Sha256};

use super::{MAX_PERSISTENT_SHELL_COMMAND_BYTES, PersistentShellLimits};
use crate::error::SshError;

static FRAME_NONCE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Generate a fresh 128-bit (32 lowercase hex char) per-invocation sentinel nonce so remote
/// stdout or exported environment variables cannot spoof protocol frame boundaries.
pub fn generate_frame_nonce() -> String {
    let mut hasher = Sha256::new();
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(
        FRAME_NONCE_SEQ
            .fetch_add(1, Ordering::Relaxed)
            .to_le_bytes(),
    );
    let epoch_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    hasher.update(epoch_ns.to_le_bytes());
    hasher.update(Instant::now().elapsed().as_nanos().to_le_bytes());
    for _ in 0..4 {
        let state = RandomState::new();
        hasher.update(state.build_hasher().finish().to_le_bytes());
    }
    #[cfg(unix)]
    {
        use std::io::Read as _;
        if let Ok(mut urandom) = std::fs::File::open("/dev/urandom") {
            let mut entropy = [0u8; 16];
            if urandom.read_exact(&mut entropy).is_ok() {
                hasher.update(entropy);
            }
        }
    }
    let digest = hasher.finalize();
    hex::encode(digest.get(..16).unwrap_or_default())
}

/// Validate a remote command and wrap it in a POSIX-portable (`sh`/`dash`/`bash`/`zsh`) framed
/// execution packet using private FD 9 and octal RS/US (`\036`/`\037`) sentinels.
pub fn build_framed_shell_packet(
    command: &str,
    token: &str,
    initialize_fd9: bool,
) -> Result<String, SshError> {
    if command.trim().is_empty() {
        return Err(SshError::InvalidArgument(
            "persistent remote shell command must not be empty".to_owned(),
        ));
    }
    if command.len() > MAX_PERSISTENT_SHELL_COMMAND_BYTES {
        return Err(SshError::InvalidArgument(format!(
            "persistent remote shell command ({} bytes) exceeds limit of {MAX_PERSISTENT_SHELL_COMMAND_BYTES} bytes",
            command.len()
        )));
    }
    if token.is_empty() || !token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(SshError::InvalidArgument(
            "persistent remote shell frame token must be non-empty hex".to_owned(),
        ));
    }
    for ch in command.chars() {
        let codepoint = ch as u32;
        let is_disallowed_ctrl = (codepoint < 0x20 && !matches!(ch, '\t' | '\n' | '\r'))
            || codepoint == 0x7f
            || (0x80..=0x9f).contains(&codepoint);
        if ch == '\0' || ch == '\x1b' || is_bidi_control(ch) || is_disallowed_ctrl {
            return Err(SshError::OptionInjectionBlocked(format!(
                "persistent shell command contains forbidden control character U+{codepoint:04X}"
            )));
        }
    }

    let quoted_cmd = shell_single_quote(command);
    let bootstrap = if initialize_fd9 { "exec 9>&1; " } else { "" };
    Ok(format!(
        "{bootstrap}\
command printf '\\036OMS_{token}:begin\\037' >&9; \
command eval {quoted_cmd} </dev/null >&9 2>&1 9>&-; \
__oms_rc=$?; \
command printf '\\036OMS_{token}:end:%d\\037' \"$__oms_rc\" >&9; \
command printf '\\036OMS_{token}:cwd\\037%s\\n' \"$(pwd -P 2>/dev/null || pwd)\" >&9; \
command printf '\\036OMS_{token}:env\\037' >&9; \
export -p >&9 2>/dev/null; \
command printf '\\036OMS_{token}:done\\037\\n' >&9\n"
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParserPhase {
    AwaitBegin,
    CapturingOutput,
    CapturingState,
    Complete,
}

/// Result produced by [`ShellFrameParser`] once the `:done` sentinel arrives.
///
/// Implements a redacted [`fmt::Debug`] so captured remote environment variable values are never
/// emitted into logs or error diagnostics (`CS-54`, `R19`).
#[derive(Clone, PartialEq, Eq)]
pub struct ParsedShellFrame {
    pub exit_code: i32,
    pub stdout: String,
    pub truncated: bool,
    pub captured_cwd: Option<String>,
    pub captured_env: Option<BTreeMap<String, String>>,
    pub state_captured: bool,
}

impl fmt::Debug for ParsedShellFrame {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_env: Option<Vec<(&str, &str)>> = self
            .captured_env
            .as_ref()
            .map(|env| env.keys().map(|key| (key.as_str(), "<redacted>")).collect());
        formatter
            .debug_struct("ParsedShellFrame")
            .field("exit_code", &self.exit_code)
            .field("stdout", &self.stdout)
            .field("truncated", &self.truncated)
            .field("captured_cwd", &self.captured_cwd)
            .field("captured_env", &redacted_env)
            .field("state_captured", &self.state_captured)
            .finish()
    }
}

/// Incremental, chunk-boundary-safe parser for sentinel-framed persistent remote shell output.
///
/// Handles arbitrary UTF-8 chunk splits across sentinels, ignores lookalikes in command output,
/// enforces strict output & trailer byte bounds, and fails closed on spoofed/duplicated state
/// markers (matching `oms-tool-shell` snapshot safety).
pub struct ShellFrameParser {
    token: String,
    begin_marker: String,
    end_prefix: String,
    done_marker: String,
    limits: PersistentShellLimits,
    phase: ParserPhase,
    pending: String,
    output: String,
    truncated: bool,
    exit_code: Option<i32>,
    state_trailer: String,
    state_overflow: bool,
}

impl ShellFrameParser {
    pub fn new(token: impl Into<String>, limits: PersistentShellLimits) -> Self {
        let token = token.into();
        let begin_marker = format!("\x1eOMS_{token}:begin\x1f");
        let end_prefix = format!("\x1eOMS_{token}:end:");
        let done_marker = format!("\x1eOMS_{token}:done\x1f");
        Self {
            token,
            begin_marker,
            end_prefix,
            done_marker,
            limits: limits.normalized(),
            phase: ParserPhase::AwaitBegin,
            pending: String::new(),
            output: String::new(),
            truncated: false,
            exit_code: None,
            state_trailer: String::new(),
            state_overflow: false,
        }
    }

    /// Feed a decoded text chunk. Returns `Some(ParsedShellFrame)` as soon as the frame completes.
    pub fn push(&mut self, chunk: &str) -> Option<ParsedShellFrame> {
        if self.phase == ParserPhase::Complete {
            return None;
        }
        let mut rest = String::with_capacity(self.pending.len().saturating_add(chunk.len()));
        rest.push_str(&self.pending);
        rest.push_str(chunk);
        self.pending.clear();

        if self.phase == ParserPhase::AwaitBegin {
            if let Some(begin_pos) = rest.find(&self.begin_marker) {
                let after_begin = begin_pos.saturating_add(self.begin_marker.len());
                rest.drain(..after_begin);
                self.phase = ParserPhase::CapturingOutput;
            } else {
                let tail_len = delimiter_tail_len(&rest, &self.begin_marker);
                let tail_start = rest.len().saturating_sub(tail_len);
                self.pending
                    .push_str(rest.get(tail_start..).unwrap_or_default());
                return None;
            }
        }

        if self.phase == ParserPhase::CapturingOutput {
            loop {
                let Some(end_pos) = rest.find(&self.end_prefix) else {
                    let tail_len = delimiter_tail_len(&rest, &self.end_prefix);
                    let emit_end = rest.len().saturating_sub(tail_len);
                    self.append_output(rest.get(..emit_end).unwrap_or_default());
                    self.pending
                        .push_str(rest.get(emit_end..).unwrap_or_default());
                    return None;
                };

                self.append_output(rest.get(..end_pos).unwrap_or_default());
                rest.drain(..end_pos);
                let after_prefix = rest.get(self.end_prefix.len()..).unwrap_or_default();

                if let Some((code, consumed)) = parse_exit_code_suffix(after_prefix) {
                    self.exit_code = Some(code);
                    let trailer_start = self.end_prefix.len().saturating_add(consumed);
                    rest.drain(..trailer_start);
                    self.phase = ParserPhase::CapturingState;
                    break;
                }

                if is_partial_exit_code_suffix(after_prefix) {
                    self.pending = rest;
                    return None;
                }

                // Lookalike in command output -> emit the leading character as normal output.
                let first_ch = rest.chars().next()?;
                let ch_len = first_ch.len_utf8();
                self.append_output(rest.get(..ch_len).unwrap_or_default());
                rest.drain(..ch_len);
            }
        }

        if self.phase == ParserPhase::CapturingState {
            if let Some(done_pos) = rest.find(&self.done_marker) {
                self.append_state_trailer(rest.get(..done_pos).unwrap_or_default());
                self.phase = ParserPhase::Complete;
                return Some(self.finalize_frame());
            }
            let tail_len = delimiter_tail_len(&rest, &self.done_marker);
            let keep_end = rest.len().saturating_sub(tail_len);
            self.append_state_trailer(rest.get(..keep_end).unwrap_or_default());
            self.pending
                .push_str(rest.get(keep_end..).unwrap_or_default());
        }

        None
    }

    /// Borrow output accumulated so far (for timeout/disconnect diagnostics).
    pub fn partial_output(&self) -> &str {
        &self.output
    }

    pub const fn is_truncated(&self) -> bool {
        self.truncated
    }

    fn append_output(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        let max_bytes = self.limits.max_output_bytes;
        if self.output.len() >= max_bytes {
            self.truncated = true;
            return;
        }
        let remaining = max_bytes.saturating_sub(self.output.len());
        if text.len() <= remaining {
            self.output.push_str(text);
        } else {
            let boundary = text.floor_char_boundary(remaining);
            self.output
                .push_str(text.get(..boundary).unwrap_or_default());
            self.truncated = true;
        }
    }

    fn append_state_trailer(&mut self, text: &str) {
        if text.is_empty() || self.state_overflow {
            return;
        }
        let new_len = self.state_trailer.len().saturating_add(text.len());
        if new_len > self.limits.max_state_trailer_bytes {
            self.state_overflow = true;
            self.state_trailer.clear();
            return;
        }
        self.state_trailer.push_str(text);
    }

    fn finalize_frame(&mut self) -> ParsedShellFrame {
        let exit_code = self.exit_code.unwrap_or(-1);
        let parsed_state = if self.state_overflow {
            None
        } else {
            parse_state_trailer(&self.state_trailer, &self.token, self.limits)
        };
        let (captured_cwd, captured_env, state_captured) = match parsed_state {
            Some((cwd, env)) => (cwd, Some(env), true),
            None => (None, None, false),
        };
        ParsedShellFrame {
            exit_code,
            stdout: std::mem::take(&mut self.output),
            truncated: self.truncated,
            captured_cwd,
            captured_env,
            state_captured,
        }
    }
}

pub(super) fn decode_utf8_streaming(carry: &mut Vec<u8>, incoming: &[u8]) -> String {
    carry.extend_from_slice(incoming);
    let mut out = String::new();
    loop {
        match std::str::from_utf8(carry) {
            Ok(valid) => {
                out.push_str(valid);
                carry.clear();
                break;
            }
            Err(error) => {
                let valid_up_to = error.valid_up_to();
                if valid_up_to > 0 {
                    if let Ok(valid) =
                        std::str::from_utf8(carry.get(..valid_up_to).unwrap_or_default())
                    {
                        out.push_str(valid);
                    }
                }
                if let Some(invalid_len) = error.error_len() {
                    out.push('\u{FFFD}');
                    let next_start = valid_up_to.saturating_add(invalid_len);
                    let remaining = carry.get(next_start..).unwrap_or_default().to_vec();
                    *carry = remaining;
                } else {
                    let remaining = carry.get(valid_up_to..).unwrap_or_default().to_vec();
                    *carry = remaining;
                    break;
                }
            }
        }
    }
    out
}

fn shell_single_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

fn delimiter_tail_len(text: &str, delimiter: &str) -> usize {
    let max_probe = text.len().min(delimiter.len().saturating_sub(1));
    for size in (1..=max_probe).rev() {
        if let Some(prefix) = delimiter.get(..size) {
            if text.ends_with(prefix) {
                return size;
            }
        }
    }
    0
}

fn parse_exit_code_suffix(after_prefix: &str) -> Option<(i32, usize)> {
    let us_pos = after_prefix.find('\x1f')?;
    if us_pos == 0 || us_pos > 3 {
        return None;
    }
    let digits = after_prefix.get(..us_pos)?;
    if !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let code: i32 = digits.parse().ok()?;
    (0..=255).contains(&code).then_some((code, us_pos + 1))
}

fn is_partial_exit_code_suffix(after_prefix: &str) -> bool {
    after_prefix.len() <= 3 && after_prefix.bytes().all(|byte| byte.is_ascii_digit())
}

fn parse_state_trailer(
    trailer: &str,
    token: &str,
    limits: PersistentShellLimits,
) -> Option<(Option<String>, BTreeMap<String, String>)> {
    let cwd_marker = format!("\x1eOMS_{token}:cwd\x1f");
    let env_marker = format!("\x1eOMS_{token}:env\x1f");

    // Require UNIQUE occurrences of each state marker (fail closed against spoofing!).
    let cwd_pos = find_unique_substring(trailer, &cwd_marker)?;
    let env_pos = find_unique_substring(trailer, &env_marker)?;
    if cwd_pos >= env_pos {
        return None;
    }

    let cwd_start = cwd_pos.saturating_add(cwd_marker.len());
    let cwd_raw = trailer
        .get(cwd_start..env_pos)?
        .trim_end_matches(['\r', '\n']);
    let cwd = if !cwd_raw.is_empty()
        && cwd_raw.starts_with('/')
        && cwd_raw.len() <= limits.max_cwd_bytes
        && !cwd_raw
            .bytes()
            .any(|byte| byte == 0 || byte == b'\n' || byte == b'\r')
    {
        Some(cwd_raw.to_owned())
    } else {
        None
    };

    let env_start = env_pos.saturating_add(env_marker.len());
    let env_raw = trailer.get(env_start..)?;
    let env = parse_export_p_block(env_raw, limits);

    Some((cwd, env))
}

fn find_unique_substring(haystack: &str, needle: &str) -> Option<usize> {
    let first = haystack.find(needle)?;
    let search_after = first.saturating_add(needle.len());
    if haystack.get(search_after..)?.contains(needle) {
        return None;
    }
    Some(first)
}

fn parse_export_p_block(raw: &str, limits: PersistentShellLimits) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    let lines: Vec<&str> = raw
        .lines()
        .map(|line| line.trim_end_matches('\r'))
        .collect();
    let mut iter = lines.into_iter();
    while let Some(line) = iter.next() {
        if env.len() >= limits.max_env_vars {
            break;
        }
        let trimmed = line.trim_start();
        let rest = if let Some(after) = trimmed.strip_prefix("export ") {
            after.trim_start()
        } else if let Some(after) = trimmed.strip_prefix("declare -x ") {
            after.trim_start()
        } else if let Some(after) = trimmed.strip_prefix("typeset -x ") {
            after.trim_start()
        } else {
            continue;
        };
        let Some((name, raw_val)) = rest.split_once('=') else {
            continue;
        };
        if !is_safe_posix_ident(name) || is_filtered_env_var(name) {
            continue;
        }
        let mut combined = raw_val.to_owned();
        while !is_balanced_shell_quoted_value(&combined) {
            let Some(next_line) = iter.next() else {
                break;
            };
            combined.push('\n');
            combined.push_str(next_line);
            if combined.len() > limits.max_env_value_bytes.saturating_mul(2) {
                break;
            }
        }
        if !is_balanced_shell_quoted_value(&combined) {
            continue;
        }
        let decoded = unquote_shell_export_value(&combined);
        if decoded.len() <= limits.max_env_value_bytes && !decoded.contains('\0') {
            env.insert(name.to_owned(), decoded);
        }
    }
    env
}

fn is_safe_posix_ident(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn is_filtered_env_var(name: &str) -> bool {
    name.starts_with("DYLD_")
        || name.starts_with("LD_")
        || name.starts_with("__OMS_")
        || name.starts_with("__oms_")
        || matches!(
            name,
            "_" | "SHLVL"
                | "PWD"
                | "OLDPWD"
                | "PPID"
                | "RANDOM"
                | "SECONDS"
                | "LINENO"
                | "EPOCHSECONDS"
                | "EPOCHREALTIME"
                | "BASH_ENV"
                | "ENV"
                | "PROMPT_COMMAND"
                | "IFS"
                | "PS4"
                | "CDPATH"
                | "GLOBIGNORE"
                | "SHELLOPTS"
                | "BASHOPTS"
        )
}

fn is_balanced_shell_quoted_value(val: &str) -> bool {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for ch in val.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if !in_single && ch == '\\' {
            escaped = true;
            continue;
        }
        if !in_double && ch == '\'' {
            in_single = !in_single;
            continue;
        }
        if !in_single && ch == '"' {
            in_double = !in_double;
        }
    }
    !in_single && !in_double
}

fn unquote_shell_export_value(raw: &str) -> String {
    let trimmed = raw.trim();
    let mut out = String::with_capacity(trimmed.len());
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut chars = trimmed.chars().peekable();

    while let Some(ch) = chars.next() {
        if escaped {
            out.push(ch);
            escaped = false;
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                out.push(ch);
            }
            continue;
        }
        if in_double {
            if ch == '"' {
                in_double = false;
            } else if ch == '\\' {
                if let Some(&next) = chars.peek() {
                    if matches!(next, '\\' | '"' | '$' | '`' | '\n') {
                        let _ = chars.next();
                        if next != '\n' {
                            out.push(next);
                        }
                        continue;
                    }
                }
                out.push('\\');
            } else {
                out.push(ch);
            }
            continue;
        }
        match ch {
            '\'' => in_single = true,
            '"' => in_double = true,
            '\\' => escaped = true,
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_parser_handles_byte_splits_lookalikes_and_rejects_spoofed_state_markers() {
        let token = "abcdef0123456789abcdef0123456789";
        let mut parser = ShellFrameParser::new(token, PersistentShellLimits::default());

        let stream = format!(
            "login banner noise\n\
             \x1eOMS_{token}:begin\x1f\
             hello world\n\
             lookalike: \x1eOMS_{token}:end:999\x1f still stdout\n\
             \x1eOMS_{token}:end:42\x1f\
             \x1eOMS_{token}:cwd\x1f/srv/app\n\
             \x1eOMS_{token}:env\x1fexport APP_MODE='prod'\nexport LD_PRELOAD='/evil.so'\n\
             \x1eOMS_{token}:done\x1f\n"
        );

        let mut completed = None;
        for ch in stream.chars() {
            let mut buf = [0u8; 4];
            let single = ch.encode_utf8(&mut buf);
            if let Some(frame) = parser.push(single) {
                completed = Some(frame);
                break;
            }
        }

        let frame = completed.expect("frame must complete");
        assert_eq!(frame.exit_code, 42);
        assert!(frame.state_captured);
        assert_eq!(
            frame.stdout,
            format!("hello world\nlookalike: \x1eOMS_{token}:end:999\x1f still stdout\n")
        );
        assert_eq!(frame.captured_cwd.as_deref(), Some("/srv/app"));
        let env = frame.captured_env.expect("captured env");
        assert_eq!(env.get("APP_MODE").map(String::as_str), Some("prod"));
        assert!(
            !env.contains_key("LD_PRELOAD"),
            "dangerous code-loading env vars must be filtered"
        );

        // Duplicated state marker (spoofing attempt) must fail closed on state capture!
        let mut spoof_parser = ShellFrameParser::new(token, PersistentShellLimits::default());
        let spoofed = format!(
            "\x1eOMS_{token}:begin\x1fok\n\
             \x1eOMS_{token}:end:0\x1f\
             \x1eOMS_{token}:cwd\x1f/tmp\n\
             \x1eOMS_{token}:cwd\x1f/etc\n\
             \x1eOMS_{token}:env\x1fexport FOO='1'\n\
             \x1eOMS_{token}:done\x1f\n"
        );
        let spoof_frame = spoof_parser.push(&spoofed).expect("frame completes");
        assert_eq!(spoof_frame.exit_code, 0);
        assert!(
            !spoof_frame.state_captured,
            "duplicate :cwd marker must fail closed"
        );
        assert!(spoof_frame.captured_cwd.is_none());
        assert!(spoof_frame.captured_env.is_none());
    }
}
