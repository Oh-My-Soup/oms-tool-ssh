//! Runs a command on the host of a session and reports how it ended.

use std::time::Duration;

use oms_contracts::{ContentBlock, ToolInvocation, ToolOutput};
use oms_sdk::{ToolExecutionContext, is_bidi_control, sanitize_terminal_text};

use super::{
    SshTool,
    config::{MAX_EXEC_TIMEOUT_MS, MAX_OUTPUT_BYTES_CAP},
    input::SshToolInput,
};
use crate::error::SshError;

impl SshTool {
    pub(super) async fn handle_exec(
        &self,
        input: &SshToolInput,
        invocation: &ToolInvocation,
        ctx: &mut ToolExecutionContext,
    ) -> Result<ToolOutput, SshError> {
        let raw_cmd = input.command.as_deref().ok_or_else(|| {
            SshError::InvalidArgument("exec requires a non-empty `command` string".to_owned())
        })?;
        if raw_cmd.trim().is_empty() {
            return Err(SshError::InvalidArgument(
                "exec `command` must not be empty".to_owned(),
            ));
        }
        // Reject NUL, raw ESC, non-whitespace C0/C1 controls, and Unicode bidi overrides in remote commands.
        for ch in raw_cmd.chars() {
            let cp = ch as u32;
            let is_disallowed_ctrl = (cp < 0x20 && !matches!(ch, '\t' | '\n' | '\r'))
                || cp == 0x7f
                || (0x80..=0x9f).contains(&cp);
            if ch == '\0' || ch == '\x1b' || is_bidi_control(ch) || is_disallowed_ctrl {
                return Err(SshError::OptionInjectionBlocked(format!(
                    "remote SSH command contains forbidden control character U+{cp:04X}"
                )));
            }
        }

        let (target_name, remote_cwd) = self.resolve_exec_session(input)?;
        let (endpoint, auth, proxy_jump) = self.open_session_with_proxy_jump(&target_name)?;
        let host_key_policy = self.open_session_host_key_policy(&target_name)?;

        // 1. Re-validate NetworkConnect (+ optional SecretUse) capability before execution,
        //    including any ProxyJump hops bound to this session.
        self.enforce_endpoint_capabilities(&endpoint, &auth, &invocation.granted_capabilities)?;
        for jump_hop in &proxy_jump {
            self.enforce_endpoint_capabilities(
                jump_hop,
                &crate::auth::AuthMethod::Agent,
                &invocation.granted_capabilities,
            )?;
        }

        // 2. Mandatory host-key re-verification before exec (MITM fail-closed!).
        let verified_fp = self
            .verify_endpoint_host_key(&endpoint, &proxy_jump, host_key_policy.as_ref())
            .await?;

        let timeout_ms = match input.timeout_ms {
            None => self.config.default_exec_timeout_ms,
            Some(0) => {
                return Err(SshError::InvalidArgument(
                    "timeout_ms must be >= 1".to_owned(),
                ));
            }
            Some(ms) => ms.min(MAX_EXEC_TIMEOUT_MS),
        };
        let max_output_bytes = match input.max_output_bytes {
            None => self.config.default_max_output_bytes,
            Some(0) => {
                return Err(SshError::InvalidArgument(
                    "max_output_bytes must be >= 1".to_owned(),
                ));
            }
            Some(bytes) => bytes.min(MAX_OUTPUT_BYTES_CAP),
        };

        let effective_command = match &remote_cwd {
            Some(dir) => command_in_directory(dir, raw_cmd),
            None => raw_cmd.to_owned(),
        };

        let outcome = self
            .config
            .transport
            .exec_command_with_stdin_and_proxy_jump(
                &endpoint,
                &auth,
                &effective_command,
                &[],
                &proxy_jump,
                Duration::from_millis(timeout_ms),
                max_output_bytes,
                &mut ctx.cancel,
            )
            .await?;

        // Each stream on its own, so that an unfinished escape sequence cannot hide what follows.
        let stdout = sanitize_terminal_text(&outcome.stdout);
        let stderr = sanitize_terminal_text(&outcome.stderr);
        let mut rendered = stdout.clone();
        if !stderr.is_empty() {
            if !rendered.is_empty() && !rendered.ends_with('\n') {
                rendered.push('\n');
            }
            rendered.push_str("[stderr]\n");
            rendered.push_str(&stderr);
        }
        // Ending the client says nothing about the command on the other machine.
        if outcome.timed_out {
            return Err(SshError::TimedOut(format!(
                "no result within {timeout_ms}ms. The command may still run on `{}`. Output so far:\n{}",
                endpoint.format_address(),
                output_tail(&rendered)
            )));
        }
        // `ssh` exits with 255 for its own errors. Without a code a signal killed it.
        if matches!(outcome.exit_code, None | Some(255)) {
            return Err(SshError::ConnectionLost(format!(
                "`ssh` ended without the exit code of the command, which may have run on `{}`:\n{}",
                endpoint.format_address(),
                output_tail(&rendered)
            )));
        }
        if outcome.truncated {
            if !rendered.is_empty() && !rendered.ends_with('\n') {
                rendered.push('\n');
            }
            rendered.push_str("[output truncated to ");
            rendered.push_str(&max_output_bytes.to_string());
            rendered.push_str(" bytes]");
        }
        let is_error = outcome.exit_code != Some(0);
        if rendered.is_empty() && is_error {
            rendered = format!("SSH command exited with code {:?}", outcome.exit_code);
        }

        Ok(ToolOutput {
            content_blocks: vec![ContentBlock::Text { text: rendered }],
            details_json: serde_json::json!({
                "op": "exec",
                "session": target_name,
                "address": endpoint.format_address(),
                "host_key_fingerprint": verified_fp,
                "exit_code": outcome.exit_code,
                "stdout": stdout,
                "stderr": stderr,
                "timed_out": outcome.timed_out,
                "truncated": outcome.truncated,
            }),
            is_error,
            artifacts: Vec::new(),
        })
    }
}

fn shell_single_quote(path: &str) -> String {
    format!("'{}'", path.replace('\'', "'\\''"))
}

/// `command` for the remote shell, run in `dir`. A leading `~` is the home directory.
///
/// The closing parenthesis has a line of its own, because the command can end with a comment or a
/// here-document.
fn command_in_directory(dir: &str, command: &str) -> String {
    let target = if dir == "~" {
        "\"$HOME\"".to_owned()
    } else if let Some(below_home) = dir.strip_prefix("~/") {
        format!("\"$HOME\"/{}", shell_single_quote(below_home))
    } else {
        shell_single_quote(dir)
    };
    format!("cd -- {target} && ( {command}\n)")
}

/// The end of the output, short enough for an error message.
fn output_tail(output: &str) -> &str {
    const MAX_TAIL_BYTES: usize = 4096;
    let start = output.ceil_char_boundary(output.len().saturating_sub(MAX_TAIL_BYTES));
    output.get(start..).unwrap_or_default()
}
