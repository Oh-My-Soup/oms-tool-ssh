//! Hardened OpenSSH command-line arguments and clean environment.

use std::path::{Path, PathBuf};

use oms_confinement::CHILD_LOCALE;

use super::installed_client::{NULL_DEVICE, ssh_program};
use crate::{
    auth::AuthMethod,
    endpoint::SshEndpoint,
    error::SshError,
    security::{
        SshForwardType, SshPortForward, parse_port_forward_str, validate_no_control_chars,
        validate_ssh_host, validate_ssh_user,
    },
};

/// Built hardened `ssh` invocation specification (guaranteed free of option injection).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltOpenSshCommand {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub clean_env: Vec<(String, String)>,
}

/// Hardened OpenSSH `ssh` command-line builder enforcing:
/// - `-oBatchMode=yes`
/// - `-oStrictHostKeyChecking=yes`
/// - `-F none`, so that no `ssh_config` file is read
/// - `-oUserKnownHostsFile=<verified_path>`
/// - `-oGlobalKnownHostsFile=` with the null device
/// - `-oProxyCommand=none`
/// - `-oPermitLocalCommand=no`
/// - `-oForwardAgent=no`
/// - `--` end-of-options sentinel immediately before `<hostname>` and optional `<remote_command>`
/// - Scrubbed clean environment (`LANG`, `LC_ALL`, `TERM`, plus `SSH_AUTH_SOCK` only for `AuthMethod::Agent`).
#[derive(Debug, Clone)]
pub struct OpenSshCommandBuilder {
    ssh_program: PathBuf,
    known_hosts_file: PathBuf,
    connect_timeout_secs: u64,
    agent_sock: Option<String>,
}

impl OpenSshCommandBuilder {
    /// Commands for the OpenSSH client that is installed on this system.
    pub fn for_installed_client(known_hosts_file: impl Into<PathBuf>) -> Self {
        Self::new(ssh_program(), known_hosts_file)
    }

    pub fn new(ssh_program: impl Into<PathBuf>, known_hosts_file: impl Into<PathBuf>) -> Self {
        Self {
            ssh_program: ssh_program.into(),
            known_hosts_file: known_hosts_file.into(),
            connect_timeout_secs: 15,
            agent_sock: None,
        }
    }

    pub fn with_connect_timeout_secs(mut self, secs: u64) -> Self {
        self.connect_timeout_secs = secs.clamp(1, 120);
        self
    }

    pub fn with_agent_sock(mut self, sock_path: impl Into<String>) -> Self {
        self.agent_sock = Some(sock_path.into());
        self
    }

    /// Build a hardened `ssh` argv + clean env for `endpoint`, `auth`, `forwards`, and optional `remote_command`.
    pub fn build(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        forwards: &[SshPortForward],
        identity_file_from_broker: Option<&Path>,
        remote_command: Option<&str>,
    ) -> Result<BuiltOpenSshCommand, SshError> {
        // Re-validate host and username at the argv boundary (defense-in-depth!).
        let validated_host = validate_ssh_host(&endpoint.host)?;
        let validated_user = match &endpoint.username {
            Some(user) => Some(validate_ssh_user(user)?),
            None => None,
        };
        if let Some(cmd) = remote_command {
            if cmd.bytes().any(|byte| byte == 0) {
                return Err(SshError::OptionInjectionBlocked(
                    "remote SSH command must not contain NUL bytes".to_owned(),
                ));
            }
        }

        let known_hosts = known_hosts_value(&self.known_hosts_file)?;

        let mut args = vec![
            "-F".to_owned(),
            "none".to_owned(),
            "-oBatchMode=yes".to_owned(),
            "-oStrictHostKeyChecking=yes".to_owned(),
            format!("-oUserKnownHostsFile={known_hosts}"),
            format!("-oGlobalKnownHostsFile={NULL_DEVICE}"),
            "-oProxyCommand=none".to_owned(),
            "-oProxyJump=none".to_owned(),
            "-oPermitLocalCommand=no".to_owned(),
            "-oKnownHostsCommand=none".to_owned(),
            "-oClearAllForwardings=yes".to_owned(),
            "-oControlMaster=no".to_owned(),
            "-oControlPath=none".to_owned(),
            "-oForwardAgent=no".to_owned(),
            format!("-oConnectTimeout={}", self.connect_timeout_secs),
            "-p".to_owned(),
            endpoint.port.to_string(),
        ];

        if let Some(user) = validated_user {
            args.push("-l".to_owned());
            args.push(user);
        }

        if let Some(id_file) = identity_file_from_broker {
            let id_str = id_file.to_str().ok_or_else(|| {
                SshError::InvalidArgument("broker identity file path must be UTF-8".to_owned())
            })?;
            validate_no_control_chars(id_str, "identity_file")?;
            if id_str.starts_with('-') {
                return Err(SshError::OptionInjectionBlocked(
                    "broker identity file path must not start with `-`".to_owned(),
                ));
            }
            args.push("-oIdentitiesOnly=yes".to_owned());
            args.push("-i".to_owned());
            args.push(id_str.to_owned());
        }

        for fwd in forwards {
            let expected_type = match fwd.flag.as_str() {
                "-L" => SshForwardType::Local,
                "-R" => SshForwardType::Remote,
                "-D" => SshForwardType::Dynamic,
                other => {
                    return Err(SshError::OptionInjectionBlocked(format!(
                        "forbidden SSH forward flag `{other}`; expected `-L`, `-R`, or `-D`"
                    )));
                }
            };
            validate_no_control_chars(&fwd.spec, "forward spec")?;
            if fwd.spec.starts_with('-') || fwd.spec.chars().any(char::is_whitespace) {
                return Err(SshError::OptionInjectionBlocked(format!(
                    "malformed SSH forward spec `{}`",
                    fwd.spec
                )));
            }
            let validated_fwd = parse_port_forward_str(&fwd.spec, expected_type)?;
            if validated_fwd.flag != fwd.flag {
                return Err(SshError::OptionInjectionBlocked(format!(
                    "SSH forward spec `{}` conflicts with flag `{}`",
                    fwd.spec, fwd.flag
                )));
            }
            args.push(validated_fwd.flag);
            args.push(validated_fwd.spec);
        }

        if remote_command.is_none() {
            args.push("-N".to_owned());
        }

        // Guaranteed `--` end-of-options sentinel before positional destination & remote command!
        args.push("--".to_owned());
        args.push(validated_host);

        if let Some(cmd) = remote_command {
            args.push(cmd.to_owned());
        }

        let mut clean_env = vec![
            ("LANG".to_owned(), CHILD_LOCALE.to_owned()),
            ("LC_ALL".to_owned(), CHILD_LOCALE.to_owned()),
            ("TERM".to_owned(), "dumb".to_owned()),
        ];
        if matches!(auth, AuthMethod::Agent) {
            if let Some(sock) = &self.agent_sock {
                clean_env.push(("SSH_AUTH_SOCK".to_owned(), sock.clone()));
            }
        }

        Ok(BuiltOpenSshCommand {
            program: self.ssh_program.clone(),
            args,
            clean_env,
        })
    }
}

/// The path as the value of an `ssh_config` option. OpenSSH splits it at whitespace unless it is in
/// double quotes, and replaces `%` sequences and `${NAME}`.
fn known_hosts_value(file: &Path) -> Result<String, SshError> {
    let path = file.to_str().ok_or_else(|| {
        SshError::InvalidArgument("known_hosts path must be valid UTF-8".to_owned())
    })?;
    validate_no_control_chars(path, "known_hosts_file")?;
    // Windows takes both separators, but `\` can escape the next character.
    let path = if cfg!(windows) {
        path.replace('\\', "/")
    } else {
        path.to_owned()
    };
    let needs_quotes = path.contains(|ch: char| ch.is_whitespace() || ch == '\'');
    if path.is_empty()
        || path.contains('"')
        || path.contains("${")
        || (needs_quotes && path.contains('\\'))
    {
        return Err(SshError::OptionInjectionBlocked(
            "known_hosts_file must be non-empty and must not contain double quotes or `${`, nor a backslash together with whitespace or a single quote"
                .to_owned(),
        ));
    }
    let path = path.replace('%', "%%");
    Ok(if needs_quotes {
        format!("\"{path}\"")
    } else {
        path
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_hosts_paths_keep_their_meaning_in_an_option() {
        for (path, value) in [
            ("/home/user/.ssh/known_hosts", "/home/user/.ssh/known_hosts"),
            (
                "/home/first last/known_hosts",
                "\"/home/first last/known_hosts\"",
            ),
            ("/home/o'neil/known_hosts", "\"/home/o'neil/known_hosts\""),
            ("/home/100%d/known_hosts", "/home/100%%d/known_hosts"),
        ] {
            assert_eq!(known_hosts_value(Path::new(path)).unwrap(), value);
        }
        for path in ["", "/a\"b", "/a\nb", "/${HOME}/a"] {
            assert!(known_hosts_value(Path::new(path)).is_err(), "{path:?}");
        }
        let with_backslash = known_hosts_value(Path::new(r"C:\Users\First Last\known_hosts"));
        if cfg!(windows) {
            assert_eq!(
                with_backslash.unwrap(),
                "\"C:/Users/First Last/known_hosts\""
            );
        } else {
            assert!(with_backslash.is_err());
        }
    }
}
