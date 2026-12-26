//! Hardened OpenSSH command-line arguments and clean environment.

use std::path::{Path, PathBuf};

use oms_confinement::CHILD_LOCALE;

use super::installed_client::{NULL_DEVICE, ssh_program};
use crate::{
    auth::AuthMethod,
    control_master::{ControlCommand, MAX_CONTROL_PERSIST_SECS, MIN_CONTROL_PERSIST_SECS},
    credential_broker::{ASKPASS_SECRET_FILE_ENV, AskpassConfig},
    endpoint::SshEndpoint,
    error::SshError,
    security::{
        SshForwardType, SshPortForward, parse_port_forward_str, validate_no_control_chars,
        validate_ssh_host, validate_ssh_user,
    },
    ssh_config::MAX_PROXY_JUMP_HOPS,
};

/// `ControlMaster` multiplexing mode for [`OpenSshCommandOptions`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ControlMasterArgMode<'a> {
    /// Disable multiplexing (`-oControlMaster=no -oControlPath=none`).
    #[default]
    Disabled,
    /// Reuse or auto-create a multiplexed master socket (`-oControlMaster=auto`).
    Auto {
        socket_path: &'a Path,
        persist_secs: u64,
    },
    /// Explicitly start a background multiplexing master (`-M -N -f -oControlMaster=yes`).
    StartMaster {
        socket_path: &'a Path,
        persist_secs: u64,
    },
    /// Send a multiplexing control command (`-O check|forward|cancel|stop|exit`).
    ControlOp {
        command: ControlCommand,
        socket_path: &'a Path,
    },
}

/// Options for [`OpenSshCommandBuilder::build_with_options`].
#[derive(Debug, Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag controls an independent OpenSSH CLI switch"
)]
pub struct OpenSshCommandOptions<'a> {
    pub forwards: &'a [SshPortForward],
    pub identity_file_from_broker: Option<&'a Path>,
    pub askpass: Option<&'a AskpassConfig>,
    pub control_master: ControlMasterArgMode<'a>,
    pub proxy_jump: &'a [SshEndpoint],
    pub remote_command: Option<&'a str>,
    /// Override `-oClearAllForwardings=yes|no` (`None` = `yes` when `forwards` is empty and not a
    /// forward control op, `no` when active forwards are passed so OpenSSH does not clear them).
    pub clear_all_forwardings: Option<bool>,
    /// Pass `-oExitOnForwardFailure=yes`, `-oServerAliveInterval=30`, `-oServerAliveCountMax=3`.
    pub exit_on_forward_failure: bool,
    /// Pass `-T` to disable pseudo-terminal allocation (used by persistent remote shells).
    pub disable_tty: bool,
    /// Pass `-n` to redirect stdin from `/dev/null`.
    pub no_stdin: bool,
    /// Pass `-N` when no remote command is executed.
    pub no_remote_command: bool,
}

impl Default for OpenSshCommandOptions<'_> {
    fn default() -> Self {
        Self {
            forwards: &[],
            identity_file_from_broker: None,
            askpass: None,
            control_master: ControlMasterArgMode::Disabled,
            proxy_jump: &[],
            remote_command: None,
            clear_all_forwardings: None,
            exit_on_forward_failure: false,
            disable_tty: false,
            no_stdin: false,
            no_remote_command: false,
        }
    }
}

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
/// - `-oProxyJump=<validated_hops|none>` strictly before `-oProxyCommand=none` (OpenSSH
///   first-match-wins precedence requires `ProxyJump` before `ProxyCommand=none` so jump hops
///   take effect while still blocking any fallback `ProxyCommand`)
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

    pub fn known_hosts_file(&self) -> &Path {
        &self.known_hosts_file
    }

    pub fn ssh_program(&self) -> &Path {
        &self.ssh_program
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
        let options = OpenSshCommandOptions {
            forwards,
            identity_file_from_broker,
            remote_command,
            clear_all_forwardings: Some(true),
            no_remote_command: remote_command.is_none(),
            ..OpenSshCommandOptions::default()
        };
        self.build_with_options(endpoint, auth, &options)
    }

    /// Build a hardened `ssh` argv + clean env with full control over brokered askpass auth,
    /// `ControlMaster` multiplexing, `ProxyJump`, port forwards, and TTY/stdin behavior.
    pub fn build_with_options(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        options: &OpenSshCommandOptions<'_>,
    ) -> Result<BuiltOpenSshCommand, SshError> {
        // Re-validate host and username at the argv boundary (defense-in-depth!).
        let validated_host = validate_ssh_host(&endpoint.host)?;
        let validated_user = match &endpoint.username {
            Some(user) => Some(validate_ssh_user(user)?),
            None => None,
        };
        if let Some(cmd) = options.remote_command {
            if cmd.bytes().any(|byte| byte == 0) {
                return Err(SshError::OptionInjectionBlocked(
                    "remote SSH command must not contain NUL bytes".to_owned(),
                ));
            }
        }

        // `ssh` starts another `ssh` for the jump host. That one inherits the environment with the
        // askpass helper, but not the `-o` options, so it could send the password to the jump host.
        if matches!(auth, AuthMethod::PasswordHandle(_)) && !options.proxy_jump.is_empty() {
            return Err(SshError::CapabilityDenied(
                "password login through `ProxyJump` is refused, because the jump host could receive the password; use a key or the SSH agent"
                    .to_owned(),
            ));
        }

        let known_hosts = known_hosts_value(&self.known_hosts_file)?;
        let proxy_jump_opt = format_proxy_jump_option(options.proxy_jump)?;

        let is_forward_control_op = matches!(
            options.control_master,
            ControlMasterArgMode::ControlOp {
                command: ControlCommand::Forward | ControlCommand::Cancel,
                ..
            }
        );
        let clear_all = options
            .clear_all_forwardings
            .unwrap_or(options.forwards.is_empty() && !is_forward_control_op);
        let clear_all_val = if clear_all { "yes" } else { "no" };

        let use_askpass =
            matches!(auth, AuthMethod::PasswordHandle(_)) && options.askpass.is_some();

        let mut args = vec![
            "-F".to_owned(),
            "none".to_owned(),
            if use_askpass {
                "-oBatchMode=no".to_owned()
            } else {
                "-oBatchMode=yes".to_owned()
            },
            "-oStrictHostKeyChecking=yes".to_owned(),
            format!("-oUserKnownHostsFile={known_hosts}"),
            format!("-oGlobalKnownHostsFile={NULL_DEVICE}"),
            proxy_jump_opt,
            "-oProxyCommand=none".to_owned(),
            "-oPermitLocalCommand=no".to_owned(),
            "-oKnownHostsCommand=none".to_owned(),
            format!("-oClearAllForwardings={clear_all_val}"),
        ];

        match options.control_master {
            ControlMasterArgMode::Disabled => {
                args.push("-oControlMaster=no".to_owned());
                args.push("-oControlPath=none".to_owned());
            }
            ControlMasterArgMode::Auto {
                socket_path,
                persist_secs,
            } => {
                let path_val = known_hosts_value(socket_path)?;
                let clamped_ttl =
                    persist_secs.clamp(MIN_CONTROL_PERSIST_SECS, MAX_CONTROL_PERSIST_SECS);
                args.push("-oControlMaster=auto".to_owned());
                args.push(format!("-oControlPath={path_val}"));
                args.push(format!("-oControlPersist={clamped_ttl}"));
            }
            ControlMasterArgMode::StartMaster {
                socket_path,
                persist_secs,
            } => {
                let path_val = known_hosts_value(socket_path)?;
                let clamped_ttl =
                    persist_secs.clamp(MIN_CONTROL_PERSIST_SECS, MAX_CONTROL_PERSIST_SECS);
                args.push("-M".to_owned());
                args.push("-N".to_owned());
                args.push("-f".to_owned());
                args.push("-oControlMaster=yes".to_owned());
                args.push(format!("-oControlPath={path_val}"));
                args.push(format!("-oControlPersist={clamped_ttl}"));
            }
            ControlMasterArgMode::ControlOp {
                command,
                socket_path,
            } => {
                let path_val = known_hosts_value(socket_path)?;
                args.push("-O".to_owned());
                args.push(command.as_arg().to_owned());
                args.push(format!("-oControlPath={path_val}"));
            }
        }

        args.push("-oForwardAgent=no".to_owned());
        args.push(format!("-oConnectTimeout={}", self.connect_timeout_secs));
        if options.exit_on_forward_failure {
            args.push("-oExitOnForwardFailure=yes".to_owned());
            args.push("-oServerAliveInterval=30".to_owned());
            args.push("-oServerAliveCountMax=3".to_owned());
        }
        if use_askpass {
            args.push("-oNumberOfPasswordPrompts=1".to_owned());
            args.push("-oPubkeyAuthentication=no".to_owned());
            args.push("-oIdentitiesOnly=yes".to_owned());
            args.push("-oPreferredAuthentications=keyboard-interactive,password".to_owned());
        }
        if options.disable_tty {
            args.push("-T".to_owned());
        }
        if options.no_stdin {
            args.push("-n".to_owned());
        }

        args.push("-p".to_owned());
        args.push(endpoint.port.to_string());

        if let Some(user) = validated_user {
            args.push("-l".to_owned());
            args.push(user);
        }

        if let Some(id_file) = options.identity_file_from_broker {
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

        for fwd in options.forwards {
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

        let already_has_no_cmd = matches!(
            options.control_master,
            ControlMasterArgMode::StartMaster { .. } | ControlMasterArgMode::ControlOp { .. }
        );
        if options.no_remote_command && options.remote_command.is_none() && !already_has_no_cmd {
            args.push("-N".to_owned());
        }

        // Guaranteed `--` end-of-options sentinel before positional destination & remote command!
        args.push("--".to_owned());
        args.push(validated_host);

        if let Some(cmd) = options.remote_command {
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
        } else if use_askpass {
            if let Some(askpass) = options.askpass {
                let prog_str = askpass.program.to_str().ok_or_else(|| {
                    SshError::InvalidArgument("askpass program path must be UTF-8".to_owned())
                })?;
                let secret_str = askpass.secret_file.to_str().ok_or_else(|| {
                    SshError::InvalidArgument("askpass secret file path must be UTF-8".to_owned())
                })?;
                validate_no_control_chars(prog_str, "SSH_ASKPASS")?;
                validate_no_control_chars(secret_str, ASKPASS_SECRET_FILE_ENV)?;
                clean_env.push(("SSH_ASKPASS".to_owned(), prog_str.to_owned()));
                clean_env.push(("SSH_ASKPASS_REQUIRE".to_owned(), "force".to_owned()));
                clean_env.push(("DISPLAY".to_owned(), ":0".to_owned()));
                clean_env.push((ASKPASS_SECRET_FILE_ENV.to_owned(), secret_str.to_owned()));
            }
        }

        Ok(BuiltOpenSshCommand {
            program: self.ssh_program.clone(),
            args,
            clean_env,
        })
    }
}

fn format_proxy_jump_option(hops: &[SshEndpoint]) -> Result<String, SshError> {
    if hops.is_empty() {
        return Ok("-oProxyJump=none".to_owned());
    }
    if hops.len() > MAX_PROXY_JUMP_HOPS {
        return Err(SshError::InvalidArgument(format!(
            "ProxyJump exceeds maximum of {MAX_PROXY_JUMP_HOPS} hops"
        )));
    }
    let mut formatted = Vec::with_capacity(hops.len());
    for hop in hops {
        let host = validate_ssh_host(&hop.host)?;
        let user = match &hop.username {
            Some(name) => Some(validate_ssh_user(name)?),
            None => None,
        };
        if hop.port == 0 {
            return Err(SshError::InvalidArgument(
                "ProxyJump hop port must be 1..=65535".to_owned(),
            ));
        }
        let validated_ep = SshEndpoint {
            host,
            username: user,
            port: hop.port,
            explicit_port: hop.explicit_port,
        };
        formatted.push(validated_ep.format_address());
    }
    Ok(format!("-oProxyJump={}", formatted.join(",")))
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

    #[test]
    fn a_password_is_never_used_together_with_a_jump_host() {
        let endpoint = |host: &str| SshEndpoint {
            host: host.to_owned(),
            username: None,
            port: 22,
            explicit_port: false,
        };
        let hops = [endpoint("bastion.example.com")];
        let auth = AuthMethod::PasswordHandle(
            oms_contracts::SecretHandleId::new("login").expect("valid handle"),
        );
        let build = |proxy_jump| {
            OpenSshCommandBuilder::new("/usr/bin/ssh", "/tmp/known_hosts").build_with_options(
                &endpoint("target.example.com"),
                &auth,
                &OpenSshCommandOptions {
                    proxy_jump,
                    ..OpenSshCommandOptions::default()
                },
            )
        };
        assert!(build(&[]).is_ok());
        assert!(matches!(build(&hops), Err(SshError::CapabilityDenied(_))));
    }

    #[test]
    fn proxy_jump_option_precedes_proxy_command_none_for_openssh_first_match_precedence() {
        let builder = OpenSshCommandBuilder::new("/usr/bin/ssh", "/tmp/known_hosts");
        let endpoint = SshEndpoint {
            host: "target.example.com".to_owned(),
            username: Some("deploy".to_owned()),
            port: 22,
            explicit_port: false,
        };
        let hop = SshEndpoint {
            host: "bastion.example.com".to_owned(),
            username: Some("jump".to_owned()),
            port: 2201,
            explicit_port: true,
        };

        for hops in [&[][..], &[hop][..]] {
            let built = builder
                .build_with_options(
                    &endpoint,
                    &AuthMethod::Agent,
                    &OpenSshCommandOptions {
                        proxy_jump: hops,
                        remote_command: Some("id"),
                        ..OpenSshCommandOptions::default()
                    },
                )
                .expect("build command");
            let jump_idx = built
                .args
                .iter()
                .position(|arg| arg.starts_with("-oProxyJump="))
                .expect("-oProxyJump= must be present");
            let cmd_idx = built
                .args
                .iter()
                .position(|arg| arg == "-oProxyCommand=none")
                .expect("-oProxyCommand=none must be present");
            assert!(
                jump_idx < cmd_idx,
                "OpenSSH first-match-wins requires -oProxyJump before -oProxyCommand=none: {:?}",
                built.args
            );
        }
    }
}
