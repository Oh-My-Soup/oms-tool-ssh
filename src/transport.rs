//! Pluggable async [`SshTransport`] trait, hardened [`OpenSshCommandBuilder`] (`--` end-of-options,
//! `-oBatchMode=yes`, `-oStrictHostKeyChecking=yes`, `-oProxyCommand=none`, `-oPermitLocalCommand=no`,
//! clean env), OS-confined [`ConfinedOpenSshTransport`], and deterministic [`MockSshTransport`].

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use async_trait::async_trait;
use oms_confinement::{ConfinementPolicy, StdioConfig, spawn_confined_with_stdio};
use oms_sdk::CancelSignal;
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::{
    known_hosts::PresentedHostKey,
    security::{
        parse_port_forward_str, validate_no_control_chars, validate_ssh_host, validate_ssh_user,
    },
    types::{
        AuthMethod, SshEndpoint, SshError, SshExecOutcome, SshForwardType, SshHostInfo,
        SshPortForward,
    },
};

/// Pluggable async SSH client transport boundary.
#[async_trait]
pub trait SshTransport: Send + Sync {
    /// Retrieve the remote server's presented host public key for mandatory `known_hosts`
    /// SHA-256 fingerprint verification prior to authentication or command execution.
    async fn fetch_host_key(&self, endpoint: &SshEndpoint) -> Result<PresentedHostKey, SshError>;

    /// Establish/verify an SSH session and return probed remote OS/shell metadata.
    async fn open_connection(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        compat: bool,
    ) -> Result<SshHostInfo, SshError>;

    /// Start an authorized port-forward tunnel (`-L`, `-R`, or `-D`) on `endpoint`.
    async fn start_forward(
        &self,
        endpoint: &SshEndpoint,
        forward: &SshPortForward,
    ) -> Result<(), SshError>;

    /// Stop an active port-forward tunnel on `endpoint`.
    async fn stop_forward(
        &self,
        endpoint: &SshEndpoint,
        forward: &SshPortForward,
    ) -> Result<(), SshError>;

    /// Execute a bounded remote command over an established SSH session.
    async fn exec_command(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        command: &str,
        timeout: Duration,
        max_output_bytes: usize,
        cancel: &mut CancelSignal,
    ) -> Result<SshExecOutcome, SshError>;

    /// Tear down the SSH connection and all associated tunnels for `endpoint`.
    async fn close_connection(&self, endpoint: &SshEndpoint) -> Result<(), SshError>;
}

// ============================================================================
// Hardened OpenSSH CLI Argument & Clean-Env Builder
// ============================================================================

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
/// - `-oUserKnownHostsFile=<verified_path>`
/// - `-oGlobalKnownHostsFile=/dev/null`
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

        let kh_str = self.known_hosts_file.to_str().ok_or_else(|| {
            SshError::InvalidArgument("known_hosts path must be valid UTF-8".to_owned())
        })?;
        validate_no_control_chars(kh_str, "known_hosts_file")?;
        if kh_str.is_empty()
            || kh_str
                .chars()
                .any(|ch| ch.is_whitespace() || ch == '\'' || ch == '"')
        {
            return Err(SshError::OptionInjectionBlocked(
                "known_hosts_file must be non-empty and must not contain whitespace or quotes"
                    .to_owned(),
            ));
        }

        let mut args = vec![
            "-F".to_owned(),
            "/dev/null".to_owned(),
            "-oBatchMode=yes".to_owned(),
            "-oStrictHostKeyChecking=yes".to_owned(),
            format!("-oUserKnownHostsFile={kh_str}"),
            "-oGlobalKnownHostsFile=/dev/null".to_owned(),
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
            ("LANG".to_owned(), "C.UTF-8".to_owned()),
            ("LC_ALL".to_owned(), "C.UTF-8".to_owned()),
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

// ============================================================================
// Confined OpenSSH Process Transport
// ============================================================================

/// Execution confinement mode for [`ConfinedOpenSshTransport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OpenSshExecutionMode {
    #[default]
    CleanEnvProcess,
    OsConfined,
}

/// Real OpenSSH binary subprocess transport using [`OpenSshCommandBuilder`].
///
/// It cannot use key or password handles or open port forwards, and returns an error for them.
pub struct ConfinedOpenSshTransport {
    builder: OpenSshCommandBuilder,
    mode: OpenSshExecutionMode,
    workspace_dir: PathBuf,
    known_hosts_keys: Mutex<BTreeMap<(String, u16), PresentedHostKey>>,
}

impl ConfinedOpenSshTransport {
    pub fn new(
        builder: OpenSshCommandBuilder,
        workspace_dir: impl Into<PathBuf>,
        mode: OpenSshExecutionMode,
    ) -> Self {
        Self {
            builder,
            mode,
            workspace_dir: workspace_dir.into(),
            known_hosts_keys: Mutex::new(BTreeMap::new()),
        }
    }

    #[expect(
        clippy::expect_used,
        reason = "the lock is only poisoned if an earlier holder panicked"
    )]
    fn lock_host_keys(&self) -> MutexGuard<'_, BTreeMap<(String, u16), PresentedHostKey>> {
        self.known_hosts_keys.lock().expect("mutex not poisoned")
    }

    pub fn register_scanned_host_key(
        &self,
        host: impl Into<String>,
        port: u16,
        key: PresentedHostKey,
    ) {
        self.lock_host_keys()
            .insert((host.into().to_ascii_lowercase(), port), key);
    }

    #[expect(
        clippy::let_underscore_must_use,
        reason = "a failed kill or a late pipe reader must not replace the command result, and dropping the child kills it again"
    )]
    async fn spawn_and_capture(
        &self,
        built: &BuiltOpenSshCommand,
        timeout: Duration,
        max_output_bytes: usize,
        cancel: &mut CancelSignal,
    ) -> Result<SshExecOutcome, SshError> {
        match self.mode {
            OpenSshExecutionMode::CleanEnvProcess => {
                let mut cmd = tokio::process::Command::new(&built.program);
                cmd.args(&built.args)
                    .current_dir(&self.workspace_dir)
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .kill_on_drop(true)
                    .env_clear();
                for (name, value) in &built.clean_env {
                    cmd.env(name, value);
                }
                let mut child = cmd.spawn().map_err(|error| {
                    SshError::Transport(format!("failed spawning ssh client: {error}"))
                })?;

                let cap = Arc::new(Mutex::new(BoundedBuffers::new(max_output_bytes)));
                let out_task = child.stdout.take().map(|reader| {
                    let buffers = Arc::clone(&cap);
                    tokio::spawn(drain_pipe(reader, buffers, true))
                });
                let err_task = child.stderr.take().map(|reader| {
                    let buffers = Arc::clone(&cap);
                    tokio::spawn(drain_pipe(reader, buffers, false))
                });

                tokio::select! {
                    res = child.wait() => {
                        let status = res.map_err(|error| SshError::Transport(format!("ssh wait failed: {error}")))?;
                        if let Some(task) = out_task { let _ = tokio::time::timeout(Duration::from_millis(200), task).await; }
                        if let Some(task) = err_task { let _ = tokio::time::timeout(Duration::from_millis(200), task).await; }
                        Ok(captured_outcome(&cap, status.code(), false))
                    }
                    () = tokio::time::sleep(timeout) => {
                        let _ = child.kill().await;
                        let _ = child.wait().await;
                        if let Some(task) = out_task { task.abort(); }
                        if let Some(task) = err_task { task.abort(); }
                        Ok(captured_outcome(&cap, None, true))
                    }
                    () = cancel.cancelled() => {
                        let _ = child.kill().await;
                        let _ = child.wait().await;
                        if let Some(task) = out_task { task.abort(); }
                        if let Some(task) = err_task { task.abort(); }
                        Err(SshError::Cancelled("SSH command cancelled".into()))
                    }
                }
            }
            OpenSshExecutionMode::OsConfined => {
                let policy = ConfinementPolicy::new(&built.program, "oms-tool-ssh")
                    .with_read_only_path(&self.workspace_dir)
                    .with_working_dir(&self.workspace_dir)
                    .with_allowed_env(built.clean_env.clone())
                    .with_allow_network(true)
                    .with_allow_subprocess(false);
                let mut child = spawn_confined_with_stdio(
                    &policy,
                    built.args.iter().map(String::as_str),
                    StdioConfig::NullStdinPipedOutputs,
                )
                .map_err(|error| {
                    SshError::CapabilityDenied(format!("confined ssh spawn failed: {error}"))
                })?;

                let cap = Arc::new(Mutex::new(BoundedBuffers::new(max_output_bytes)));
                let out_task = child.take_stdout().map(|reader| {
                    let buffers = Arc::clone(&cap);
                    tokio::spawn(drain_pipe(reader, buffers, true))
                });
                let err_task = child.take_stderr().map(|reader| {
                    let buffers = Arc::clone(&cap);
                    tokio::spawn(drain_pipe(reader, buffers, false))
                });

                tokio::select! {
                    res = child.wait() => {
                        let status = res.map_err(|error| SshError::Transport(format!("confined ssh wait failed: {error}")))?;
                        if let Some(task) = out_task { let _ = tokio::time::timeout(Duration::from_millis(200), task).await; }
                        if let Some(task) = err_task { let _ = tokio::time::timeout(Duration::from_millis(200), task).await; }
                        Ok(captured_outcome(&cap, status.code(), false))
                    }
                    () = tokio::time::sleep(timeout) => {
                        let _ = child.kill_tree().await;
                        if let Some(task) = out_task { task.abort(); }
                        if let Some(task) = err_task { task.abort(); }
                        Ok(captured_outcome(&cap, None, true))
                    }
                    () = cancel.cancelled() => {
                        let _ = child.kill_tree().await;
                        if let Some(task) = out_task { task.abort(); }
                        if let Some(task) = err_task { task.abort(); }
                        Err(SshError::Cancelled("confined SSH command cancelled".into()))
                    }
                }
            }
        }
    }
}

/// Without this check `ssh` would run without the handle and try its default identity files.
fn refuse_secret_handle(auth: &AuthMethod) -> Result<(), SshError> {
    if auth.secret_handle().is_some() {
        return Err(SshError::InvalidArgument(
            "the OpenSSH transport cannot use a key handle, a password handle or an ssh_config `IdentityFile`"
                .to_owned(),
        ));
    }
    Ok(())
}

#[async_trait]
impl SshTransport for ConfinedOpenSshTransport {
    async fn fetch_host_key(&self, endpoint: &SshEndpoint) -> Result<PresentedHostKey, SshError> {
        let key = self
            .lock_host_keys()
            .get(&(endpoint.host.to_ascii_lowercase(), endpoint.port))
            .cloned();
        key.ok_or_else(|| SshError::UnknownHostKey {
            host: endpoint.host.clone(),
            port: endpoint.port,
        })
    }

    async fn open_connection(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        _compat: bool,
    ) -> Result<SshHostInfo, SshError> {
        refuse_secret_handle(auth)?;
        let built = self
            .builder
            .build(endpoint, auth, &[], None, Some("uname -s"))?;
        let mut cancel = CancelSignal::never();
        let outcome = self
            .spawn_and_capture(&built, Duration::from_secs(15), 4096, &mut cancel)
            .await?;
        if outcome.exit_code != Some(0) {
            return Err(SshError::Transport(format!(
                "ssh probe failed (exit {:?}): {}",
                outcome.exit_code,
                outcome.stderr.trim()
            )));
        }
        let os_lower = outcome.stdout.trim().to_ascii_lowercase();
        let os = if os_lower.contains("darwin") {
            "macos"
        } else if os_lower.contains("windows") || os_lower.contains("mingw") {
            "windows"
        } else {
            "linux"
        };
        Ok(SshHostInfo {
            os: os.to_owned(),
            shell: "bash".to_owned(),
            compat_enabled: false,
            compat_shell: None,
        })
    }

    async fn start_forward(
        &self,
        _endpoint: &SshEndpoint,
        forward: &SshPortForward,
    ) -> Result<(), SshError> {
        Err(SshError::InvalidArgument(format!(
            "the OpenSSH transport cannot open port forwards; `{} {}` was not started",
            forward.flag, forward.spec
        )))
    }

    async fn stop_forward(
        &self,
        _endpoint: &SshEndpoint,
        _forward: &SshPortForward,
    ) -> Result<(), SshError> {
        Ok(())
    }

    async fn exec_command(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        command: &str,
        timeout: Duration,
        max_output_bytes: usize,
        cancel: &mut CancelSignal,
    ) -> Result<SshExecOutcome, SshError> {
        refuse_secret_handle(auth)?;
        let built = self
            .builder
            .build(endpoint, auth, &[], None, Some(command))?;
        self.spawn_and_capture(&built, timeout, max_output_bytes, cancel)
            .await
    }

    async fn close_connection(&self, _endpoint: &SshEndpoint) -> Result<(), SshError> {
        Ok(())
    }
}

struct BoundedBuffers {
    limit: usize,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    captured: usize,
    truncated: bool,
}

impl BoundedBuffers {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            stdout: Vec::new(),
            stderr: Vec::new(),
            captured: 0,
            truncated: false,
        }
    }

    fn push(&mut self, chunk: &[u8], is_stdout: bool) {
        let rem = self.limit.saturating_sub(self.captured);
        let kept = chunk.get(..rem).unwrap_or(chunk);
        if is_stdout {
            self.stdout.extend_from_slice(kept);
        } else {
            self.stderr.extend_from_slice(kept);
        }
        self.captured += kept.len();
        if kept.len() < chunk.len() {
            self.truncated = true;
        }
    }

    fn to_outcome(&self, exit_code: Option<i32>, timed_out: bool) -> SshExecOutcome {
        SshExecOutcome {
            exit_code,
            stdout: String::from_utf8_lossy(&self.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&self.stderr).into_owned(),
            timed_out,
            truncated: self.truncated,
        }
    }
}

#[expect(
    clippy::unwrap_used,
    reason = "the lock is only poisoned if a pipe reader panicked"
)]
fn captured_outcome(
    cap: &Mutex<BoundedBuffers>,
    exit_code: Option<i32>,
    timed_out: bool,
) -> SshExecOutcome {
    cap.lock().unwrap().to_outcome(exit_code, timed_out)
}

#[expect(
    clippy::indexing_slicing,
    reason = "`read` never returns more than the length of the buffer it was given"
)]
async fn drain_pipe<R: AsyncRead + Unpin>(
    mut reader: R,
    cap: Arc<Mutex<BoundedBuffers>>,
    is_stdout: bool,
) {
    let mut buf = [0u8; 4096];
    while let Ok(n) = reader.read(&mut buf).await {
        if n == 0 {
            break;
        }
        if let Ok(mut guard) = cap.lock() {
            guard.push(&buf[..n], is_stdout);
        }
    }
}

// ============================================================================
// Deterministic Loopback Mock SSH Transport (Offline Testing & MITM Simulation)
// ============================================================================

#[derive(Clone)]
struct MockHostEntry {
    host_key: PresentedHostKey,
    host_info: SshHostInfo,
    canned_commands: BTreeMap<String, SshExecOutcome>,
}

/// Recorded remote command execution audit entry on [`MockSshTransport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedSshExec {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub auth_kind: String,
    pub command: String,
}

#[derive(Default)]
struct MockSshState {
    hosts: BTreeMap<(String, u16), MockHostEntry>,
    connected: BTreeMap<(String, u16), bool>,
    forwards: BTreeMap<(String, u16), Vec<SshPortForward>>,
    exec_log: Vec<RecordedSshExec>,
}

/// Deterministic mock SSH server/transport supporting genuine RFC 8709 Ed25519 host-key
/// presentation, live MITM key-rotation simulation, OS/shell host-info probing (`linux/bash`,
/// `windows/bash (compat)`), port forwarding, and remote command execution.
#[derive(Default, Clone)]
pub struct MockSshTransport {
    state: Arc<Mutex<MockSshState>>,
}

impl MockSshTransport {
    pub fn new() -> Self {
        Self::default()
    }

    #[expect(
        clippy::expect_used,
        reason = "the lock is only poisoned if an earlier holder panicked"
    )]
    fn lock_state(&self) -> MutexGuard<'_, MockSshState> {
        self.state.lock().expect("mutex not poisoned")
    }

    /// Register a simulated SSH server at `(host, port)` presenting `host_key` and `host_info`.
    pub fn register_host(
        &self,
        host: impl Into<String>,
        port: u16,
        host_key: PresentedHostKey,
        host_info: SshHostInfo,
    ) {
        let key = (host.into().to_ascii_lowercase(), port);
        self.lock_state().hosts.insert(
            key,
            MockHostEntry {
                host_key,
                host_info,
                canned_commands: BTreeMap::new(),
            },
        );
    }

    /// Simulate a MITM attacker or unexpected server host-key change on `(host, port)`.
    pub fn rotate_host_key(
        &self,
        host: impl Into<String>,
        port: u16,
        new_host_key: PresentedHostKey,
    ) {
        let key = (host.into().to_ascii_lowercase(), port);
        if let Some(entry) = self.lock_state().hosts.get_mut(&key) {
            entry.host_key = new_host_key;
        }
    }

    /// Configure a canned [`SshExecOutcome`] for an exact `command` on `(host, port)`.
    pub fn set_command_response(
        &self,
        host: impl Into<String>,
        port: u16,
        command: impl Into<String>,
        outcome: SshExecOutcome,
    ) {
        let key = (host.into().to_ascii_lowercase(), port);
        if let Some(entry) = self.lock_state().hosts.get_mut(&key) {
            entry.canned_commands.insert(command.into(), outcome);
        }
    }

    pub fn active_forwards(&self, host: &str, port: u16) -> Vec<SshPortForward> {
        self.lock_state()
            .forwards
            .get(&(host.to_ascii_lowercase(), port))
            .cloned()
            .unwrap_or_default()
    }

    pub fn executed_commands(&self) -> Vec<RecordedSshExec> {
        self.lock_state().exec_log.clone()
    }
}

#[async_trait]
impl SshTransport for MockSshTransport {
    async fn fetch_host_key(&self, endpoint: &SshEndpoint) -> Result<PresentedHostKey, SshError> {
        let guard = self.lock_state();
        let entry = guard
            .hosts
            .get(&(endpoint.host.to_ascii_lowercase(), endpoint.port))
            .ok_or_else(|| {
                SshError::Transport(format!(
                    "mock SSH host `{}:{}` is unreachable",
                    endpoint.host, endpoint.port
                ))
            })?;
        Ok(entry.host_key.clone())
    }

    async fn open_connection(
        &self,
        endpoint: &SshEndpoint,
        _auth: &AuthMethod,
        compat: bool,
    ) -> Result<SshHostInfo, SshError> {
        let mut guard = self.lock_state();
        let key = (endpoint.host.to_ascii_lowercase(), endpoint.port);
        let entry = guard.hosts.get(&key).ok_or_else(|| {
            SshError::Transport(format!(
                "mock SSH host `{}:{}` is unreachable",
                endpoint.host, endpoint.port
            ))
        })?;
        let mut info = entry.host_info.clone();
        if info.os == "windows" && !compat {
            info.compat_enabled = false;
        }
        guard.connected.insert(key, true);
        Ok(info)
    }

    async fn start_forward(
        &self,
        endpoint: &SshEndpoint,
        forward: &SshPortForward,
    ) -> Result<(), SshError> {
        let mut guard = self.lock_state();
        let list = guard
            .forwards
            .entry((endpoint.host.to_ascii_lowercase(), endpoint.port))
            .or_default();
        if !list.contains(forward) {
            list.push(forward.clone());
        }
        Ok(())
    }

    async fn stop_forward(
        &self,
        endpoint: &SshEndpoint,
        forward: &SshPortForward,
    ) -> Result<(), SshError> {
        let mut guard = self.lock_state();
        if let Some(list) = guard
            .forwards
            .get_mut(&(endpoint.host.to_ascii_lowercase(), endpoint.port))
        {
            list.retain(|active| active != forward);
        }
        Ok(())
    }

    async fn exec_command(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        command: &str,
        _timeout: Duration,
        max_output_bytes: usize,
        cancel: &mut CancelSignal,
    ) -> Result<SshExecOutcome, SshError> {
        if cancel.is_cancelled() {
            return Err(SshError::Cancelled(
                "mock SSH exec cancelled before dispatch".into(),
            ));
        }
        let mut guard = self.lock_state();
        let key = (endpoint.host.to_ascii_lowercase(), endpoint.port);
        let entry = guard
            .hosts
            .get(&key)
            .ok_or_else(|| {
                SshError::Transport(format!(
                    "mock SSH host `{}:{}` is unreachable",
                    endpoint.host, endpoint.port
                ))
            })?
            .clone();

        guard.exec_log.push(RecordedSshExec {
            host: endpoint.host.clone(),
            port: endpoint.port,
            username: endpoint.username.clone(),
            auth_kind: auth.public_kind().to_owned(),
            command: command.to_owned(),
        });

        let mut outcome = entry
            .canned_commands
            .get(command)
            .cloned()
            .unwrap_or_else(|| SshExecOutcome {
                exit_code: Some(0),
                stdout: format!("exec-ok:{command}\n"),
                stderr: String::new(),
                timed_out: false,
                truncated: false,
            });

        if outcome.stdout.len() > max_output_bytes {
            outcome.stdout.truncate(max_output_bytes);
            outcome.truncated = true;
        }
        Ok(outcome)
    }

    async fn close_connection(&self, endpoint: &SshEndpoint) -> Result<(), SshError> {
        let mut guard = self.lock_state();
        let key = (endpoint.host.to_ascii_lowercase(), endpoint.port);
        guard.connected.remove(&key);
        guard.forwards.remove(&key);
        Ok(())
    }
}
