//! Transport that runs the OpenSSH client binary, in a clean environment or confined by the OS,
//! supporting production port forwarding (`-L`/`-R`/`-D`), brokered `key_handle`/`password_handle`
//! authentication with ephemeral `0600` cleanup, `ControlMaster` multiplexing, and piped binary
//! stdin transfers.

mod child;
mod tunnels;

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use async_trait::async_trait;
use oms_confinement::{
    CHILD_LOCALE, ConfinementPolicy, StdioConfig, spawn_clean_env, spawn_confined_with_stdio,
};
use oms_sdk::CancelSignal;

use self::child::{
    ActiveTunnel, ExtraConfinementAccess, MAX_TUNNEL_DIAGNOSTIC_BYTES, SpawnedChild,
    capture_with_optional_stdin, exec_outcome, parse_keyscan_output,
};
pub(crate) use self::child::{SpawnedShellProcess, SpawnedShellProcessChild};
use super::{
    installed_client::keyscan_program,
    openssh_command::{
        BuiltOpenSshCommand, ControlMasterArgMode, OpenSshCommandBuilder, OpenSshCommandOptions,
    },
    ssh_transport::{SshExecOutcome, SshTransport},
};
use crate::{
    auth::AuthMethod,
    control_master::{ControlCommand, ControlMasterManager},
    credential_broker::{EphemeralCredentialGuard, SshCredentialBroker},
    endpoint::SshEndpoint,
    error::SshError,
    host_info::SshHostInfo,
    known_hosts::PresentedHostKey,
    security::{PortForwardPolicy, SshPortForward, validate_ssh_host},
};

/// Default readiness probe window when launching a dedicated port-forward tunnel process.
const DEFAULT_FORWARD_STARTUP_PROBE: Duration = Duration::from_millis(250);

/// Execution confinement mode for [`ConfinedOpenSshTransport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OpenSshExecutionMode {
    #[default]
    CleanEnvProcess,
    OsConfined,
}

/// Real OpenSSH binary subprocess transport using [`OpenSshCommandBuilder`].
///
/// Supports:
/// - Production port forwards (`-L`, `-R`, `-D`) via `ControlMaster` (`-O forward`/`-O cancel`)
///   or supervised dedicated tunnel processes (`-N -oExitOnForwardFailure=yes`), enforcing
///   [`PortForwardPolicy`] (strict loopback & non-privileged ports by default).
/// - Brokered `key_handle` and `password_handle` authentication when configured with an
///   [`SshCredentialBroker`] (ephemeral `0600` materialization scrubbed and unlinked on drop).
///   Without a broker, key/password handles fail closed so default user keys are never silently used.
/// - Optional `ControlMaster` connection multiplexing via [`ControlMasterManager`].
pub struct ConfinedOpenSshTransport {
    builder: OpenSshCommandBuilder,
    mode: OpenSshExecutionMode,
    workspace_dir: PathBuf,
    keyscan_program: Option<PathBuf>,
    credential_broker: Option<Arc<dyn SshCredentialBroker>>,
    control_master: Option<Arc<ControlMasterManager>>,
    forward_policy: PortForwardPolicy,
    forward_startup_probe: Duration,
    known_hosts_keys: Mutex<BTreeMap<(String, u16), PresentedHostKey>>,
    /// Keys from the last scan of each host.
    scanned_keys: Mutex<BTreeMap<(String, u16), ScannedKeys>>,
    /// Cached authentication method bound on `open_connection` for subsequent `start_forward` calls.
    host_auth: Mutex<BTreeMap<(String, u16), AuthMethod>>,
    /// Optional validated `ProxyJump` hop lists bound per target `(host, port)`.
    host_proxy_jumps: Mutex<BTreeMap<(String, u16), Vec<SshEndpoint>>>,
    /// Live port-forward tunnels tracked per host.
    active_tunnels: Mutex<BTreeMap<(String, u16), Vec<ActiveTunnel>>>,
}

struct ScannedKeys {
    keys: Vec<PresentedHostKey>,
    /// `ssh` has logged in since the scan. It compares the key with `known_hosts` on every
    /// connection, so an open session needs no second scan.
    connected: bool,
}

fn host_id(endpoint: &SshEndpoint) -> (String, u16) {
    (endpoint.host.to_ascii_lowercase(), endpoint.port)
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
            keyscan_program: None,
            credential_broker: None,
            control_master: None,
            forward_policy: PortForwardPolicy::default(),
            forward_startup_probe: DEFAULT_FORWARD_STARTUP_PROBE,
            known_hosts_keys: Mutex::new(BTreeMap::new()),
            scanned_keys: Mutex::new(BTreeMap::new()),
            host_auth: Mutex::new(BTreeMap::new()),
            host_proxy_jumps: Mutex::new(BTreeMap::new()),
            active_tunnels: Mutex::new(BTreeMap::new()),
        }
    }

    /// Ask servers for their host keys with this `ssh-keyscan` program. Without it only hosts with
    /// a registered key can be used.
    pub fn with_keyscan_program(mut self, program: impl Into<PathBuf>) -> Self {
        self.keyscan_program = Some(program.into());
        self
    }

    /// Like [`Self::with_keyscan_program`], with the program that belongs to the installed client.
    pub fn with_installed_keyscan(self) -> Self {
        self.with_keyscan_program(keyscan_program())
    }

    /// Attach a host [`SshCredentialBroker`] to resolve opaque `key_handle` and `password_handle`
    /// credentials into ephemeral `0600` material scrubbed immediately on drop.
    pub fn with_credential_broker(mut self, broker: Arc<dyn SshCredentialBroker>) -> Self {
        self.credential_broker = Some(broker);
        self
    }

    /// Attach a [`ControlMasterManager`] for Unix-domain SSH connection multiplexing.
    pub fn with_control_master(mut self, manager: Arc<ControlMasterManager>) -> Self {
        self.control_master = Some(manager);
        self
    }

    /// Configure the default [`PortForwardPolicy`] enforced by [`Self::start_forward`].
    pub fn with_forward_policy(mut self, policy: PortForwardPolicy) -> Self {
        self.forward_policy = policy;
        self
    }

    /// Configure the startup readiness probe window for dedicated port-forward tunnel processes.
    pub fn with_forward_startup_probe(mut self, probe: Duration) -> Self {
        self.forward_startup_probe = probe.clamp(Duration::from_millis(10), Duration::from_secs(5));
        self
    }

    /// Bind validated `ProxyJump` hops for connections targeting `(host, port)`.
    pub fn set_proxy_jump_for_host(&self, host: &str, port: u16, hops: Vec<SshEndpoint>) {
        let key = (host.to_ascii_lowercase(), port);
        if hops.is_empty() {
            drop(self.lock_proxy_jumps().remove(&key));
        } else {
            self.lock_proxy_jumps().insert(key, hops);
        }
    }

    /// Borrow the attached [`ControlMasterManager`], if configured.
    pub fn control_master(&self) -> Option<&Arc<ControlMasterManager>> {
        self.control_master.as_ref()
    }

    /// Borrow the underlying [`OpenSshCommandBuilder`].
    pub fn command_builder(&self) -> &OpenSshCommandBuilder {
        &self.builder
    }

    /// Snapshot currently active port forwards tracked for `(host, port)`.
    pub fn active_forwards(&self, host: &str, port: u16) -> Vec<SshPortForward> {
        self.lock_tunnels()
            .get(&(host.to_ascii_lowercase(), port))
            .map_or_default(|list| list.iter().map(|tunnel| tunnel.forward.clone()).collect())
    }

    fn lock_scanned_keys(&self) -> MutexGuard<'_, BTreeMap<(String, u16), ScannedKeys>> {
        self.scanned_keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_host_keys(&self) -> MutexGuard<'_, BTreeMap<(String, u16), PresentedHostKey>> {
        self.known_hosts_keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_host_auth(&self) -> MutexGuard<'_, BTreeMap<(String, u16), AuthMethod>> {
        self.host_auth
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_proxy_jumps(&self) -> MutexGuard<'_, BTreeMap<(String, u16), Vec<SshEndpoint>>> {
        self.host_proxy_jumps
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_tunnels(&self) -> MutexGuard<'_, BTreeMap<(String, u16), Vec<ActiveTunnel>>> {
        self.active_tunnels
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn proxy_jump_for(&self, endpoint: &SshEndpoint) -> Vec<SshEndpoint> {
        self.lock_proxy_jumps()
            .get(&host_id(endpoint))
            .cloned()
            .unwrap_or_default()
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

    async fn materialize_auth(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
    ) -> Result<Option<EphemeralCredentialGuard>, SshError> {
        match auth {
            AuthMethod::Agent => Ok(None),
            AuthMethod::KeyHandle(handle) => {
                let broker = self.credential_broker.as_ref().ok_or_else(|| {
                    SshError::InvalidArgument(
                        "the OpenSSH transport cannot use a key handle, a password handle or an ssh_config `IdentityFile` without a configured SshCredentialBroker"
                            .to_owned(),
                    )
                })?;
                let key = broker.resolve_key(handle, endpoint).await?;
                let guard = EphemeralCredentialGuard::materialize_private_key(&key)?;
                Ok(Some(guard))
            }
            AuthMethod::PasswordHandle(handle) => {
                let broker = self.credential_broker.as_ref().ok_or_else(|| {
                    SshError::InvalidArgument(
                        "the OpenSSH transport cannot use a key handle, a password handle or an ssh_config `IdentityFile` without a configured SshCredentialBroker"
                            .to_owned(),
                    )
                })?;
                let password = broker.resolve_password(handle, endpoint).await?;
                let guard = EphemeralCredentialGuard::materialize_password(&password)?;
                Ok(Some(guard))
            }
        }
    }

    fn build_extra_access<'a>(
        &'a self,
        credential_guard: Option<&'a EphemeralCredentialGuard>,
        askpass_program: Option<&'a Path>,
        control_socket_dir: Option<&'a Path>,
    ) -> ExtraConfinementAccess<'a> {
        let mut extra = ExtraConfinementAccess::default();
        if let Some(guard) = credential_guard {
            extra.read_only_dirs.push(guard.private_dir());
        }
        if let Some(program) = askpass_program {
            extra.executable_files.push(program);
            extra.allow_subprocess = true;
        }
        if let Some(socket_dir) = control_socket_dir {
            extra.read_write_dirs.push(socket_dir);
        }
        if self.builder.known_hosts_file().exists() {
            extra.read_only_dirs.push(self.builder.known_hosts_file());
        }
        extra
    }

    fn spawn_child(
        &self,
        built: &BuiltOpenSshCommand,
        stdio: StdioConfig,
        extra: &ExtraConfinementAccess<'_>,
    ) -> Result<SpawnedChild, SshError> {
        match self.mode {
            OpenSshExecutionMode::CleanEnvProcess => {
                let tree = spawn_clean_env(
                    &built.program,
                    &built.args,
                    Some(&self.workspace_dir),
                    &built.clean_env,
                    stdio,
                )
                .map_err(|error| {
                    SshError::Transport(format!("failed spawning ssh client: {error}"))
                })?;
                Ok(SpawnedChild::CleanEnv(tree))
            }
            OpenSshExecutionMode::OsConfined => {
                let canon_workspace = fs::canonicalize(&self.workspace_dir)
                    .unwrap_or_else(|_| self.workspace_dir.clone());
                let mut policy = ConfinementPolicy::new(&built.program, "oms-tool-ssh")
                    .with_read_only_path(&canon_workspace)
                    .with_working_dir(&canon_workspace)
                    .with_allowed_env(built.clean_env.clone())
                    .with_allow_network(true)
                    .with_allow_subprocess(extra.allow_subprocess);
                for ro_dir in &extra.read_only_dirs {
                    policy = policy.with_read_only_path(*ro_dir);
                }
                for rw_dir in &extra.read_write_dirs {
                    policy = policy.with_read_write_path(*rw_dir);
                }
                if !extra.executable_files.is_empty() {
                    policy = policy.with_executable_paths(
                        extra.executable_files.iter().map(|path| (*path).to_owned()),
                    );
                }
                let child = spawn_confined_with_stdio(
                    &policy,
                    built.args.iter().map(String::as_str),
                    stdio,
                )
                .map_err(|error| {
                    SshError::CapabilityDenied(format!("confined ssh spawn failed: {error}"))
                })?;
                Ok(SpawnedChild::Confined(child))
            }
        }
    }

    async fn scan_host_keys(
        &self,
        program: &Path,
        endpoint: &SshEndpoint,
    ) -> Result<Vec<PresentedHostKey>, SshError> {
        let built = BuiltOpenSshCommand {
            program: program.to_owned(),
            args: vec![
                "-T".to_owned(),
                "10".to_owned(),
                "-p".to_owned(),
                endpoint.port.to_string(),
                "--".to_owned(),
                validate_ssh_host(&endpoint.host)?,
            ],
            clean_env: vec![("LC_ALL".to_owned(), CHILD_LOCALE.to_owned())],
        };
        let outcome = self
            .spawn_and_capture(
                &built,
                &[],
                Duration::from_secs(20),
                64 * 1024,
                &mut CancelSignal::never(),
                &ExtraConfinementAccess::default(),
            )
            .await?;
        let keys = parse_keyscan_output(&outcome.stdout);
        if keys.is_empty() {
            return Err(SshError::Transport(format!(
                "`{}:{}` sent no usable host key: {}",
                endpoint.host,
                endpoint.port,
                outcome.stderr.trim()
            )));
        }
        Ok(keys)
    }

    async fn spawn_and_capture(
        &self,
        built: &BuiltOpenSshCommand,
        stdin_bytes: &[u8],
        timeout: Duration,
        max_output_bytes: usize,
        cancel: &mut CancelSignal,
        extra: &ExtraConfinementAccess<'_>,
    ) -> Result<SshExecOutcome, SshError> {
        let stdio = if stdin_bytes.is_empty() {
            StdioConfig::NullStdinPipedOutputs
        } else {
            StdioConfig::Piped
        };
        let mut child = self.spawn_child(built, stdio, extra)?;
        let piped_stdin = if stdin_bytes.is_empty() {
            None
        } else {
            child.take_stdin()
        };

        let cancelled_label = match self.mode {
            OpenSshExecutionMode::CleanEnvProcess => "SSH command cancelled",
            OpenSshExecutionMode::OsConfined => "confined SSH command cancelled",
        };
        let wait_label = match self.mode {
            OpenSshExecutionMode::CleanEnvProcess => "ssh wait failed",
            OpenSshExecutionMode::OsConfined => "confined ssh wait failed",
        };

        let captured = match child {
            SpawnedChild::CleanEnv(tree) => {
                capture_with_optional_stdin(
                    tree,
                    piped_stdin,
                    stdin_bytes,
                    timeout,
                    max_output_bytes,
                    cancel,
                )
                .await
            }
            SpawnedChild::Confined(confined) => {
                capture_with_optional_stdin(
                    confined,
                    piped_stdin,
                    stdin_bytes,
                    timeout,
                    max_output_bytes,
                    cancel,
                )
                .await
            }
        }
        .map_err(|error| SshError::Transport(format!("{wait_label}: {error}")))?;

        exec_outcome(&captured, cancelled_label)
    }

    /// Spawn a persistent remote POSIX shell subprocess (`ssh -T ... "<shell> -s 2>&1"`) with
    /// piped stdin/stdout for [`crate::PersistentRemoteShell`].
    pub(crate) async fn spawn_remote_shell_process(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        shell_command: &str,
    ) -> Result<(SpawnedShellProcess, Option<EphemeralCredentialGuard>), SshError> {
        let cred_guard = self.materialize_auth(endpoint, auth).await?;
        let askpass_cfg = cred_guard
            .as_ref()
            .and_then(EphemeralCredentialGuard::askpass_config);
        let proxy_jump = self.proxy_jump_for(endpoint);
        let options = OpenSshCommandOptions {
            identity_file_from_broker: cred_guard
                .as_ref()
                .and_then(EphemeralCredentialGuard::identity_file_path),
            askpass: askpass_cfg.as_ref(),
            control_master: ControlMasterArgMode::Disabled,
            proxy_jump: &proxy_jump,
            remote_command: Some(shell_command),
            disable_tty: true,
            ..OpenSshCommandOptions::default()
        };
        let built = self.builder.build_with_options(endpoint, auth, &options)?;
        let extra = self.build_extra_access(
            cred_guard.as_ref(),
            askpass_cfg.as_ref().map(|cfg| cfg.program.as_path()),
            None,
        );
        let mut child = self.spawn_child(&built, StdioConfig::Piped, &extra)?;
        let stdin = child.take_stdin().ok_or_else(|| {
            SshError::Transport("spawned remote shell missing piped stdin".to_owned())
        })?;
        let stdout = child.take_stdout().ok_or_else(|| {
            SshError::Transport("spawned remote shell missing piped stdout".to_owned())
        })?;
        Ok((
            SpawnedShellProcess {
                child: SpawnedShellProcessChild::new(child),
                stdin,
                stdout,
            },
            cred_guard,
        ))
    }
}

#[async_trait]
impl SshTransport for ConfinedOpenSshTransport {
    async fn fetch_host_key(&self, endpoint: &SshEndpoint) -> Result<PresentedHostKey, SshError> {
        self.fetch_host_keys(endpoint)
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| SshError::UnknownHostKey {
                host: endpoint.host.clone(),
                port: endpoint.port,
            })
    }

    async fn fetch_host_keys(
        &self,
        endpoint: &SshEndpoint,
    ) -> Result<Vec<PresentedHostKey>, SshError> {
        let id = host_id(endpoint);
        if let Some(key) = self.lock_host_keys().get(&id) {
            return Ok(vec![key.clone()]);
        }
        let Some(program) = &self.keyscan_program else {
            return Ok(Vec::new());
        };
        let known = self
            .lock_scanned_keys()
            .get(&id)
            .filter(|scan| scan.connected)
            .map(|scan| scan.keys.clone());
        if let Some(keys) = known {
            return Ok(keys);
        }
        let keys = self.scan_host_keys(program, endpoint).await?;
        self.lock_scanned_keys().insert(
            id,
            ScannedKeys {
                keys: keys.clone(),
                connected: false,
            },
        );
        Ok(keys)
    }

    async fn open_connection(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        _compat: bool,
    ) -> Result<SshHostInfo, SshError> {
        let cred_guard = self.materialize_auth(endpoint, auth).await?;
        let askpass_cfg = cred_guard
            .as_ref()
            .and_then(EphemeralCredentialGuard::askpass_config);
        let proxy_jump = self.proxy_jump_for(endpoint);

        let mux_socket = if let Some(manager) = &self.control_master {
            if manager.is_enabled() {
                Some((
                    manager.socket_path_for(endpoint, auth)?,
                    manager.persist_secs(),
                    manager.socket_dir(),
                ))
            } else {
                None
            }
        } else {
            None
        };

        let control_master_mode = match &mux_socket {
            Some((socket_path, persist_secs, _)) => ControlMasterArgMode::Auto {
                socket_path: socket_path.as_path(),
                persist_secs: *persist_secs,
            },
            None => ControlMasterArgMode::Disabled,
        };

        let options = OpenSshCommandOptions {
            identity_file_from_broker: cred_guard
                .as_ref()
                .and_then(EphemeralCredentialGuard::identity_file_path),
            askpass: askpass_cfg.as_ref(),
            control_master: control_master_mode,
            proxy_jump: &proxy_jump,
            remote_command: Some("uname -s"),
            ..OpenSshCommandOptions::default()
        };
        let built = self.builder.build_with_options(endpoint, auth, &options)?;
        let extra = self.build_extra_access(
            cred_guard.as_ref(),
            askpass_cfg.as_ref().map(|cfg| cfg.program.as_path()),
            mux_socket.as_ref().map(|(_, _, dir)| *dir),
        );
        let mut cancel = CancelSignal::never();
        let outcome = self
            .spawn_and_capture(
                &built,
                &[],
                Duration::from_secs(15),
                4096,
                &mut cancel,
                &extra,
            )
            .await?;
        drop(cred_guard);

        if outcome.exit_code != Some(0) {
            return Err(SshError::Transport(format!(
                "ssh probe failed (exit {:?}): {}",
                outcome.exit_code,
                outcome.stderr.trim()
            )));
        }

        let id = host_id(endpoint);
        if let Some(scan) = self.lock_scanned_keys().get_mut(&id) {
            scan.connected = true;
        }
        self.lock_host_auth().insert(id, auth.clone());
        if let Some(manager) = &self.control_master {
            if manager.is_enabled() {
                manager.register_master(endpoint, auth)?;
            }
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
        endpoint: &SshEndpoint,
        forward: &SshPortForward,
    ) -> Result<(), SshError> {
        self.start_forward_internal(endpoint, forward, self.forward_policy)
            .await
    }

    async fn start_forward_with_policy(
        &self,
        endpoint: &SshEndpoint,
        forward: &SshPortForward,
        policy: PortForwardPolicy,
    ) -> Result<(), SshError> {
        self.start_forward_internal(endpoint, forward, policy).await
    }

    async fn stop_forward(
        &self,
        endpoint: &SshEndpoint,
        forward: &SshPortForward,
    ) -> Result<(), SshError> {
        let id = host_id(endpoint);
        let removed = {
            let mut tunnels = self.lock_tunnels();
            let mut found = None;
            if let Some(list) = tunnels.get_mut(&id) {
                if let Some(pos) = list.iter().position(|tunnel| tunnel.forward == *forward) {
                    found = Some(list.remove(pos));
                }
                if list.is_empty() {
                    tunnels.remove(&id);
                }
            }
            found
        };

        if let Some(tunnel) = removed {
            self.stop_tunnel(endpoint, tunnel).await;
        }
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
        self.exec_command_with_stdin(
            endpoint,
            auth,
            command,
            &[],
            timeout,
            max_output_bytes,
            cancel,
        )
        .await
    }

    async fn exec_command_with_stdin(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        command: &str,
        stdin: &[u8],
        timeout: Duration,
        max_output_bytes: usize,
        cancel: &mut CancelSignal,
    ) -> Result<SshExecOutcome, SshError> {
        let cred_guard = self.materialize_auth(endpoint, auth).await?;
        let askpass_cfg = cred_guard
            .as_ref()
            .and_then(EphemeralCredentialGuard::askpass_config);
        let proxy_jump = self.proxy_jump_for(endpoint);

        let mux_socket = if let Some(manager) = &self.control_master {
            if manager.is_enabled() {
                manager.master_for(endpoint).map(|entry| {
                    (
                        entry.socket_path,
                        entry.persist_ttl.as_secs(),
                        manager.socket_dir(),
                    )
                })
            } else {
                None
            }
        } else {
            None
        };

        let control_master_mode = match &mux_socket {
            Some((socket_path, persist_secs, _)) => ControlMasterArgMode::Auto {
                socket_path: socket_path.as_path(),
                persist_secs: *persist_secs,
            },
            None => ControlMasterArgMode::Disabled,
        };

        let options = OpenSshCommandOptions {
            identity_file_from_broker: cred_guard
                .as_ref()
                .and_then(EphemeralCredentialGuard::identity_file_path),
            askpass: askpass_cfg.as_ref(),
            control_master: control_master_mode,
            proxy_jump: &proxy_jump,
            remote_command: Some(command),
            no_stdin: stdin.is_empty(),
            ..OpenSshCommandOptions::default()
        };
        let built = self.builder.build_with_options(endpoint, auth, &options)?;
        let extra = self.build_extra_access(
            cred_guard.as_ref(),
            askpass_cfg.as_ref().map(|cfg| cfg.program.as_path()),
            mux_socket.as_ref().map(|(_, _, dir)| *dir),
        );
        let outcome = self
            .spawn_and_capture(&built, stdin, timeout, max_output_bytes, cancel, &extra)
            .await;
        drop(cred_guard);
        outcome
    }

    async fn close_connection(&self, endpoint: &SshEndpoint) -> Result<(), SshError> {
        let id = host_id(endpoint);
        let tunnels = self.lock_tunnels().remove(&id).unwrap_or_default();
        for tunnel in tunnels {
            self.stop_tunnel(endpoint, tunnel).await;
        }

        if let Some(manager) = &self.control_master {
            if let Some(entry) = manager.master_for(endpoint) {
                let options = OpenSshCommandOptions {
                    control_master: ControlMasterArgMode::ControlOp {
                        command: ControlCommand::Exit,
                        socket_path: &entry.socket_path,
                    },
                    ..OpenSshCommandOptions::default()
                };
                if let Ok(built) =
                    self.builder
                        .build_with_options(endpoint, &AuthMethod::Agent, &options)
                {
                    let extra = self.build_extra_access(None, None, Some(manager.socket_dir()));
                    let _exit_outcome = self
                        .spawn_and_capture(
                            &built,
                            &[],
                            Duration::from_secs(5),
                            MAX_TUNNEL_DIAGNOSTIC_BYTES,
                            &mut CancelSignal::never(),
                            &extra,
                        )
                        .await;
                }
            }
            drop(manager.remove_master(endpoint));
        }

        self.lock_host_auth().remove(&id);
        self.lock_scanned_keys().remove(&id);
        Ok(())
    }
}
