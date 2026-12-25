//! Transport that runs the OpenSSH client binary, in a clean environment or confined by the OS,
//! supporting production port forwarding (`-L`/`-R`/`-D`), brokered `key_handle`/`password_handle`
//! authentication with ephemeral `0600` cleanup, `ControlMaster` multiplexing, and piped binary
//! stdin transfers.

mod child;
mod transport_impl;
mod tunnels;

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use oms_confinement::{
    CHILD_LOCALE, ConfinementPolicy, StdioConfig, spawn_clean_env, spawn_confined_with_stdio,
};
use oms_sdk::CancelSignal;

use self::child::{
    ActiveTunnel, ExtraConfinementAccess, SpawnedChild, capture_with_optional_stdin, exec_outcome,
    parse_keyscan_output,
};
pub(crate) use self::child::{SpawnedShellProcess, SpawnedShellProcessChild};
use super::{
    installed_client::keyscan_program,
    openssh_command::{
        BuiltOpenSshCommand, ControlMasterArgMode, OpenSshCommandBuilder, OpenSshCommandOptions,
    },
    ssh_transport::SshExecOutcome,
};
use crate::{
    auth::AuthMethod,
    control_master::ControlMasterManager,
    credential_broker::{EphemeralCredentialGuard, SshCredentialBroker},
    endpoint::SshEndpoint,
    error::SshError,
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
    /// Cached authentication methods bound on `open_connection` keyed by `(host, port, username)`.
    endpoint_auth: Mutex<BTreeMap<EndpointKey, Vec<AuthMethod>>>,
    /// Optional validated `ProxyJump` hop lists bound per target `(host, port)`.
    host_proxy_jumps: Mutex<BTreeMap<(String, u16), Vec<SshEndpoint>>>,
    /// Optional validated `ProxyJump` hop lists bound per `(host, port, username)` via `SshTool`.
    endpoint_proxy_jumps: Mutex<BTreeMap<EndpointKey, Vec<SshEndpoint>>>,
    /// Live port-forward tunnels tracked per host.
    active_tunnels: Mutex<BTreeMap<(String, u16), Vec<ActiveTunnel>>>,
}

type EndpointKey = (String, u16, Option<String>);

struct ScannedKeys {
    keys: Vec<PresentedHostKey>,
    /// `ssh` has logged in since the scan. It compares the key with `known_hosts` on every
    /// connection, so an open session needs no second scan.
    connected: bool,
}

fn host_id(endpoint: &SshEndpoint) -> (String, u16) {
    (endpoint.host.to_ascii_lowercase(), endpoint.port)
}

fn endpoint_key(endpoint: &SshEndpoint) -> EndpointKey {
    (
        endpoint.host.to_ascii_lowercase(),
        endpoint.port,
        endpoint.username.clone(),
    )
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
            endpoint_auth: Mutex::new(BTreeMap::new()),
            host_proxy_jumps: Mutex::new(BTreeMap::new()),
            endpoint_proxy_jumps: Mutex::new(BTreeMap::new()),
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

    /// Configure the default [`PortForwardPolicy`] enforced by [`crate::SshTransport::start_forward`].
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

    fn lock_endpoint_auth(&self) -> MutexGuard<'_, BTreeMap<EndpointKey, Vec<AuthMethod>>> {
        self.endpoint_auth
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_proxy_jumps(&self) -> MutexGuard<'_, BTreeMap<(String, u16), Vec<SshEndpoint>>> {
        self.host_proxy_jumps
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_endpoint_proxy_jumps(&self) -> MutexGuard<'_, BTreeMap<EndpointKey, Vec<SshEndpoint>>> {
        self.endpoint_proxy_jumps
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_tunnels(&self) -> MutexGuard<'_, BTreeMap<(String, u16), Vec<ActiveTunnel>>> {
        self.active_tunnels
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn resolve_endpoint_auth(
        &self,
        endpoint: &SshEndpoint,
    ) -> Result<AuthMethod, SshError> {
        let key = endpoint_key(endpoint);
        let guard = self.lock_endpoint_auth();
        match guard.get(&key).map(Vec::as_slice) {
            None | Some([]) => Ok(AuthMethod::Agent),
            Some([single]) => Ok(single.clone()),
            Some(_) => Err(SshError::CapabilityDenied(format!(
                "multiple distinct credentials are active for `{}`; pass AuthMethod explicitly via start_forward_with_auth",
                endpoint.format_address()
            ))),
        }
    }

    fn proxy_jump_for(&self, endpoint: &SshEndpoint) -> Vec<SshEndpoint> {
        let ep_key = endpoint_key(endpoint);
        if let Some(hops) = self.lock_endpoint_proxy_jumps().get(&ep_key) {
            return hops.clone();
        }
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

    pub(super) fn reject_control_master_if_os_confined(&self) -> Result<(), SshError> {
        if self.mode == OpenSshExecutionMode::OsConfined
            && self
                .control_master
                .as_ref()
                .is_some_and(|manager| manager.is_enabled())
        {
            return Err(SshError::CapabilityDenied(
                "ControlMaster multiplexing is unsupported in OpenSshExecutionMode::OsConfined because OS confinement forbids Unix socket creation and terminates background process trees on exit"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    fn build_extra_access<'a>(
        &'a self,
        credential_guard: Option<&'a EphemeralCredentialGuard>,
        askpass_program: Option<&'a Path>,
        has_proxy_jump: bool,
    ) -> ExtraConfinementAccess<'a> {
        let mut extra = ExtraConfinementAccess::default();
        if let Some(guard) = credential_guard {
            extra.read_only_dirs.push(guard.private_dir());
        }
        if let Some(program) = askpass_program {
            extra.executable_files.push(program);
            #[cfg(unix)]
            {
                // Ephemeral askpass.sh uses `#!/bin/sh`, so OS confinement must permit executing
                // the POSIX shell interpreter alongside the helper script itself.
                extra.executable_files.push(Path::new("/bin/sh"));
            }
            #[cfg(target_os = "macos")]
            {
                // macOS `/bin/sh` reads `/private/var/select/sh` and re-execs the selected shell.
                if Path::new("/private/var/select").exists() {
                    extra.read_only_dirs.push(Path::new("/private/var/select"));
                }
                for shell_bin in ["/bin/bash", "/bin/dash", "/bin/zsh"] {
                    let shell_path = Path::new(shell_bin);
                    if shell_path.exists() {
                        extra.executable_files.push(shell_path);
                    }
                }
            }
            extra.allow_subprocess = true;
        }
        if has_proxy_jump {
            // OpenSSH implements ProxyJump by spawning a child `ssh -W [host]:port <bastion>`.
            extra.allow_subprocess = true;
            if self.builder.ssh_program().exists() {
                extra.executable_files.push(self.builder.ssh_program());
            }
        }
        if self.builder.known_hosts_file().exists() {
            extra.read_only_dirs.push(self.builder.known_hosts_file());
        }
        extra
    }

    fn build_confinement_policy(
        &self,
        built: &BuiltOpenSshCommand,
        extra: &ExtraConfinementAccess<'_>,
    ) -> Result<ConfinementPolicy, SshError> {
        self.reject_control_master_if_os_confined()?;
        let canon_workspace =
            fs::canonicalize(&self.workspace_dir).unwrap_or_else(|_| self.workspace_dir.clone());
        let mut policy = ConfinementPolicy::new(&built.program, "oms-tool-ssh")
            .with_read_only_path(&canon_workspace)
            .with_working_dir(&canon_workspace)
            .with_allowed_env(built.clean_env.clone())
            .with_allow_network(true)
            .with_allow_subprocess(extra.allow_subprocess);
        for ro_dir in &extra.read_only_dirs {
            policy = policy.with_read_only_path(*ro_dir);
        }
        if !extra.executable_files.is_empty() {
            policy = policy.with_executable_paths(
                extra.executable_files.iter().map(|path| (*path).to_owned()),
            );
        }
        Ok(policy)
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
                let policy = self.build_confinement_policy(built, extra)?;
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
            !proxy_jump.is_empty(),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_confined_extra_access_enables_subprocess_when_proxy_jump_is_present() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let kh_path = tmp.path().join("known_hosts");
        let builder = OpenSshCommandBuilder::new("/usr/bin/ssh", &kh_path);
        let transport =
            ConfinedOpenSshTransport::new(builder, tmp.path(), OpenSshExecutionMode::OsConfined);

        let without_jump = transport.build_extra_access(None, None, false);
        assert!(
            !without_jump.allow_subprocess,
            "without askpass or ProxyJump, OsConfined must deny subprocesses"
        );

        let with_jump = transport.build_extra_access(None, None, true);
        assert!(
            with_jump.allow_subprocess,
            "non-empty ProxyJump must enable allow_subprocess in OsConfined mode for ssh -W"
        );
    }

    #[test]
    fn os_confined_askpass_grants_posix_shell_and_keeps_policy_read_only() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let kh_path = tmp.path().join("known_hosts");
        let builder = OpenSshCommandBuilder::new("/usr/bin/ssh", &kh_path);
        let transport =
            ConfinedOpenSshTransport::new(builder, tmp.path(), OpenSshExecutionMode::OsConfined);

        let password =
            crate::credential_broker::BrokeredPassword::new("confined-secret".to_owned())
                .expect("valid password");
        let guard =
            EphemeralCredentialGuard::materialize_password(&password).expect("materialize askpass");
        let askpass = guard.askpass_config().expect("askpass config");

        let extra =
            transport.build_extra_access(Some(&guard), Some(askpass.program.as_path()), false);
        assert!(extra.allow_subprocess);
        assert!(extra.executable_files.contains(&askpass.program.as_path()));
        #[cfg(unix)]
        assert!(
            extra.executable_files.contains(&Path::new("/bin/sh")),
            "askpass.sh uses #!/bin/sh so OsConfined must authorize executing /bin/sh"
        );

        let built = BuiltOpenSshCommand {
            program: PathBuf::from("/usr/bin/ssh"),
            args: Vec::new(),
            clean_env: Vec::new(),
        };
        let policy = transport
            .build_confinement_policy(&built, &extra)
            .expect("build confinement policy");
        assert!(policy.allow_subprocess);
        assert!(policy.executable_paths.contains(&askpass.program));
        #[cfg(unix)]
        assert!(policy.executable_paths.contains(&PathBuf::from("/bin/sh")));
        assert!(
            policy
                .read_only_paths
                .contains(&guard.private_dir().to_path_buf())
        );
        assert!(
            policy.read_write_paths.is_empty(),
            "OsConfined ssh policy must never open read-write directories"
        );
        assert_eq!(
            policy.rlimits.max_file_size_bytes,
            Some(0),
            "OsConfined ssh policy must keep RLIMIT_FSIZE at zero"
        );
    }

    #[test]
    fn os_confined_rejects_enabled_control_master_and_allows_disabled_control_master() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let kh_path = tmp.path().join("known_hosts");
        let built = BuiltOpenSshCommand {
            program: PathBuf::from("/usr/bin/ssh"),
            args: Vec::new(),
            clean_env: Vec::new(),
        };

        let disabled_cm = Arc::new(
            ControlMasterManager::new(
                crate::control_master::ControlMasterConfig::new(tmp.path().join("disabled-cm"))
                    .with_enabled(false),
            )
            .expect("disabled control master"),
        );
        let disabled_transport = ConfinedOpenSshTransport::new(
            OpenSshCommandBuilder::new("/usr/bin/ssh", &kh_path),
            tmp.path(),
            OpenSshExecutionMode::OsConfined,
        )
        .with_control_master(disabled_cm);
        let extra = disabled_transport.build_extra_access(None, None, false);
        let policy = disabled_transport
            .build_confinement_policy(&built, &extra)
            .expect("disabled ControlMaster must remain allowed in OsConfined");
        assert_eq!(policy.read_write_paths, Vec::<PathBuf>::new());
        assert_eq!(policy.rlimits.max_file_size_bytes, Some(0));

        #[cfg(unix)]
        {
            let enabled_cm =
                Arc::new(ControlMasterManager::ephemeral(60).expect("enabled control master"));
            let confined_with_cm = ConfinedOpenSshTransport::new(
                OpenSshCommandBuilder::new("/usr/bin/ssh", &kh_path),
                tmp.path(),
                OpenSshExecutionMode::OsConfined,
            )
            .with_control_master(enabled_cm);
            let err = confined_with_cm
                .build_confinement_policy(&built, &ExtraConfinementAccess::default())
                .expect_err("enabled ControlMaster must fail closed in OsConfined");
            assert!(matches!(err, SshError::CapabilityDenied(_)), "{err:?}");
        }
    }
}
