//! Configuration of the SSH tool and its limits.

use std::{
    fmt,
    path::{Path, PathBuf},
    sync::Arc,
};

use crate::{
    config_writer::{SshHostConfigFile, SshHostConfigWriter},
    control_master::{ControlMasterConfig, ControlMasterManager},
    credential_broker::SshCredentialBroker,
    error::SshError,
    known_hosts::KnownHostsStore,
    security::PortForwardPolicy,
    ssh_config::{ConfigTrustLevel, SshConfigFile},
    transport::{
        ConfinedOpenSshTransport, OpenSshCommandBuilder, OpenSshExecutionMode, SshTransport,
        installed_client::default_agent,
    },
};

/// Default remote command execution timeout in milliseconds (30 seconds).
pub const DEFAULT_EXEC_TIMEOUT_MS: u64 = 30_000;

/// Maximum remote command execution timeout in milliseconds (5 minutes).
pub const MAX_EXEC_TIMEOUT_MS: u64 = 300_000;

/// Default combined stdout/stderr capture limit in bytes (64 KiB).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 64 * 1024;

/// Hard upper bound on combined stdout/stderr capture in bytes (512 KiB).
pub const MAX_OUTPUT_BYTES_CAP: usize = 512 * 1024;

/// Configuration for [`SshTool`](super::SshTool).
#[derive(Clone)]
pub struct SshToolConfig {
    /// Authorized workspace directory.
    pub workspace_dir: PathBuf,
    /// Mandatory verified `known_hosts` store (empty store rejects all hosts fail-closed!).
    pub known_hosts: Arc<KnownHostsStore>,
    /// File that is read on each check and replaces `known_hosts`, so that a host the user adds
    /// works without a restart. A missing file has no entries.
    pub known_hosts_file: Option<PathBuf>,
    /// The only hosts that may be contacted, whatever is granted. Remote forwards (`-R`) are refused
    /// then. `None` leaves it to the grants.
    pub allowed_hosts: Option<Vec<String>>,
    /// Optional parsed `~/.ssh/config` host alias definitions.
    pub ssh_config: Option<Arc<SshConfigFile>>,
    /// Optional static validated `ssh.json` host definitions.
    pub ssh_hosts_config: Option<Arc<SshHostConfigFile>>,
    /// Optional live-reloaded hardened `ssh.json` writer consumed on each `connect` and `list`.
    pub ssh_hosts_config_writer: Option<Arc<SshHostConfigWriter>>,
    /// Pluggable SSH client transport (confined OpenSSH binary or deterministic mock transport).
    pub transport: Arc<dyn SshTransport>,
    /// Port-forward security policy (loopback-only & non-privileged ports `>= 1024` by default).
    pub forward_policy: PortForwardPolicy,
    /// Enforce [`CapabilitySpec::NetworkConnect`](oms_contracts::CapabilitySpec::NetworkConnect) grants on `connect`, `forward`, and `exec` (defaults to `true`).
    pub enforce_network_capabilities: bool,
    /// Enforce [`CapabilitySpec::SecretUse`](oms_contracts::CapabilitySpec::SecretUse) grants when `KeyHandle` or `PasswordHandle` is used.
    pub enforce_secret_use_capabilities: bool,
    /// Default `exec` command timeout in milliseconds (defaults to 30,000 ms).
    pub default_exec_timeout_ms: u64,
    /// Default `exec` combined stdout/stderr capture limit in bytes (defaults to 64 KiB).
    pub default_max_output_bytes: usize,
}

#[expect(
    clippy::missing_fields_in_debug,
    reason = "the transport has no `Debug`, the host key store and ssh config are shown only as presence flags, and the default exec limits are left out"
)]
impl fmt::Debug for SshToolConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshToolConfig")
            .field("workspace_dir", &self.workspace_dir)
            .field("known_hosts_empty", &self.known_hosts.is_empty())
            .field("has_ssh_config", &self.ssh_config.is_some())
            .field(
                "has_ssh_hosts_config",
                &(self.ssh_hosts_config.is_some() || self.ssh_hosts_config_writer.is_some()),
            )
            .field("forward_policy", &self.forward_policy)
            .field(
                "enforce_network_capabilities",
                &self.enforce_network_capabilities,
            )
            .field(
                "enforce_secret_use_capabilities",
                &self.enforce_secret_use_capabilities,
            )
            .finish()
    }
}

impl SshToolConfig {
    /// Construct a fail-closed [`SshToolConfig`] anchored at `workspace_dir`.
    pub fn new(workspace_dir: impl Into<PathBuf>) -> Self {
        let ws = workspace_dir.into();
        let default_kh_path = ws.join(".oms_known_hosts");
        let builder = OpenSshCommandBuilder::for_installed_client(default_kh_path);
        let transport = Arc::new(ConfinedOpenSshTransport::new(
            builder,
            ws.clone(),
            OpenSshExecutionMode::CleanEnvProcess,
        ));
        Self {
            workspace_dir: ws,
            known_hosts: Arc::new(KnownHostsStore::new()),
            known_hosts_file: None,
            allowed_hosts: None,
            ssh_config: None,
            ssh_hosts_config: None,
            ssh_hosts_config_writer: None,
            transport,
            forward_policy: PortForwardPolicy::default(),
            enforce_network_capabilities: true,
            enforce_secret_use_capabilities: false,
            default_exec_timeout_ms: DEFAULT_EXEC_TIMEOUT_MS,
            default_max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
        }
    }

    pub fn with_known_hosts(mut self, store: KnownHostsStore) -> Self {
        self.known_hosts = Arc::new(store);
        self
    }

    /// Use the installed OpenSSH client. Host keys must be in `known_hosts_file`. The login uses the
    /// agent at `agent_sock` or the default identity files of the user. On Windows, `None` stands
    /// for the agent of the system.
    pub fn with_openssh_client(
        mut self,
        known_hosts_file: impl Into<PathBuf>,
        agent_sock: Option<String>,
    ) -> Self {
        let known_hosts_file = known_hosts_file.into();
        let mut builder = OpenSshCommandBuilder::for_installed_client(&known_hosts_file);
        if let Some(sock) = agent_sock.or_else(|| default_agent().map(str::to_owned)) {
            builder = builder.with_agent_sock(sock);
        }
        self.transport = Arc::new(
            ConfinedOpenSshTransport::new(
                builder,
                self.workspace_dir.clone(),
                OpenSshExecutionMode::CleanEnvProcess,
            )
            .with_forward_policy(self.forward_policy)
            .with_installed_keyscan(),
        );
        self.known_hosts_file = Some(known_hosts_file);
        self
    }

    /// Configure the installed OpenSSH client with an [`SshCredentialBroker`] for brokered
    /// `key_handle`/`password_handle` authentication and an optional [`ControlMasterConfig`] for
    /// multiplexed Unix-domain connections.
    pub fn with_openssh_client_production(
        mut self,
        known_hosts_file: impl Into<PathBuf>,
        agent_sock: Option<String>,
        credential_broker: Option<Arc<dyn SshCredentialBroker>>,
        control_master: Option<ControlMasterConfig>,
    ) -> Result<Self, SshError> {
        let known_hosts_file = known_hosts_file.into();
        let mut builder = OpenSshCommandBuilder::for_installed_client(&known_hosts_file);
        if let Some(sock) = agent_sock.or_else(|| default_agent().map(str::to_owned)) {
            builder = builder.with_agent_sock(sock);
        }
        let mut transport = ConfinedOpenSshTransport::new(
            builder,
            self.workspace_dir.clone(),
            OpenSshExecutionMode::CleanEnvProcess,
        )
        .with_forward_policy(self.forward_policy)
        .with_installed_keyscan();
        if let Some(broker) = credential_broker {
            transport = transport.with_credential_broker(broker);
        }
        if let Some(cm_cfg) = control_master {
            let manager = Arc::new(ControlMasterManager::new(cm_cfg)?);
            transport = transport.with_control_master(manager);
        }
        self.transport = Arc::new(transport);
        self.known_hosts_file = Some(known_hosts_file);
        Ok(self)
    }

    /// Load and parse an SSH configuration file (such as `~/.ssh/config`) under `trust`, rejecting
    /// or stripping unsafe execution directives (`ProxyCommand`, `LocalCommand`,
    /// `PermitLocalCommand`) fail-closed.
    pub fn with_ssh_config_file(
        mut self,
        path: impl AsRef<Path>,
        trust: ConfigTrustLevel,
    ) -> Result<Self, SshError> {
        let parsed = SshConfigFile::load_from_file(path, trust)?;
        self.ssh_config = Some(Arc::new(parsed));
        Ok(self)
    }

    /// Load a user `~/.ssh/config` file under [`ConfigTrustLevel::TrustedUser`] when it exists;
    /// leaves `ssh_config` unchanged when the file does not exist.
    pub fn with_user_ssh_config_if_present(
        mut self,
        path: impl AsRef<Path>,
    ) -> Result<Self, SshError> {
        if let Some(parsed) = SshConfigFile::load_user_config_if_present(path)? {
            self.ssh_config = Some(Arc::new(parsed));
        }
        Ok(self)
    }

    /// Convenience loader for `<home_dir>/.ssh/config` under [`ConfigTrustLevel::TrustedUser`]
    /// when present.
    pub fn with_default_user_ssh_config(
        self,
        home_dir: impl AsRef<Path>,
    ) -> Result<Self, SshError> {
        self.with_user_ssh_config_if_present(home_dir.as_ref().join(".ssh").join("config"))
    }

    /// Contact only these hosts, each written as `host` (port 22) or `host:port`. Remote forwards
    /// (`-R`) are then refused too.
    pub fn with_only_hosts(mut self, hosts: Vec<String>) -> Self {
        self.allowed_hosts = Some(hosts);
        self
    }

    pub fn with_ssh_config(mut self, cfg: SshConfigFile) -> Self {
        self.ssh_config = Some(Arc::new(cfg));
        self
    }

    /// Attach a static validated `ssh.json` host configuration consumed by `connect` and `list`.
    pub fn with_ssh_hosts_config(mut self, cfg: SshHostConfigFile) -> Self {
        self.ssh_hosts_config = Some(Arc::new(cfg));
        self
    }

    /// Attach a hardened [`SshHostConfigWriter`] so `ssh.json` is reloaded on every `connect` and
    /// `list` with full confinement, permission, and fail-closed validation.
    pub fn with_ssh_hosts_config_writer(mut self, writer: SshHostConfigWriter) -> Self {
        self.ssh_hosts_config_writer = Some(Arc::new(writer));
        self
    }

    /// Load and attach an `ssh.json` file at `path` via [`SshHostConfigWriter`], validating it
    /// immediately and reloading it on subsequent `connect` and `list` calls.
    pub fn with_ssh_hosts_config_file(
        mut self,
        path: impl Into<PathBuf>,
    ) -> Result<Self, SshError> {
        let writer = SshHostConfigWriter::new(path)?;
        let _loaded = writer.load()?;
        self.ssh_hosts_config_writer = Some(Arc::new(writer));
        Ok(self)
    }

    pub fn with_transport(mut self, transport: Arc<dyn SshTransport>) -> Self {
        self.transport = transport;
        self
    }

    pub fn with_forward_policy(mut self, policy: PortForwardPolicy) -> Self {
        self.forward_policy = policy;
        self
    }

    pub fn with_enforce_network_capabilities(mut self, enforce: bool) -> Self {
        self.enforce_network_capabilities = enforce;
        self
    }

    pub fn with_enforce_secret_use_capabilities(mut self, enforce: bool) -> Self {
        self.enforce_secret_use_capabilities = enforce;
        self
    }
}
