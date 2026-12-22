//! `SshTool` (`oms_sdk::Tool`) implementation for hardened SSH session management
//! (`connect`, `disconnect`, `list`, `forward`, `unforward`, `exec`) with mandatory
//! `known_hosts` SHA-256 host-key pinning, opaque `SecretHandleId` credentials, zero
//! option-injection, and strict `NetworkConnect` / port-forward policy enforcement.

use std::{
    collections::BTreeMap,
    fmt, fs, io,
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, ConflictFootprint, ContentBlock, MountMode, NetworkProtocol,
    RedirectPolicy, ResourceHandleId, SchedulingClass, SecretHandleId, SpeculationClass,
    ToolDescriptor, ToolInvocation, ToolOutput,
};
use oms_sdk::{SdkError, Tool, ToolExecutionContext, is_bidi_control, sanitize_terminal_text};
use serde::{Deserialize, Serialize};

use crate::{
    auth::AuthMethod,
    endpoint::{DEFAULT_SSH_PORT, SshEndpoint},
    error::SshError,
    host_info::SshHostInfo,
    known_hosts::KnownHostsStore,
    security::{
        PortForwardPolicy, SshForwardType, SshPortForward, StructuredForwardInput,
        enforce_port_forward_policy, parse_port_forward_str, parse_port_forward_structured,
        parse_ssh_destination, validate_no_control_chars, validate_session_name, validate_ssh_host,
        validate_ssh_user, verify_network_connect_capability, verify_secret_use_capability,
    },
    session_info::{SshSessionInfo, describe_session},
    ssh_config::SshConfigFile,
    transport::{
        ConfinedOpenSshTransport, OpenSshCommandBuilder, OpenSshExecutionMode, SshTransport,
        installed_client::default_agent,
    },
    uri::resolve_ssh_uri,
};

/// Canonical tool identifier advertised by [`SshTool`].
pub const SSH_TOOL_ID: &str = "ssh";

/// Opaque program handle representing the confined OpenSSH `ssh` client binary.
pub const OPENSSH_CLIENT_HANDLE: &str = "openssh-client";

/// Default remote command execution timeout in milliseconds (30 seconds).
pub const DEFAULT_EXEC_TIMEOUT_MS: u64 = 30_000;

/// Maximum remote command execution timeout in milliseconds (5 minutes).
pub const MAX_EXEC_TIMEOUT_MS: u64 = 300_000;

/// Default combined stdout/stderr capture limit in bytes (64 KiB).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 64 * 1024;

/// Hard upper bound on combined stdout/stderr capture in bytes (512 KiB).
pub const MAX_OUTPUT_BYTES_CAP: usize = 512 * 1024;

/// Operations supported by [`SshTool`] (`op` field).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SshOp {
    Connect,
    Disconnect,
    List,
    Forward,
    Unforward,
    Exec,
}

impl SshOp {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Connect => "connect",
            Self::Disconnect => "disconnect",
            Self::List => "list",
            Self::Forward => "forward",
            Self::Unforward => "unforward",
            Self::Exec => "exec",
        }
    }
}

/// Configuration for [`SshTool`].
#[derive(Clone)]
pub struct SshToolConfig {
    /// Authorized workspace directory.
    pub workspace_dir: PathBuf,
    /// Mandatory verified `known_hosts` store (empty store rejects all hosts fail-closed!).
    pub known_hosts: Arc<KnownHostsStore>,
    /// File that is read on each check and replaces `known_hosts`, so that a host the user adds
    /// works without a restart. A missing file has no entries.
    pub known_hosts_file: Option<PathBuf>,
    /// The only hosts that may be contacted, whatever is granted. `None` leaves it to the grants.
    pub allowed_hosts: Option<Vec<String>>,
    /// Optional parsed `~/.ssh/config` host alias definitions.
    pub ssh_config: Option<Arc<SshConfigFile>>,
    /// Pluggable SSH client transport (confined OpenSSH binary or deterministic mock transport).
    pub transport: Arc<dyn SshTransport>,
    /// Port-forward security policy (loopback-only & non-privileged ports `>= 1024` by default).
    pub forward_policy: PortForwardPolicy,
    /// Enforce [`CapabilitySpec::NetworkConnect`] grants on `connect`, `forward`, and `exec` (defaults to `true`).
    pub enforce_network_capabilities: bool,
    /// Enforce [`CapabilitySpec::SecretUse`] grants when `KeyHandle` or `PasswordHandle` is used.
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
            .with_installed_keyscan(),
        );
        self.known_hosts_file = Some(known_hosts_file);
        self
    }

    /// Contact only these hosts, each written as `host` (port 22) or `host:port`.
    pub fn with_only_hosts(mut self, hosts: Vec<String>) -> Self {
        self.allowed_hosts = Some(hosts);
        self
    }

    pub fn with_ssh_config(mut self, cfg: SshConfigFile) -> Self {
        self.ssh_config = Some(Arc::new(cfg));
        self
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

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
enum ForwardInputSpec {
    Single(String),
    Multiple(Vec<String>),
}

/// JSON input schema for [`SshTool`].
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct SshToolInput {
    op: SshOp,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    port: Option<u16>,
    /// Opaque `SecretHandleId` for private-key authentication (R19).
    #[serde(default)]
    key_handle: Option<String>,
    /// Opaque `SecretHandleId` for password authentication (R19).
    #[serde(default)]
    password_handle: Option<String>,
    /// Forbidden raw password field — explicitly trapped to fail closed without echoing!
    #[serde(default)]
    password: Option<String>,
    /// Forbidden raw private key / path field — explicitly trapped to fail closed without echoing!
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    compat: Option<bool>,
    #[serde(default)]
    forward: Option<ForwardInputSpec>,
    #[serde(default)]
    forward_type: Option<SshForwardType>,
    #[serde(default)]
    local_port: Option<u16>,
    #[serde(default)]
    local_host: Option<String>,
    #[serde(default)]
    remote_port: Option<u16>,
    #[serde(default)]
    remote_host: Option<String>,
    #[serde(default)]
    command: Option<String>,
    #[serde(default)]
    uri: Option<String>,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    max_output_bytes: Option<usize>,
}

#[derive(Clone)]
struct ActiveSessionRecord {
    name: String,
    endpoint: SshEndpoint,
    auth: AuthMethod,
    host_info: Option<SshHostInfo>,
    forwards: Vec<SshPortForward>,
    verified_fingerprint: String,
}

impl fmt::Debug for ActiveSessionRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActiveSessionRecord")
            .field("name", &self.name)
            .field("endpoint", &self.endpoint)
            .field("auth", &self.auth) // AuthMethod::Debug already redacts handles!
            .field("host_info", &self.host_info)
            .field("forwards", &self.forwards)
            .field("verified_fingerprint", &self.verified_fingerprint)
            .finish()
    }
}

impl ActiveSessionRecord {
    fn to_public_info(&self) -> SshSessionInfo {
        SshSessionInfo {
            name: self.name.clone(),
            address: self.endpoint.format_address(),
            auth: self.auth.public_kind().to_owned(),
            host_info: self.host_info.clone(),
            ad_hoc: true,
            forwards: self.forwards.clone(),
            host_key_fingerprint: Some(self.verified_fingerprint.clone()),
        }
    }
}

fn validate_opaque_secret_handle(raw: &str, field_name: &str) -> Result<SecretHandleId, SshError> {
    if raw.contains("-----BEGIN")
        || raw.contains("PRIVATE KEY")
        || raw.contains('\n')
        || raw.contains('\r')
        || raw.contains(' ')
    {
        return Err(SshError::RawSecretRejected(format!(
            "`{field_name}` appears to contain raw key/secret material instead of an opaque SecretHandleId (R19)"
        )));
    }
    SecretHandleId::new(raw.to_owned())
        .map_err(|_| SshError::InvalidArgument(format!("invalid `{field_name}` identifier")))
}

fn collect_requested_forwards(input: &SshToolInput) -> Result<Vec<SshPortForward>, SshError> {
    let default_type = input.forward_type.unwrap_or(SshForwardType::Local);
    let mut out = Vec::new();

    if let Some(fwd_spec) = &input.forward {
        match fwd_spec {
            ForwardInputSpec::Single(spec) => {
                if !spec.trim().is_empty() {
                    out.push(parse_port_forward_str(spec, default_type)?);
                }
            }
            ForwardInputSpec::Multiple(list) => {
                for item in list {
                    if !item.trim().is_empty() {
                        out.push(parse_port_forward_str(item, default_type)?);
                    }
                }
            }
        }
    }

    if input.local_port.is_some() || input.remote_port.is_some() {
        let structured = StructuredForwardInput {
            forward_type: input.forward_type,
            local_port: input.local_port,
            local_host: input.local_host.clone(),
            remote_port: input.remote_port,
            remote_host: input.remote_host.clone(),
        };
        out.push(parse_port_forward_structured(&structured, default_type)?);
    }

    Ok(out)
}

/// What a call contacts, worked out without I/O.
struct CallTarget {
    endpoint: SshEndpoint,
    session_name: String,
    auth: AuthMethod,
    /// Port forwards that the call opens.
    forwards: Vec<SshPortForward>,
}

fn parse_input(arguments: &serde_json::Value) -> Result<SshToolInput, SdkError> {
    SshToolInput::deserialize(arguments)
        .map_err(|error| SdkError::InvalidArgument(format!("invalid ssh tool arguments: {error}")))
}

fn shell_single_quote(path: &str) -> String {
    format!("'{}'", path.replace('\'', "'\\''"))
}

/// Slot 3 Hardened SSH tool (`oms_sdk::Tool`).
#[derive(Clone)]
pub struct SshTool {
    config: SshToolConfig,
    sessions: Arc<Mutex<BTreeMap<String, ActiveSessionRecord>>>,
}

impl fmt::Debug for SshTool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self
            .sessions
            .lock()
            .map_or_default(|sessions| sessions.len());
        f.debug_struct("SshTool")
            .field("config", &self.config)
            .field("active_session_count", &count)
            .finish()
    }
}

impl SshTool {
    pub fn new(config: SshToolConfig) -> Self {
        Self {
            config,
            sessions: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    pub fn config(&self) -> &SshToolConfig {
        &self.config
    }

    #[expect(
        clippy::expect_used,
        reason = "the lock is only poisoned if an earlier holder panicked"
    )]
    fn lock_sessions(&self) -> MutexGuard<'_, BTreeMap<String, ActiveSessionRecord>> {
        self.sessions.lock().expect("sessions mutex not poisoned")
    }

    /// Snapshot currently open session endpoints for `ssh://` URI resolution.
    pub fn open_session_endpoints(&self) -> BTreeMap<String, SshEndpoint> {
        self.lock_sessions()
            .iter()
            .map(|(name, record)| (name.clone(), record.endpoint.clone()))
            .collect()
    }

    fn current_known_hosts(&self) -> Result<Arc<KnownHostsStore>, SshError> {
        let Some(path) = &self.config.known_hosts_file else {
            return Ok(Arc::clone(&self.config.known_hosts));
        };
        let content = match fs::read_to_string(path) {
            Ok(content) => content,
            Err(error) if error.kind() == io::ErrorKind::NotFound => String::new(),
            Err(error) => {
                return Err(SshError::Transport(format!(
                    "cannot read known_hosts file `{}`: {error}",
                    path.display()
                )));
            }
        };
        KnownHostsStore::parse_user_known_hosts(&content).map(Arc::new)
    }

    /// One pinned key is enough, but a revoked key refuses the host. A host that is not in
    /// `known_hosts` is refused without contacting it.
    async fn verify_endpoint_host_key(&self, endpoint: &SshEndpoint) -> Result<String, SshError> {
        let known_hosts = self.current_known_hosts()?;
        let mut fingerprint = None;
        let mut refusal = SshError::UnknownHostKey {
            host: endpoint.host.clone(),
            port: endpoint.port,
        };
        if !known_hosts.names_host(&endpoint.host, endpoint.port) {
            return Err(refusal);
        }
        for presented in self.config.transport.fetch_host_keys(endpoint).await? {
            match known_hosts.verify_host_key(&endpoint.host, endpoint.port, &presented) {
                Ok(verified) => {
                    fingerprint.get_or_insert(verified.sha256_fingerprint);
                }
                Err(error @ SshError::RevokedHostKey { .. }) => return Err(error),
                Err(error) => refusal = error,
            }
        }
        fingerprint.ok_or(refusal)
    }

    fn check_host_allowed(&self, endpoint: &SshEndpoint) -> Result<(), SshError> {
        let Some(allowed) = &self.config.allowed_hosts else {
            return Ok(());
        };
        let is_allowed = allowed.iter().any(|entry| {
            parse_ssh_destination(entry).is_ok_and(|host| {
                host.host.eq_ignore_ascii_case(&endpoint.host)
                    && host.port.unwrap_or(DEFAULT_SSH_PORT) == endpoint.port
            })
        });
        if is_allowed {
            return Ok(());
        }
        Err(SshError::CapabilityDenied(format!(
            "`{}:{}` is not one of the allowed SSH hosts, and nobody is asked about this call",
            endpoint.host, endpoint.port
        )))
    }

    fn enforce_endpoint_capabilities(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        granted: &[CapabilitySpec],
    ) -> Result<(), SshError> {
        self.check_host_allowed(endpoint)?;
        if self.config.enforce_network_capabilities {
            verify_network_connect_capability(&endpoint.host, endpoint.port, granted)?;
        }
        if self.config.enforce_secret_use_capabilities {
            if let Some(secret_handle) = auth.secret_handle() {
                verify_secret_use_capability(secret_handle, &endpoint.network_origin(), granted)?;
            }
        }
        Ok(())
    }

    fn resolve_connect(&self, input: &SshToolInput) -> Result<CallTarget, SshError> {
        // Trap and reject any raw secret inputs immediately without echoing values!
        if input.password.is_some() {
            return Err(SshError::RawSecretRejected(
                "raw `password` is forbidden (RFC-0001 R19); bind credentials via opaque `password_handle` (SecretHandleId)"
                    .to_owned(),
            ));
        }
        if input.key.is_some() {
            return Err(SshError::RawSecretRejected(
                "raw `key` path/material is forbidden (RFC-0001 R19); bind credentials via opaque `key_handle` (SecretHandleId)"
                    .to_owned(),
            ));
        }
        if input.key_handle.is_some() && input.password_handle.is_some() {
            return Err(SshError::InvalidArgument(
                "`key_handle` and `password_handle` are mutually exclusive".to_owned(),
            ));
        }

        let raw_host = input.host.as_deref().ok_or_else(|| {
            SshError::InvalidArgument("connect requires `host` ([user@]host[:port])".to_owned())
        })?;
        let dest = parse_ssh_destination(raw_host)?;

        let explicit_user = match &input.user {
            Some(user) => Some(validate_ssh_user(user)?),
            None => None,
        };
        if let (Some(u_param), Some(u_dest)) = (&explicit_user, &dest.username) {
            if u_param != u_dest {
                return Err(SshError::InvalidArgument(format!(
                    "conflicting usernames `{u_param}` and `{u_dest}` in `{raw_host}`"
                )));
            }
        }
        if let Some(0) = input.port {
            return Err(SshError::InvalidArgument(
                "SSH port must be between 1 and 65535".to_owned(),
            ));
        }
        if let (Some(p_param), Some(p_dest)) = (input.port, dest.port) {
            if p_param != p_dest {
                return Err(SshError::InvalidArgument(format!(
                    "conflicting ports {p_param} and {p_dest} in `{raw_host}`"
                )));
            }
        }

        // Resolve host alias via ~/.ssh/config if configured.
        let cfg_resolved = self
            .config
            .ssh_config
            .as_ref()
            .map_or_default(|cfg| cfg.resolve(&dest.host));

        let resolved_hostname = match cfg_resolved.hostname {
            Some(hn) => validate_ssh_host(&hn)?,
            None => dest.host.clone(),
        };
        let resolved_user = explicit_user.or(dest.username).or(cfg_resolved.user);
        let explicit_port_flag =
            input.port.is_some() || dest.port.is_some() || cfg_resolved.port.is_some();
        let resolved_port = input
            .port
            .or(dest.port)
            .or(cfg_resolved.port)
            .unwrap_or(DEFAULT_SSH_PORT);

        let endpoint = SshEndpoint {
            host: resolved_hostname,
            username: resolved_user,
            port: resolved_port,
            explicit_port: explicit_port_flag,
        };

        let session_name = match &input.name {
            Some(n) => validate_session_name(n)?,
            None => validate_session_name(&endpoint.format_address())?,
        };

        let auth = if let Some(kh) = &input.key_handle {
            AuthMethod::KeyHandle(validate_opaque_secret_handle(kh, "key_handle")?)
        } else if let Some(ph) = &input.password_handle {
            AuthMethod::PasswordHandle(validate_opaque_secret_handle(ph, "password_handle")?)
        } else if let Some(cfg_kh) = cfg_resolved.identity_key_handle {
            AuthMethod::KeyHandle(cfg_kh)
        } else {
            AuthMethod::Agent
        };

        let mut forwards = collect_requested_forwards(input)?;
        for cf in cfg_resolved.forwards {
            if !forwards.contains(&cf) {
                forwards.push(cf);
            }
        }
        Ok(CallTarget {
            endpoint,
            session_name,
            auth,
            forwards,
        })
    }

    /// Name of the session an `exec` call uses, and its remote directory.
    fn resolve_exec_session(
        &self,
        input: &SshToolInput,
    ) -> Result<(String, Option<String>), SshError> {
        if let Some(uri_str) = &input.uri {
            validate_no_control_chars(uri_str, "uri")?;
            let open_map = self.open_session_endpoints();
            let resolved = resolve_ssh_uri(uri_str, &open_map, self.config.ssh_config.as_deref())?;
            let cwd = (resolved.remote_path != "/").then_some(resolved.remote_path);
            return Ok((resolved.session_name, cwd));
        }
        let raw_target = input
            .name
            .as_deref()
            .or(input.host.as_deref())
            .ok_or_else(|| {
                SshError::InvalidArgument(
                    "exec requires `name` (or `uri`) identifying an open SSH session".to_owned(),
                )
            })?;
        Ok((validate_session_name(raw_target)?, None))
    }

    fn open_session(&self, name: &str) -> Result<(SshEndpoint, AuthMethod), SshError> {
        self.lock_sessions()
            .get(name)
            .map(|record| (record.endpoint.clone(), record.auth.clone()))
            .ok_or_else(|| {
                SshError::NotFound(format!(
                    "unknown SSH session `{name}`; open it with op=\"connect\" first"
                ))
            })
    }

    /// Whether another session uses the connection to the host of `endpoint`.
    fn has_session_on_host(&self, endpoint: &SshEndpoint) -> bool {
        self.lock_sessions()
            .values()
            .any(|session| session.endpoint.is_same_host(endpoint))
    }

    /// Start the `requested` forwards that are not in `active` yet, and add them to it. If one fails,
    /// those that this call started are stopped again, because no session would list them.
    async fn start_forwards(
        &self,
        endpoint: &SshEndpoint,
        active: &mut Vec<SshPortForward>,
        requested: &[SshPortForward],
    ) -> Result<(), SshError> {
        let already_active = active.len();
        for forward in requested {
            if active.contains(forward) {
                continue;
            }
            if let Err(error) = self.config.transport.start_forward(endpoint, forward).await {
                for started in active.drain(already_active..) {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort cleanup; the error of the start is the one to report"
                    )]
                    let _ = self.config.transport.stop_forward(endpoint, &started).await;
                }
                return Err(error);
            }
            active.push(forward.clone());
        }
        Ok(())
    }

    /// `None` for operations that contact no host.
    fn call_target(&self, input: &SshToolInput) -> Result<Option<CallTarget>, SshError> {
        let session_name = match input.op {
            SshOp::List | SshOp::Disconnect | SshOp::Unforward => return Ok(None),
            SshOp::Connect => return self.resolve_connect(input).map(Some),
            SshOp::Exec => self.resolve_exec_session(input)?.0,
            SshOp::Forward => validate_session_name(
                input
                    .name
                    .as_deref()
                    .or(input.host.as_deref())
                    .unwrap_or_default(),
            )?,
        };
        let (endpoint, auth) = self.open_session(&session_name)?;
        let forwards = if input.op == SshOp::Forward {
            collect_requested_forwards(input)?
        } else {
            Vec::new()
        };
        Ok(Some(CallTarget {
            endpoint,
            session_name,
            auth,
            forwards,
        }))
    }

    async fn handle_connect(
        &self,
        input: &SshToolInput,
        invocation: &ToolInvocation,
    ) -> Result<ToolOutput, SshError> {
        let CallTarget {
            endpoint,
            session_name,
            auth,
            forwards: initial_forwards,
        } = self.resolve_connect(input)?;

        // Refuse silently rebinding an active session name to a different remote endpoint!
        let mut forwards = Vec::new();
        {
            let guard = self.lock_sessions();
            if let Some(existing) = guard.get(&session_name) {
                if existing.endpoint.format_address() != endpoint.format_address() {
                    return Err(SshError::InvalidArgument(format!(
                        "session `{session_name}` is already open to `{}`; disconnect it first or pick another name",
                        existing.endpoint.format_address()
                    )));
                }
                forwards.clone_from(&existing.forwards);
            }
        }

        // 1. Validate NetworkConnect (+ optional SecretUse) capabilities against resolved (host, port).
        self.enforce_endpoint_capabilities(&endpoint, &auth, &invocation.granted_capabilities)?;

        // 2. Validate all requested + config port forwards BEFORE network connect.
        for fwd in &initial_forwards {
            enforce_port_forward_policy(
                fwd,
                self.config.forward_policy,
                self.config.enforce_network_capabilities,
                &invocation.granted_capabilities,
            )?;
        }

        // 3. Mandatory `known_hosts` SHA-256 fingerprint verification (MITM fail-closed!).
        let verified_fingerprint = self.verify_endpoint_host_key(&endpoint).await?;

        // 4. Open connection & probe remote OS/shell (`linux/bash`, `windows/bash (compat)`, etc.).
        let compat = input.compat.unwrap_or(true);
        let host_info = self
            .config
            .transport
            .open_connection(&endpoint, &auth, compat)
            .await?;

        // 5. Establish initial port forwards.
        if let Err(error) = self
            .start_forwards(&endpoint, &mut forwards, &initial_forwards)
            .await
        {
            if !self.has_session_on_host(&endpoint) {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort cleanup; the error of the forward is the one to report"
                )]
                let _ = self.config.transport.close_connection(&endpoint).await;
            }
            return Err(error);
        }

        let record = ActiveSessionRecord {
            name: session_name.clone(),
            endpoint,
            auth,
            host_info: Some(host_info),
            forwards,
            verified_fingerprint,
        };
        let public_info = record.to_public_info();

        self.lock_sessions().insert(session_name.clone(), record);

        let text = format!(
            "Connected: {}\nRun commands with op=\"exec\" name=\"{}\"; reference remote paths with ssh://{}/<absolute-path>.",
            describe_session(&public_info),
            public_info.name,
            public_info.name
        );

        Ok(ToolOutput {
            content_blocks: vec![ContentBlock::Text { text }],
            details_json: serde_json::json!({
                "op": "connect",
                "sessions": [public_info],
            }),
            is_error: false,
            artifacts: Vec::new(),
        })
    }

    async fn handle_disconnect(&self, input: &SshToolInput) -> Result<ToolOutput, SshError> {
        let raw_name = input.name.as_deref().ok_or_else(|| {
            SshError::InvalidArgument("disconnect requires `name` (the session to close)".into())
        })?;
        let name = validate_session_name(raw_name)?;

        let removed = self.lock_sessions().remove(&name);

        let Some(record) = removed else {
            return Err(SshError::NotFound(format!(
                "no open SSH session named `{name}`"
            )));
        };

        for fwd in &record.forwards {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a tunnel that fails to stop must not prevent `close_connection`, which tears down all tunnels"
            )]
            let _ = self
                .config
                .transport
                .stop_forward(&record.endpoint, fwd)
                .await;
        }
        if !self.has_session_on_host(&record.endpoint) {
            self.config
                .transport
                .close_connection(&record.endpoint)
                .await?;
        }

        let text = format!("Disconnected \"{name}\" and forgot its credentials.");
        Ok(ToolOutput {
            content_blocks: vec![ContentBlock::Text { text }],
            details_json: serde_json::json!({
                "op": "disconnect",
                "sessions": [],
            }),
            is_error: false,
            artifacts: Vec::new(),
        })
    }

    fn handle_list(&self) -> ToolOutput {
        let mut sessions: Vec<SshSessionInfo> = {
            let guard = self.lock_sessions();
            guard
                .values()
                .map(ActiveSessionRecord::to_public_info)
                .collect()
        };

        if let Some(cfg) = &self.config.ssh_config {
            for alias in cfg.concrete_aliases() {
                if sessions.iter().any(|session| session.name == alias) {
                    continue;
                }
                let resolved = cfg.resolve(&alias);
                let ep = SshEndpoint {
                    host: resolved.hostname.unwrap_or_else(|| alias.clone()),
                    username: resolved.user,
                    port: resolved.port.unwrap_or(DEFAULT_SSH_PORT),
                    explicit_port: resolved.port.is_some(),
                };
                let auth_str = if resolved.identity_key_handle.is_some() {
                    "key"
                } else {
                    "agent"
                };
                sessions.push(SshSessionInfo {
                    name: alias,
                    address: ep.format_address(),
                    auth: auth_str.to_owned(),
                    host_info: None,
                    ad_hoc: false,
                    forwards: resolved.forwards,
                    host_key_fingerprint: None,
                });
            }
        }

        let text = if sessions.is_empty() {
            "No SSH sessions or configured hosts. Open one with op=\"connect\".".to_owned()
        } else {
            sessions
                .iter()
                .map(describe_session)
                .collect::<Vec<_>>()
                .join("\n")
        };

        ToolOutput {
            content_blocks: vec![ContentBlock::Text { text }],
            details_json: serde_json::json!({
                "op": "list",
                "sessions": sessions,
            }),
            is_error: false,
            artifacts: Vec::new(),
        }
    }

    async fn handle_forward(
        &self,
        input: &SshToolInput,
        invocation: &ToolInvocation,
    ) -> Result<ToolOutput, SshError> {
        let target_raw = input
            .name
            .as_deref()
            .or(input.host.as_deref())
            .ok_or_else(|| {
                SshError::InvalidArgument(
                    "forward requires `name` (or `host`) identifying an open SSH session".into(),
                )
            })?;
        let target_name = validate_session_name(target_raw)?;
        let requested = collect_requested_forwards(input)?;
        if requested.is_empty() {
            return Err(SshError::InvalidArgument(
                "forward requires `forward` (e.g. `8080:127.0.0.1:80` or `D:1080`) or `local_port`/`remote_port`"
                    .to_owned(),
            ));
        }

        let (endpoint, auth) = self.open_session(&target_name)?;
        let mut forwards = self
            .lock_sessions()
            .get(&target_name)
            .map_or_default(|session| session.forwards.clone());

        self.enforce_endpoint_capabilities(&endpoint, &auth, &invocation.granted_capabilities)?;
        for fwd in &requested {
            enforce_port_forward_policy(
                fwd,
                self.config.forward_policy,
                self.config.enforce_network_capabilities,
                &invocation.granted_capabilities,
            )?;
        }

        // Re-verify host-key pinning fail-closed before opening new tunnels.
        let _ = self.verify_endpoint_host_key(&endpoint).await?;

        self.start_forwards(&endpoint, &mut forwards, &requested)
            .await?;

        let public_info = {
            let mut guard = self.lock_sessions();
            let rec = guard.get_mut(&target_name).ok_or_else(|| {
                SshError::NotFound(format!("SSH session `{target_name}` closed concurrently"))
            })?;
            rec.forwards = forwards;
            rec.to_public_info()
        };

        let specs = requested
            .iter()
            .map(|forward| format!("{} {}", forward.flag, forward.spec))
            .collect::<Vec<_>>()
            .join(", ");
        let text = format!(
            "Forwarded on \"{}\": {}\n{}",
            public_info.name,
            specs,
            describe_session(&public_info)
        );

        Ok(ToolOutput {
            content_blocks: vec![ContentBlock::Text { text }],
            details_json: serde_json::json!({
                "op": "forward",
                "sessions": [public_info],
            }),
            is_error: false,
            artifacts: Vec::new(),
        })
    }

    async fn handle_unforward(&self, input: &SshToolInput) -> Result<ToolOutput, SshError> {
        let target_raw = input
            .name
            .as_deref()
            .or(input.host.as_deref())
            .ok_or_else(|| {
                SshError::InvalidArgument(
                    "unforward requires `name` (or `host`) identifying an open SSH session".into(),
                )
            })?;
        let target_name = validate_session_name(target_raw)?;
        let requested = collect_requested_forwards(input)?;

        let (endpoint, to_stop) = {
            let guard = self.lock_sessions();
            let rec = guard.get(&target_name).ok_or_else(|| {
                SshError::NotFound(format!("unknown SSH session `{target_name}`"))
            })?;
            let list = if requested.is_empty() {
                rec.forwards.clone()
            } else {
                rec.forwards
                    .iter()
                    .filter(|forward| requested.contains(forward))
                    .cloned()
                    .collect()
            };
            (rec.endpoint.clone(), list)
        };

        for fwd in &to_stop {
            self.config.transport.stop_forward(&endpoint, fwd).await?;
        }

        let removed_count = to_stop.len();
        let public_info = {
            let mut guard = self.lock_sessions();
            let rec = guard.get_mut(&target_name).ok_or_else(|| {
                SshError::NotFound(format!("SSH session `{target_name}` closed concurrently"))
            })?;
            rec.forwards.retain(|forward| !to_stop.contains(forward));
            rec.to_public_info()
        };

        let text = if removed_count > 0 {
            let suffix = if removed_count == 1 { "" } else { "s" };
            format!(
                "Stopped {removed_count} port forward{suffix} on \"{}\".",
                public_info.name
            )
        } else {
            format!(
                "No matching active port forwards on \"{}\".",
                public_info.name
            )
        };

        Ok(ToolOutput {
            content_blocks: vec![ContentBlock::Text { text }],
            details_json: serde_json::json!({
                "op": "unforward",
                "removed": removed_count,
                "sessions": [public_info],
            }),
            is_error: false,
            artifacts: Vec::new(),
        })
    }

    async fn handle_exec(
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
        let (endpoint, auth) = self.open_session(&target_name)?;

        // 1. Re-validate NetworkConnect (+ optional SecretUse) capability before execution.
        self.enforce_endpoint_capabilities(&endpoint, &auth, &invocation.granted_capabilities)?;

        // 2. Mandatory host-key re-verification before exec (MITM fail-closed!).
        let verified_fp = self.verify_endpoint_host_key(&endpoint).await?;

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
            .exec_command(
                &endpoint,
                &auth,
                &effective_command,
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

#[expect(
    clippy::expect_used,
    reason = "the handle is a constant, valid identifier"
)]
fn openssh_client_capability() -> CapabilitySpec {
    CapabilitySpec::ProcessSpawn {
        allowed_program_handles: vec![
            ResourceHandleId::new(OPENSSH_CLIENT_HANDLE).expect("static handle valid"),
        ],
        allow_network: true,
    }
}

const fn tcp_connect_capability(origin: String) -> CapabilitySpec {
    CapabilitySpec::NetworkConnect {
        origin,
        protocol: NetworkProtocol::Tcp,
        redirect_policy: RedirectPolicy::DenyAll,
    }
}

#[async_trait]
impl Tool for SshTool {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            tool_id: SSH_TOOL_ID.to_owned(),
            description: "Manage hardened SSH sessions (`connect`, `disconnect`, `list`), port forwards (`forward`, `unforward` for -L/-R/-D), `ssh://` remote locations, and remote command execution (`exec`) with mandatory known_hosts SHA-256 host-key pinning and opaque SecretHandleId credentials."
                .to_owned(),
            input_schema_json: serde_json::json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "op": {
                        "type": "string",
                        "enum": ["connect", "disconnect", "list", "forward", "unforward", "exec"],
                        "description": "SSH operation to execute."
                    },
                    "host": {
                        "type": "string",
                        "description": "connect/forward: `[user@]host[:port]` or `~/.ssh/config` host alias (leading `-` forbidden)."
                    },
                    "name": {
                        "type": "string",
                        "description": "Session name used by `exec`, `forward`, `unforward`, `disconnect`, and `ssh://<name>/`."
                    },
                    "user": {
                        "type": "string",
                        "description": "connect: login username when `host` omits `user@` (leading `-` forbidden)."
                    },
                    "port": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 65535,
                        "description": "connect: TCP port 1-65535 when `host` omits `:port`."
                    },
                    "key_handle": {
                        "type": "string",
                        "description": "connect: opaque SecretHandleId for host-brokered private-key auth (never pass raw keys). The OpenSSH transport does not support this and returns an error."
                    },
                    "password_handle": {
                        "type": "string",
                        "description": "connect: opaque SecretHandleId for host-brokered password auth (never pass raw passwords). The OpenSSH transport does not support this and returns an error."
                    },
                    "compat": {
                        "type": "boolean",
                        "description": "connect: run commands on Windows hosts under a POSIX compat shell when available (default true)."
                    },
                    "forward": {
                        "oneOf": [
                            { "type": "string" },
                            { "type": "array", "items": { "type": "string" } }
                        ],
                        "description": "connect/forward/unforward: port forward spec(s), e.g. `8080:127.0.0.1:80`, `L:8080:localhost:80`, `R:9000:localhost:3000`, `D:1080`. The OpenSSH transport cannot open port forwards and returns an error."
                    },
                    "forward_type": {
                        "type": "string",
                        "enum": ["local", "remote", "dynamic"]
                    },
                    "local_port": { "type": "integer", "minimum": 1, "maximum": 65535 },
                    "local_host": { "type": "string" },
                    "remote_port": { "type": "integer", "minimum": 1, "maximum": 65535 },
                    "remote_host": { "type": "string" },
                    "command": {
                        "type": "string",
                        "description": "exec only: remote command to execute on the verified SSH session."
                    },
                    "uri": {
                        "type": "string",
                        "description": "exec only: optional `ssh://<session>/<remote-dir>` working location."
                    },
                    "timeout_ms": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_EXEC_TIMEOUT_MS
                    },
                    "max_output_bytes": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_OUTPUT_BYTES_CAP
                    }
                },
                "required": ["op"]
            }),
            scheduling_class: SchedulingClass::Exec,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::High,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::LazyXdev,
            required_capabilities: vec![
                openssh_client_capability(),
                tcp_connect_capability("tcp://ssh-target:22".to_owned()),
            ],
        }
    }

    /// The host that the call names or whose session it uses.
    fn invocation_capabilities(
        &self,
        arguments: &serde_json::Value,
    ) -> Result<Vec<CapabilitySpec>, SdkError> {
        let Some(target) = self.call_target(&parse_input(arguments)?)? else {
            return Ok(Vec::new());
        };
        self.check_host_allowed(&target.endpoint)?;
        let origin = target.endpoint.network_origin();
        let mut capabilities = vec![openssh_client_capability()];
        if let Some(handle) = target.auth.secret_handle() {
            capabilities.push(CapabilitySpec::SecretUse {
                secret_handle: handle.clone(),
                destination_origin: origin.clone(),
                operation: "ssh-login".to_owned(),
            });
        }
        capabilities.push(tcp_connect_capability(origin));
        for forward in &target.forwards {
            if let Some((host, port)) = forward.remote_target() {
                capabilities.push(tcp_connect_capability(format!("tcp://{host}:{port}")));
            }
        }
        Ok(capabilities)
    }

    fn invocation_footprint(&self, arguments: &serde_json::Value) -> Option<ConflictFootprint> {
        let input = parse_input(arguments).ok()?;
        let mut exclusive_lock_keys = Vec::new();
        if let Ok(Some(target)) = self.call_target(&input) {
            exclusive_lock_keys.push(format!(
                "ssh:{}",
                target.endpoint.network_origin().to_ascii_lowercase()
            ));
            exclusive_lock_keys.push(format!("ssh-session:{}", target.session_name));
        } else {
            let name = input.name.or(input.host)?;
            exclusive_lock_keys.push(format!("ssh-session:{name}"));
        }
        Some(ConflictFootprint {
            exclusive_lock_keys,
            ..ConflictFootprint::default()
        })
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        mut ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        if ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled(
                "SSH invocation cancelled before execution".into(),
            ));
        }

        let input = parse_input(&invocation.arguments_json)?;

        ctx.progress
            .emit(format!("ssh op={}", input.op.as_str()), None, None)
            .await?;

        let out = match input.op {
            SshOp::Connect => self.handle_connect(&input, &invocation).await?,
            SshOp::Disconnect => self.handle_disconnect(&input).await?,
            SshOp::List => self.handle_list(),
            SshOp::Forward => self.handle_forward(&input, &invocation).await?,
            SshOp::Unforward => self.handle_unforward(&input).await?,
            SshOp::Exec => self.handle_exec(&input, &invocation, &mut ctx).await?,
        };

        Ok(out)
    }
}
