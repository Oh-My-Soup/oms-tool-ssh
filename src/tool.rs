//! `SshTool` (`oms_sdk::Tool`) implementation for hardened SSH session management
//! (`connect`, `disconnect`, `list`, `forward`, `unforward`, `exec`) with mandatory
//! `known_hosts` SHA-256 host-key pinning, opaque `SecretHandleId` credentials, zero
//! option-injection, and strict `NetworkConnect` / port-forward policy enforcement.

mod config;
mod exec;
mod forwards;
mod input;
mod lifecycle;
mod sessions;

use std::{
    collections::BTreeMap,
    fmt, fs, io,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, ConflictFootprint, MountMode, NetworkProtocol,
    RedirectPolicy, ResourceHandleId, SchedulingClass, SecretHandleId, SpeculationClass,
    ToolDescriptor, ToolInvocation, ToolOutput,
};
use oms_sdk::{SdkError, Tool, ToolExecutionContext};

pub use self::{
    config::{
        DEFAULT_EXEC_TIMEOUT_MS, DEFAULT_MAX_OUTPUT_BYTES, MAX_EXEC_TIMEOUT_MS,
        MAX_OUTPUT_BYTES_CAP, SshToolConfig,
    },
    input::SshOp,
};
use self::{
    input::{SshToolInput, collect_requested_forwards, parse_input, validate_opaque_secret_handle},
    lifecycle::SessionState,
};
use crate::{
    auth::AuthMethod,
    endpoint::{DEFAULT_SSH_PORT, SshEndpoint},
    error::SshError,
    known_hosts::KnownHostsStore,
    security::{
        SshForwardType, SshPortForward, parse_ssh_destination, validate_no_control_chars,
        validate_session_name, validate_ssh_host, validate_ssh_user,
        verify_network_connect_capability, verify_secret_use_capability,
    },
    uri::resolve_ssh_uri,
};

/// Canonical tool identifier advertised by [`SshTool`].
pub const SSH_TOOL_ID: &str = "ssh";

/// Opaque program handle representing the confined OpenSSH `ssh` client binary.
pub const OPENSSH_CLIENT_HANDLE: &str = "openssh-client";

/// What a call contacts, worked out without I/O.
struct CallTarget {
    endpoint: SshEndpoint,
    session_name: String,
    auth: AuthMethod,
    /// Port forwards that the call opens.
    forwards: Vec<SshPortForward>,
    /// Optional validated `ProxyJump` hops resolved from `~/.ssh/config`.
    proxy_jump: Vec<SshEndpoint>,
}

/// Slot 3 Hardened SSH tool (`oms_sdk::Tool`).
#[derive(Clone)]
pub struct SshTool {
    config: SshToolConfig,
    state: Arc<Mutex<SessionState>>,
}

impl fmt::Debug for SshTool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self
            .state
            .lock()
            .map_or_default(|state| state.sessions.len());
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
            state: Arc::new(Mutex::new(SessionState::default())),
        }
    }

    pub fn config(&self) -> &SshToolConfig {
        &self.config
    }

    /// Snapshot currently open session endpoints for `ssh://` URI resolution.
    pub fn open_session_endpoints(&self) -> BTreeMap<String, SshEndpoint> {
        self.lock_state()
            .sessions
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

    /// The fingerprint of the pinned key, or `None` if the transport checks the key itself on
    /// connecting.
    ///
    /// One pinned key is enough, but a revoked key refuses the host. A host that is not in
    /// `known_hosts` is refused without contacting it.
    async fn verify_endpoint_host_key(
        &self,
        endpoint: &SshEndpoint,
        proxy_jump: &[SshEndpoint],
    ) -> Result<Option<String>, SshError> {
        let known_hosts = self.current_known_hosts()?;
        let mut fingerprint = None;
        let mut refusal = SshError::UnknownHostKey {
            host: endpoint.host.clone(),
            port: endpoint.port,
        };
        if !known_hosts.names_host(&endpoint.host, endpoint.port) {
            return Err(refusal);
        }
        let Some(presented_keys) = self
            .config
            .transport
            .fetch_host_keys_with_proxy_jump(endpoint, proxy_jump)
            .await?
        else {
            return Ok(None);
        };
        for presented in presented_keys {
            match known_hosts.verify_host_key(&endpoint.host, endpoint.port, &presented) {
                Ok(verified) => {
                    fingerprint.get_or_insert(verified.sha256_fingerprint);
                }
                Err(error @ SshError::RevokedHostKey { .. }) => return Err(error),
                Err(error) => refusal = error,
            }
        }
        fingerprint.map(Some).ok_or(refusal)
    }

    /// Login for a host whose `ssh_config` entry names this `IdentityFile`. Without a credential
    /// broker the file cannot be used, but the agent or a default key may hold a login.
    fn config_auth(&self, identity_key_handle: Option<SecretHandleId>) -> AuthMethod {
        identity_key_handle
            .filter(|_| self.config.transport.resolves_secret_handles())
            .map_or(AuthMethod::Agent, AuthMethod::KeyHandle)
    }

    /// Forwards that the call asks for. If the hosts are limited, `-R` is refused: the server could
    /// reach this machine and its network through it, and nobody is asked.
    fn requested_forwards(&self, input: &SshToolInput) -> Result<Vec<SshPortForward>, SshError> {
        let forwards = collect_requested_forwards(input)?;
        let refused = forwards
            .iter()
            .find(|forward| !self.is_forward_allowed(forward));
        match refused {
            Some(forward) => Err(SshError::CapabilityDenied(format!(
                "port forward `{} {}` would let the server reach this machine, and nobody is asked about this call",
                forward.flag, forward.spec
            ))),
            None => Ok(forwards),
        }
    }

    fn is_forward_allowed(&self, forward: &SshPortForward) -> bool {
        self.config.allowed_hosts.is_none() || forward.forward_type != SshForwardType::Remote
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

        // Resolve host alias via ~/.ssh/config if configured (fail closed on cycles or invalid % tokens).
        let cfg_resolved = match &self.config.ssh_config {
            Some(cfg) => cfg.resolve_checked(&dest.host)?,
            None => crate::ssh_config::ResolvedHostConfig::default(),
        };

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
        } else {
            self.config_auth(cfg_resolved.identity_key_handle)
        };

        let mut forwards = self.requested_forwards(input)?;
        for cf in cfg_resolved.forwards {
            // A refused forward of the config file is left out, so that the host stays usable.
            if self.is_forward_allowed(&cf) && !forwards.contains(&cf) {
                forwards.push(cf);
            }
        }
        Ok(CallTarget {
            endpoint,
            session_name,
            auth,
            forwards,
            proxy_jump: cfg_resolved.proxy_jump,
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
        let (endpoint, auth, proxy_jump) = self.open_session_with_proxy_jump(&session_name)?;
        let forwards = if input.op == SshOp::Forward {
            self.requested_forwards(input)?
        } else {
            Vec::new()
        };
        Ok(Some(CallTarget {
            endpoint,
            session_name,
            auth,
            forwards,
            proxy_jump,
        }))
    }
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
                        "description": "connect: opaque SecretHandleId for host-brokered private-key auth (never pass raw keys); requires a configured SshCredentialBroker on the OpenSSH transport."
                    },
                    "password_handle": {
                        "type": "string",
                        "description": "connect: opaque SecretHandleId for host-brokered password auth (never pass raw passwords); requires a configured SshCredentialBroker on the OpenSSH transport."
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
                        "description": "connect/forward/unforward: port forward spec(s), e.g. `8080:127.0.0.1:80`, `L:8080:localhost:80`, `R:9000:localhost:3000`, `D:1080` (loopback binds and ports >= 1024 enforced by default)."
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
        for jump_hop in &target.proxy_jump {
            self.check_host_allowed(jump_hop)?;
            capabilities.push(tcp_connect_capability(jump_hop.network_origin()));
        }
        for forward in &target.forwards {
            if let Some((host, port)) = forward.contacted_target() {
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
            let name = match input.op {
                SshOp::List => return None,
                SshOp::Disconnect => input.name?,
                SshOp::Connect | SshOp::Forward | SshOp::Unforward | SshOp::Exec => {
                    input.name.or(input.host)?
                }
            };
            if let Ok((endpoint, _)) = self.open_session(&name) {
                exclusive_lock_keys.push(format!(
                    "ssh:{}",
                    endpoint.network_origin().to_ascii_lowercase()
                ));
            }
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
