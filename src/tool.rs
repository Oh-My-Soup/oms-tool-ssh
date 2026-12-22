//! `SshTool` (`oms_sdk::Tool`) implementation for hardened SSH session management
//! (`connect`, `disconnect`, `list`, `forward`, `unforward`, `exec`) with mandatory
//! `known_hosts` SHA-256 host-key pinning, opaque `SecretHandleId` credentials, zero
//! option-injection, and strict `NetworkConnect` / port-forward policy enforcement.

mod config;
mod exec;
mod input;

use std::{
    collections::BTreeMap,
    fmt, fs, io,
    sync::{Arc, Mutex, MutexGuard},
};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, ConflictFootprint, ContentBlock, MountMode, NetworkProtocol,
    RedirectPolicy, ResourceHandleId, SchedulingClass, SpeculationClass, ToolDescriptor,
    ToolInvocation, ToolOutput,
};
use oms_sdk::{SdkError, Tool, ToolExecutionContext};

use self::input::{
    SshToolInput, collect_requested_forwards, parse_input, validate_opaque_secret_handle,
};
pub use self::{
    config::{
        DEFAULT_EXEC_TIMEOUT_MS, DEFAULT_MAX_OUTPUT_BYTES, MAX_EXEC_TIMEOUT_MS,
        MAX_OUTPUT_BYTES_CAP, SshToolConfig,
    },
    input::SshOp,
};
use crate::{
    auth::AuthMethod,
    endpoint::{DEFAULT_SSH_PORT, SshEndpoint},
    error::SshError,
    host_info::SshHostInfo,
    known_hosts::KnownHostsStore,
    security::{
        SshPortForward, enforce_port_forward_policy, parse_ssh_destination,
        validate_no_control_chars, validate_session_name, validate_ssh_host, validate_ssh_user,
        verify_network_connect_capability, verify_secret_use_capability,
    },
    session_info::{SshSessionInfo, describe_session},
    uri::resolve_ssh_uri,
};

/// Canonical tool identifier advertised by [`SshTool`].
pub const SSH_TOOL_ID: &str = "ssh";

/// Opaque program handle representing the confined OpenSSH `ssh` client binary.
pub const OPENSSH_CLIENT_HANDLE: &str = "openssh-client";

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
    fn add_forwards(&mut self, started: &[SshPortForward]) {
        for forward in started {
            if !self.forwards.contains(forward) {
                self.forwards.push(forward.clone());
            }
        }
    }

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

/// What a call contacts, worked out without I/O.
struct CallTarget {
    endpoint: SshEndpoint,
    session_name: String,
    auth: AuthMethod,
    /// Port forwards that the call opens.
    forwards: Vec<SshPortForward>,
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

    /// Close the connection to the host of `endpoint`, unless a session uses it.
    async fn close_unused_connection(&self, endpoint: &SshEndpoint) -> Result<(), SshError> {
        let in_use = self
            .lock_sessions()
            .values()
            .any(|session| session.endpoint.is_same_host(endpoint));
        if in_use {
            return Ok(());
        }
        self.config.transport.close_connection(endpoint).await
    }

    /// Start the `requested` forwards that are not `active` yet, and return them. If one fails,
    /// those that this call started are stopped again, because no session would list them.
    async fn start_forwards(
        &self,
        endpoint: &SshEndpoint,
        active: &[SshPortForward],
        requested: &[SshPortForward],
    ) -> Result<Vec<SshPortForward>, SshError> {
        let mut started = Vec::new();
        for forward in requested {
            if active.contains(forward) || started.contains(forward) {
                continue;
            }
            if let Err(error) = self.config.transport.start_forward(endpoint, forward).await {
                self.stop_forwards(endpoint, &started).await;
                return Err(error);
            }
            started.push(forward.clone());
        }
        Ok(started)
    }

    /// Stop forwards that no session lists. One that fails to stop must not keep the others open.
    async fn stop_forwards(&self, endpoint: &SshEndpoint, forwards: &[SshPortForward]) {
        for forward in forwards {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best effort; closing the connection ends every forward"
            )]
            let _ = self.config.transport.stop_forward(endpoint, forward).await;
        }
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
        let mut active_forwards = Vec::new();
        {
            let guard = self.lock_sessions();
            if let Some(existing) = guard.get(&session_name) {
                if existing.endpoint.format_address() != endpoint.format_address() {
                    return Err(SshError::InvalidArgument(format!(
                        "session `{session_name}` is already open to `{}`; disconnect it first or pick another name",
                        existing.endpoint.format_address()
                    )));
                }
                active_forwards.clone_from(&existing.forwards);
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
        let started = match self
            .start_forwards(&endpoint, &active_forwards, &initial_forwards)
            .await
        {
            Ok(started) => started,
            Err(error) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort cleanup; the error of the forward is the one to report"
                )]
                let _ = self.close_unused_connection(&endpoint).await;
                return Err(error);
            }
        };

        let mut record = ActiveSessionRecord {
            name: session_name.clone(),
            endpoint,
            auth,
            host_info: Some(host_info),
            forwards: Vec::new(),
            verified_fingerprint,
        };
        let public_info = {
            let mut sessions = self.lock_sessions();
            // Another call can have changed the forwards of the session in the meantime.
            if let Some(existing) = sessions.remove(&session_name) {
                record.forwards = existing.forwards;
            }
            record.add_forwards(&started);
            let public_info = record.to_public_info();
            sessions.insert(session_name, record);
            public_info
        };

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

        self.stop_forwards(&record.endpoint, &record.forwards).await;
        self.close_unused_connection(&record.endpoint).await?;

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
        let active_forwards = self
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

        let started = self
            .start_forwards(&endpoint, &active_forwards, &requested)
            .await?;

        let updated = self.lock_sessions().get_mut(&target_name).map(|session| {
            session.add_forwards(&started);
            session.to_public_info()
        });
        let Some(public_info) = updated else {
            self.stop_forwards(&endpoint, &started).await;
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort cleanup; the caller has to know that the session is gone"
            )]
            let _ = self.close_unused_connection(&endpoint).await;
            return Err(SshError::NotFound(format!(
                "SSH session `{target_name}` closed concurrently"
            )));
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
