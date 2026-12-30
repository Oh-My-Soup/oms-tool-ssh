//! Handles SSH session lifecycle operations (`connect`, `disconnect`, `list`).

use std::collections::btree_map::Entry;

use oms_contracts::{ContentBlock, ToolInvocation, ToolOutput};

use super::{
    CallTarget, HostKeyPolicy, SshTool,
    input::SshToolInput,
    lifecycle::{
        ActiveSessionRecord, HostLockGuard, PendingCleanupGuard, TransportRoute, host_key,
    },
};
use crate::{
    auth::AuthMethod,
    endpoint::{DEFAULT_SSH_PORT, SshEndpoint},
    error::SshError,
    security::{enforce_port_forward_policy, validate_session_name},
    session_info::{SshSessionInfo, describe_session},
};

fn validate_reconnect_compatibility(
    session_name: &str,
    existing: &ActiveSessionRecord,
    endpoint: &SshEndpoint,
    auth: &AuthMethod,
    proxy_jump: &[SshEndpoint],
    host_key_policy: Option<&HostKeyPolicy>,
) -> Result<(), SshError> {
    if existing.endpoint.format_address() != endpoint.format_address() {
        return Err(SshError::InvalidArgument(format!(
            "session `{session_name}` is already open to `{}`; disconnect it first or pick another name",
            existing.endpoint.format_address()
        )));
    }
    if existing.auth != *auth {
        return Err(SshError::InvalidArgument(format!(
            "session `{session_name}` is already open to `{}` with different authentication (`{}`); disconnect it first or pick another name",
            existing.endpoint.format_address(),
            existing.auth.public_kind()
        )));
    }
    if existing.proxy_jump != proxy_jump {
        return Err(SshError::InvalidArgument(format!(
            "session `{session_name}` is already open to `{}` with a different ProxyJump route; disconnect it first or pick another name",
            existing.endpoint.format_address()
        )));
    }
    if existing.host_key_policy.as_ref() != host_key_policy {
        return Err(SshError::InvalidArgument(format!(
            "session `{session_name}` is already open to `{}` with a different host-key verification policy; disconnect it first or pick another name",
            existing.endpoint.format_address()
        )));
    }
    Ok(())
}

impl SshTool {
    pub(super) async fn handle_connect(
        &self,
        input: &SshToolInput,
        invocation: &ToolInvocation,
    ) -> Result<ToolOutput, SshError> {
        let target = self.resolve_connect(input)?;

        // Fail fast before acquiring the host lock if the session name is already bound to a
        // different endpoint, authentication credential, or ProxyJump route.
        {
            let state = self.lock_state();
            if let Some(existing) = state.sessions.get(&target.session_name) {
                validate_reconnect_compatibility(
                    &target.session_name,
                    existing,
                    &target.endpoint,
                    &target.auth,
                    &target.proxy_jump,
                    target.host_key_policy.as_ref(),
                )?;
            }
        }

        // 1. Validate NetworkConnect (+ optional SecretUse) capabilities against resolved (host, port)
        //    and any ProxyJump hops.
        self.enforce_endpoint_capabilities(
            &target.endpoint,
            &target.auth,
            &invocation.granted_capabilities,
        )?;
        for jump_hop in &target.proxy_jump {
            self.enforce_endpoint_capabilities(
                jump_hop,
                &AuthMethod::Agent,
                &invocation.granted_capabilities,
            )?;
        }

        // 2. Validate all requested + config port forwards BEFORE network connect.
        for fwd in &target.forwards {
            enforce_port_forward_policy(
                fwd,
                self.config.forward_policy,
                self.config.enforce_network_capabilities,
                &invocation.granted_capabilities,
            )?;
        }

        let compat = input.compat.or(target.compat).unwrap_or(true);
        let endpoint = target.endpoint.clone();
        let host_guard = self.lock_host(&endpoint).await;
        self.drain_pending_cleanup_best_effort(&host_guard, &endpoint)
            .await;
        let result = self
            .connect_with_host_lock(&host_guard, target, compat)
            .await;
        self.drain_pending_cleanup_best_effort(&host_guard, &endpoint)
            .await;
        drop(host_guard);
        let public_info = result?;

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

    async fn connect_with_host_lock(
        &self,
        host_guard: &HostLockGuard,
        target: CallTarget,
        compat: bool,
    ) -> Result<SshSessionInfo, SshError> {
        let CallTarget {
            endpoint,
            session_name,
            auth,
            forwards: initial_forwards,
            proxy_jump,
            host_key_policy,
            compat: _,
        } = target;

        // Re-check session-name conflict under the host lock before contacting the remote host.
        {
            let state = self.lock_state();
            if let Some(existing) = state.sessions.get(&session_name) {
                validate_reconnect_compatibility(
                    &session_name,
                    existing,
                    &endpoint,
                    &auth,
                    &proxy_jump,
                    host_key_policy.as_ref(),
                )?;
            }
        }

        // 3. Mandatory `known_hosts` / `ssh.json` SHA-256 fingerprint verification (MITM fail-closed!).
        let verified_fingerprint = self
            .verify_endpoint_host_key(&endpoint, &proxy_jump, host_key_policy.as_ref())
            .await?;

        // 4. Open connection with explicit per-session ProxyJump hops so sibling sessions targeting
        //    the same host never clobber each other's jump route or share a ControlMaster socket.
        let key = host_key(&endpoint);
        let was_connected = {
            let mut state = self.lock_state();
            let already = state.connected_hosts.contains(&key);
            state.connected_hosts.insert(key.clone());
            already
        };
        let route = TransportRoute {
            endpoint: &endpoint,
            auth: &auth,
            proxy_jump: &proxy_jump,
        };
        let mut cleanup = PendingCleanupGuard::new(&self.state, route, true);

        let host_info = match self
            .config
            .transport
            .open_connection_with_proxy_jump(&endpoint, &auth, &proxy_jump, compat)
            .await
        {
            Ok(host_info) => host_info,
            Err(error) => {
                if !was_connected {
                    self.lock_state().connected_hosts.remove(&key);
                }
                cleanup.defuse();
                return Err(error);
            }
        };

        // Snapshot forwards already active on this session after `open_connection` while holding the
        // host lock so no sibling teardown can invalidate them before commit.
        let active_forwards = {
            let state = self.lock_state();
            state
                .sessions
                .get(&session_name)
                .filter(|existing| existing.matches_transport_route(route))
                .map_or_default(|existing| existing.forwards.clone())
        };

        // 5. Establish initial port forwards. On error or cancellation, leaving `cleanup` armed
        // queues started forwards and `close_if_unused` for `handle_connect`'s post-op drain so
        // rollback is cancellation-safe and retries closing on transient close errors.
        self.start_forwards_locked(
            host_guard,
            route,
            &active_forwards,
            &initial_forwards,
            &mut cleanup,
        )
        .await?;

        let commit_result = {
            let mut state = self.lock_state();
            if let Some(existing) = state.sessions.get(&session_name) {
                validate_reconnect_compatibility(
                    &session_name,
                    existing,
                    &endpoint,
                    &auth,
                    &proxy_jump,
                    host_key_policy.as_ref(),
                )?;
            }
            state.next_instance_id().map(|instance_id| {
                let mut record = ActiveSessionRecord {
                    instance_id,
                    name: session_name.clone(),
                    endpoint: endpoint.clone(),
                    auth,
                    proxy_jump,
                    host_info: Some(host_info),
                    forwards: Vec::new(),
                    verified_fingerprint,
                    host_key_policy,
                };
                match state.sessions.entry(session_name) {
                    Entry::Occupied(mut entry) => {
                        let existing = entry.get_mut();
                        record.forwards = std::mem::take(&mut existing.forwards);
                        record.add_forwards(cleanup.started_forwards());
                        let public_info = record.to_public_info();
                        *existing = record;
                        public_info
                    }
                    Entry::Vacant(entry) => {
                        // Any forward skipped via `active_forwards` is still open on the
                        // transport because this call held the host lock continuously.
                        record.add_forwards(&initial_forwards);
                        let public_info = record.to_public_info();
                        entry.insert(record);
                        public_info
                    }
                }
            })
        };

        let public_info = commit_result?;
        cleanup.defuse();
        Ok(public_info)
    }

    pub(super) async fn handle_disconnect(
        &self,
        input: &SshToolInput,
    ) -> Result<ToolOutput, SshError> {
        let raw_name = input.name.as_deref().ok_or_else(|| {
            SshError::InvalidArgument("disconnect requires `name` (the session to close)".into())
        })?;
        let name = validate_session_name(raw_name)?;

        // Remove the session record and queue host teardown atomically before acquiring the host
        // lock so an overlapping `forward` observes the removal and a dropped `disconnect` future
        // still has its unused forwards and connection cleaned up by the lock holder.
        let endpoint = {
            let mut state = self.lock_state();
            let Some(record) = state.sessions.remove(&name) else {
                return Err(SshError::NotFound(format!(
                    "no open SSH session named `{name}`"
                )));
            };
            let route = TransportRoute {
                endpoint: &record.endpoint,
                auth: &record.auth,
                proxy_jump: &record.proxy_jump,
            };
            state.queue_cleanup(route, &record.forwards, true);
            record.endpoint
        };

        let host_guard = self.lock_host(&endpoint).await;
        self.drain_pending_cleanup(&host_guard, &endpoint).await?;
        drop(host_guard);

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

    pub(super) fn handle_list(&self) -> Result<ToolOutput, SshError> {
        let mut sessions: Vec<SshSessionInfo> = {
            let state = self.lock_state();
            state
                .sessions
                .values()
                .map(ActiveSessionRecord::to_public_info)
                .collect()
        };

        if let Some(hosts_cfg) = self.load_ssh_hosts_config()? {
            for entry in hosts_cfg.hosts.values() {
                if sessions.iter().any(|session| session.name == entry.alias) {
                    continue;
                }
                let resolved = entry.to_resolved_host()?;
                let auth = resolved
                    .identity_key_handle
                    .map_or(AuthMethod::Agent, AuthMethod::KeyHandle);
                sessions.push(SshSessionInfo {
                    name: resolved.alias,
                    address: resolved.endpoint.format_address(),
                    auth: auth.public_kind().to_owned(),
                    host_info: None,
                    ad_hoc: false,
                    forwards: Vec::new(),
                    host_key_fingerprint: resolved.host_key_fingerprint,
                });
            }
        }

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
                let auth = self.config_auth(resolved.identity_key_handle);
                sessions.push(SshSessionInfo {
                    name: alias,
                    address: ep.format_address(),
                    auth: auth.public_kind().to_owned(),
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

        Ok(ToolOutput {
            content_blocks: vec![ContentBlock::Text { text }],
            details_json: serde_json::json!({
                "op": "list",
                "sessions": sessions,
            }),
            is_error: false,
            artifacts: Vec::new(),
        })
    }
}
