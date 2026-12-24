//! Handles SSH session lifecycle operations (`connect`, `disconnect`, `list`).

use std::collections::btree_map::Entry;

use oms_contracts::{ContentBlock, ToolInvocation, ToolOutput};

use super::{
    CallTarget, SshTool,
    input::SshToolInput,
    lifecycle::{ActiveSessionRecord, HostLockGuard, PendingCleanupGuard, host_key},
};
use crate::{
    endpoint::{DEFAULT_SSH_PORT, SshEndpoint},
    error::SshError,
    security::{enforce_port_forward_policy, validate_session_name},
    session_info::{SshSessionInfo, describe_session},
};

impl SshTool {
    pub(super) async fn handle_connect(
        &self,
        input: &SshToolInput,
        invocation: &ToolInvocation,
    ) -> Result<ToolOutput, SshError> {
        let target = self.resolve_connect(input)?;

        // Fail fast before acquiring the host lock if the session name is already bound elsewhere.
        {
            let state = self.lock_state();
            if let Some(existing) = state.sessions.get(&target.session_name) {
                if existing.endpoint.format_address() != target.endpoint.format_address() {
                    return Err(SshError::InvalidArgument(format!(
                        "session `{}` is already open to `{}`; disconnect it first or pick another name",
                        target.session_name,
                        existing.endpoint.format_address()
                    )));
                }
            }
        }

        // 1. Validate NetworkConnect (+ optional SecretUse) capabilities against resolved (host, port).
        self.enforce_endpoint_capabilities(
            &target.endpoint,
            &target.auth,
            &invocation.granted_capabilities,
        )?;

        // 2. Validate all requested + config port forwards BEFORE network connect.
        for fwd in &target.forwards {
            enforce_port_forward_policy(
                fwd,
                self.config.forward_policy,
                self.config.enforce_network_capabilities,
                &invocation.granted_capabilities,
            )?;
        }

        let compat = input.compat.unwrap_or(true);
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
        } = target;

        // Re-check session-name conflict under the host lock before contacting the remote host.
        {
            let state = self.lock_state();
            if let Some(existing) = state.sessions.get(&session_name) {
                if existing.endpoint.format_address() != endpoint.format_address() {
                    return Err(SshError::InvalidArgument(format!(
                        "session `{session_name}` is already open to `{}`; disconnect it first or pick another name",
                        existing.endpoint.format_address()
                    )));
                }
            }
        }

        // 3. Mandatory `known_hosts` SHA-256 fingerprint verification (MITM fail-closed!).
        let verified_fingerprint = self.verify_endpoint_host_key(&endpoint).await?;

        // 4. Open connection & probe remote OS/shell (`linux/bash`, `windows/bash (compat)`, etc.).
        let key = host_key(&endpoint);
        let was_connected = {
            let mut state = self.lock_state();
            let already = state.connected_hosts.contains(&key);
            state.connected_hosts.insert(key.clone());
            already
        };
        let mut cleanup = PendingCleanupGuard::new(&self.state, &endpoint, true);

        let host_info = match self
            .config
            .transport
            .open_connection(&endpoint, &auth, compat)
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
                .filter(|existing| existing.endpoint.format_address() == endpoint.format_address())
                .map_or_default(|existing| existing.forwards.clone())
        };

        // 5. Establish initial port forwards.
        if let Err(error) = self
            .start_forwards_locked(
                host_guard,
                &endpoint,
                &active_forwards,
                &initial_forwards,
                &mut cleanup,
            )
            .await
        {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort cleanup; the error of the forward is the one to report"
            )]
            let _ = self
                .close_unused_connection_locked(host_guard, &endpoint)
                .await;
            cleanup.defuse();
            return Err(error);
        }

        let commit_result = {
            let mut state = self.lock_state();
            match state.sessions.get(&session_name) {
                Some(existing)
                    if existing.endpoint.format_address() != endpoint.format_address() =>
                {
                    Err(SshError::InvalidArgument(format!(
                        "session `{session_name}` is already open to `{}`; disconnect it first or pick another name",
                        existing.endpoint.format_address()
                    )))
                }
                _ => state.next_instance_id().map(|instance_id| {
                    let mut record = ActiveSessionRecord {
                        instance_id,
                        name: session_name.clone(),
                        endpoint: endpoint.clone(),
                        auth,
                        host_info: Some(host_info),
                        forwards: Vec::new(),
                        verified_fingerprint,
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
                }),
            }
        };

        match commit_result {
            Ok(public_info) => {
                cleanup.defuse();
                Ok(public_info)
            }
            Err(error) => {
                self.stop_unused_forwards_locked(host_guard, &endpoint, cleanup.started_forwards())
                    .await;
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort cleanup; the session conflict or overflow is the error to report"
                )]
                let _ = self
                    .close_unused_connection_locked(host_guard, &endpoint)
                    .await;
                cleanup.defuse();
                Err(error)
            }
        }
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
            state.queue_cleanup(&record.endpoint, &record.forwards, true);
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

    pub(super) fn handle_list(&self) -> ToolOutput {
        let mut sessions: Vec<SshSessionInfo> = {
            let state = self.lock_state();
            state
                .sessions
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
}
