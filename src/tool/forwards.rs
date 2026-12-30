//! Handles SSH port-forward lifecycle operations (`forward`, `unforward`).

use oms_contracts::{ContentBlock, ToolInvocation, ToolOutput};

use super::{
    SshTool,
    input::{SshToolInput, collect_requested_forwards},
    lifecycle::{HostLockGuard, PendingCleanupGuard, SessionInstanceId, TransportRoute},
};
use crate::{
    error::SshError,
    security::{SshPortForward, enforce_port_forward_policy, validate_session_name},
    session_info::{SshSessionInfo, describe_session},
};

enum UnforwardStep {
    AlreadyRemoved,
    DetachedShared,
    StopOnTransport,
}

impl SshTool {
    pub(super) async fn handle_forward(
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
        let requested = self.requested_forwards(input)?;
        if requested.is_empty() {
            return Err(SshError::InvalidArgument(
                "forward requires `forward` (e.g. `8080:127.0.0.1:80` or `D:1080`) or `local_port`/`remote_port`"
                    .to_owned(),
            ));
        }

        let (instance_id, endpoint, auth, proxy_jump) =
            self.open_session_instance_with_proxy_jump(&target_name)?;
        let host_key_policy = self.open_session_host_key_policy(&target_name)?;

        self.enforce_endpoint_capabilities(&endpoint, &auth, &invocation.granted_capabilities)?;
        for jump_hop in &proxy_jump {
            self.enforce_endpoint_capabilities(
                jump_hop,
                &crate::auth::AuthMethod::Agent,
                &invocation.granted_capabilities,
            )?;
        }
        for fwd in &requested {
            enforce_port_forward_policy(
                fwd,
                self.config.forward_policy,
                self.config.enforce_network_capabilities,
                &invocation.granted_capabilities,
            )?;
        }

        // Re-verify host-key pinning fail-closed before opening new tunnels.
        let _ = self
            .verify_endpoint_host_key(&endpoint, &proxy_jump, host_key_policy.as_ref())
            .await?;

        let route = TransportRoute {
            endpoint: &endpoint,
            auth: &auth,
            proxy_jump: &proxy_jump,
        };
        let host_guard = self.lock_host(&endpoint).await;
        self.drain_pending_cleanup_best_effort(&host_guard, &endpoint)
            .await;
        let result = self
            .forward_with_host_lock(&host_guard, &target_name, instance_id, route, &requested)
            .await;
        self.drain_pending_cleanup_best_effort(&host_guard, &endpoint)
            .await;
        drop(host_guard);
        let public_info = result?;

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

    async fn forward_with_host_lock(
        &self,
        host_guard: &HostLockGuard,
        target_name: &str,
        instance_id: SessionInstanceId,
        route: TransportRoute<'_>,
        requested: &[SshPortForward],
    ) -> Result<SshSessionInfo, SshError> {
        let active_forwards = {
            let state = self.lock_state();
            let rec = state
                .sessions
                .get(target_name)
                .filter(|session| session.instance_id == instance_id)
                .ok_or_else(|| {
                    SshError::NotFound(format!("SSH session `{target_name}` closed concurrently"))
                })?;
            rec.forwards.clone()
        };

        // On error or cancellation, leaving `cleanup` armed queues started forwards for
        // `handle_forward`'s post-op drain so rollback is cancellation-safe.
        let mut cleanup = PendingCleanupGuard::new(&self.state, route, false);
        self.start_forwards_locked(host_guard, route, &active_forwards, requested, &mut cleanup)
            .await?;

        let updated = self
            .lock_state()
            .sessions
            .get_mut(target_name)
            .filter(|session| session.instance_id == instance_id)
            .map(|session| {
                session.add_forwards(cleanup.started_forwards());
                session.to_public_info()
            });

        let public_info = updated.ok_or_else(|| {
            SshError::NotFound(format!("SSH session `{target_name}` closed concurrently"))
        })?;

        cleanup.defuse();
        Ok(public_info)
    }

    pub(super) async fn handle_unforward(
        &self,
        input: &SshToolInput,
    ) -> Result<ToolOutput, SshError> {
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

        let (instance_id, endpoint, auth, proxy_jump) = {
            let state = self.lock_state();
            let rec = state.sessions.get(&target_name).ok_or_else(|| {
                SshError::NotFound(format!("unknown SSH session `{target_name}`"))
            })?;
            (
                rec.instance_id,
                rec.endpoint.clone(),
                rec.auth.clone(),
                rec.proxy_jump.clone(),
            )
        };

        let route = TransportRoute {
            endpoint: &endpoint,
            auth: &auth,
            proxy_jump: &proxy_jump,
        };
        let host_guard = self.lock_host(&endpoint).await;
        self.drain_pending_cleanup_best_effort(&host_guard, &endpoint)
            .await;
        let result = self
            .unforward_with_host_lock(&host_guard, &target_name, instance_id, route, &requested)
            .await;
        self.drain_pending_cleanup_best_effort(&host_guard, &endpoint)
            .await;
        drop(host_guard);
        let (removed_count, public_info) = result?;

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

    /// Take `forward` off the session at once if a sibling session on the same route still uses it.
    /// Without a sibling the session keeps it listed until the transport has stopped it.
    fn detach_shared_forward(
        &self,
        target_name: &str,
        instance_id: SessionInstanceId,
        route: TransportRoute<'_>,
        forward: &SshPortForward,
    ) -> Result<UnforwardStep, SshError> {
        let mut state = self.lock_state();
        let Some(rec) = state
            .sessions
            .get(target_name)
            .filter(|rec| rec.instance_id == instance_id)
        else {
            return Err(SshError::NotFound(format!(
                "SSH session `{target_name}` closed concurrently"
            )));
        };
        if !rec.forwards.contains(forward) {
            return Ok(UnforwardStep::AlreadyRemoved);
        }

        let is_shared = state.sessions.iter().any(|(name, session)| {
            name != target_name
                && self.session_shares_forward_route(session, route)
                && session.forwards.contains(forward)
        });
        if !is_shared {
            return Ok(UnforwardStep::StopOnTransport);
        }

        if let Some(rec) = state.sessions.get_mut(target_name) {
            rec.forwards.retain(|active| active != forward);
        }
        Ok(UnforwardStep::DetachedShared)
    }

    async fn unforward_with_host_lock(
        &self,
        _host_guard: &HostLockGuard,
        target_name: &str,
        instance_id: SessionInstanceId,
        route: TransportRoute<'_>,
        requested: &[SshPortForward],
    ) -> Result<(usize, SshSessionInfo), SshError> {
        let to_stop = {
            let state = self.lock_state();
            let rec = state
                .sessions
                .get(target_name)
                .filter(|rec| rec.instance_id == instance_id)
                .ok_or_else(|| {
                    SshError::NotFound(format!("SSH session `{target_name}` closed concurrently"))
                })?;
            if requested.is_empty() {
                rec.forwards.clone()
            } else {
                rec.forwards
                    .iter()
                    .filter(|forward| requested.contains(forward))
                    .cloned()
                    .collect()
            }
        };

        let mut removed_count: usize = 0;
        for fwd in &to_stop {
            match self.detach_shared_forward(target_name, instance_id, route, fwd)? {
                UnforwardStep::AlreadyRemoved => {}
                UnforwardStep::DetachedShared => {
                    removed_count = removed_count.saturating_add(1);
                }
                UnforwardStep::StopOnTransport => {
                    self.config
                        .transport
                        .stop_forward_with_auth_and_proxy_jump(
                            route.endpoint,
                            route.auth,
                            route.proxy_jump,
                            fwd,
                        )
                        .await?;
                    let mut state = self.lock_state();
                    let Some(rec) = state
                        .sessions
                        .get_mut(target_name)
                        .filter(|rec| rec.instance_id == instance_id)
                    else {
                        return Err(SshError::NotFound(format!(
                            "SSH session `{target_name}` closed concurrently"
                        )));
                    };
                    let before = rec.forwards.len();
                    rec.forwards.retain(|active| active != fwd);
                    if rec.forwards.len() < before {
                        removed_count = removed_count.saturating_add(1);
                    }
                }
            }
        }

        let public_info = {
            let state = self.lock_state();
            let rec = state
                .sessions
                .get(target_name)
                .filter(|rec| rec.instance_id == instance_id)
                .ok_or_else(|| {
                    SshError::NotFound(format!("SSH session `{target_name}` closed concurrently"))
                })?;
            rec.to_public_info()
        };

        Ok((removed_count, public_info))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use oms_contracts::{
        BranchId, CapabilitySpec, LogicalCallId, NetworkProtocol, RedirectPolicy, SessionId,
        ToolInvocation, TurnId,
    };
    use oms_sdk::{
        CancelSignal, DenyAllHostCapProxy, ProgressReporter, Tool, ToolExecutionContext,
    };

    use super::*;
    use crate::{
        KnownHostsStore, MockSshTransport, PresentedHostKey, SSH_TOOL_ID, SshHostInfo,
        SshToolConfig, parse_port_forward_str, security::SshForwardType,
    };

    async fn run_ssh(tool: &SshTool, args: serde_json::Value) {
        let caps = vec![CapabilitySpec::NetworkConnect {
            origin: "tcp://a.example:22".to_owned(),
            protocol: NetworkProtocol::Tcp,
            redirect_policy: RedirectPolicy::DenyAll,
        }];
        tool.execute(
            ToolInvocation {
                logical_call_id: LogicalCallId::new(1),
                tool_id: SSH_TOOL_ID.to_owned(),
                arguments_json: args,
                session_id: SessionId::initial(),
                branch_id: BranchId::initial(),
                turn_id: TurnId::initial(),
                binding: None,
                granted_capabilities: caps,
            },
            ToolExecutionContext {
                host_caps: Arc::new(DenyAllHostCapProxy::new("unused in unit test")),
                progress: ProgressReporter::noop(LogicalCallId::new(1)),
                cancel: CancelSignal::never(),
                earlier_settled: oms_sdk::EarlierSettled::default(),
            },
        )
        .await
        .expect("ssh op");
    }

    #[tokio::test]
    async fn unforward_with_host_lock_rejects_reconnected_session_instance_on_same_endpoint() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let key = PresentedHostKey::ed25519_from_raw_32([0x71; 32]);
        let mut known_hosts = KnownHostsStore::new();
        known_hosts.pin_host_key("a.example", 22, &key);
        let mock = MockSshTransport::new();
        mock.register_host("a.example", 22, key, SshHostInfo::linux_bash());
        let tool = SshTool::new(
            SshToolConfig::new(tmp.path())
                .with_known_hosts(known_hosts)
                .with_transport(Arc::new(mock.clone())),
        );

        run_ssh(
            &tool,
            serde_json::json!({
                "op": "connect",
                "host": "a.example",
                "name": "box",
                "forward": "D:1084"
            }),
        )
        .await;
        let (stale_instance_id, endpoint, stale_auth) =
            tool.open_session_instance("box").expect("initial session");

        // Disconnect and reconnect the same session name to the exact same endpoint.
        run_ssh(
            &tool,
            serde_json::json!({ "op": "disconnect", "name": "box" }),
        )
        .await;
        run_ssh(
            &tool,
            serde_json::json!({
                "op": "connect",
                "host": "a.example",
                "name": "box",
                "forward": "D:1084"
            }),
        )
        .await;
        let (fresh_instance_id, _, _) = tool.open_session_instance("box").expect("fresh session");
        assert_ne!(stale_instance_id, fresh_instance_id);

        let fwd = parse_port_forward_str("D:1084", SshForwardType::Local).expect("forward");
        let host_guard = tool.lock_host(&endpoint).await;
        let stale_route = TransportRoute {
            endpoint: &endpoint,
            auth: &stale_auth,
            proxy_jump: &[],
        };
        let err = tool
            .unforward_with_host_lock(&host_guard, "box", stale_instance_id, stale_route, &[fwd])
            .await
            .expect_err("stale instance ID must not mutate fresh session on same endpoint");
        drop(host_guard);

        assert!(matches!(err, SshError::NotFound(_)), "got {err:?}");
        let active_ports: Vec<u16> = mock
            .active_forwards("a.example", 22)
            .into_iter()
            .map(|active| active.listen_port)
            .collect();
        assert_eq!(active_ports, [1084]);
        let listed_ports: Vec<u16> = tool
            .lock_state()
            .sessions
            .get("box")
            .expect("fresh session still open")
            .forwards
            .iter()
            .map(|active| active.listen_port)
            .collect();
        assert_eq!(listed_ports, [1084]);
    }
}
