//! [`SshTransport`] trait implementation for [`ConfinedOpenSshTransport`], including pre-spawn
//! `ControlMaster` capacity reservation, user/credential isolation, per-call `ProxyJump` routing,
//! and fail-closed tunnel/master teardown.

use std::{sync::Arc, time::Duration};

use async_trait::async_trait;
use oms_sdk::CancelSignal;

use super::{ConfinedOpenSshTransport, ScannedKeys, endpoint_key, host_id};
use crate::{
    auth::AuthMethod,
    control_master::ControlMasterManager,
    credential_broker::EphemeralCredentialGuard,
    endpoint::SshEndpoint,
    error::SshError,
    host_info::SshHostInfo,
    known_hosts::PresentedHostKey,
    security::{PortForwardPolicy, SshPortForward},
    transport::{
        openssh_command::{ControlMasterArgMode, OpenSshCommandOptions},
        ssh_transport::{SshExecOutcome, SshTransport},
    },
};

/// RAII rollback guard for a freshly reserved `ControlMaster` slot in `open_connection`.
struct ControlMasterReservationGuard {
    manager: Arc<ControlMasterManager>,
    endpoint: SshEndpoint,
    auth: AuthMethod,
    proxy_jump: Vec<SshEndpoint>,
    newly_inserted: bool,
    armed: bool,
}

impl ControlMasterReservationGuard {
    fn defuse(&mut self) {
        self.armed = false;
    }
}

impl Drop for ControlMasterReservationGuard {
    fn drop(&mut self) {
        if self.armed && self.newly_inserted {
            drop(self.manager.remove_master_with_proxy_jump(
                &self.endpoint,
                &self.auth,
                &self.proxy_jump,
            ));
        }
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

    async fn fetch_host_keys_with_proxy_jump(
        &self,
        endpoint: &SshEndpoint,
        proxy_jump: &[SshEndpoint],
    ) -> Result<Option<Vec<PresentedHostKey>>, SshError> {
        if proxy_jump.is_empty() {
            return self.fetch_host_keys(endpoint).await.map(Some);
        }
        // `ssh-keyscan` cannot use a jump host, and the server may be reachable only through it.
        // `ssh` runs with `StrictHostKeyChecking=yes` and refuses a key that is not pinned.
        let registered = self.lock_host_keys().get(&host_id(endpoint)).cloned();
        Ok(registered.map(|key| vec![key]))
    }

    fn resolves_secret_handles(&self) -> bool {
        self.credential_broker.is_some()
    }

    fn set_proxy_jump(&self, endpoint: &SshEndpoint, hops: &[SshEndpoint]) {
        let key = endpoint_key(endpoint);
        if hops.is_empty() {
            drop(self.lock_endpoint_proxy_jumps().remove(&key));
        } else {
            self.lock_endpoint_proxy_jumps().insert(key, hops.to_vec());
        }
    }

    async fn open_connection(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        compat: bool,
    ) -> Result<SshHostInfo, SshError> {
        self.open_connection_internal(endpoint, auth, None, compat)
            .await
    }

    async fn open_connection_with_proxy_jump(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        proxy_jump: &[SshEndpoint],
        compat: bool,
    ) -> Result<SshHostInfo, SshError> {
        self.open_connection_internal(endpoint, auth, Some(proxy_jump), compat)
            .await
    }

    async fn start_forward(
        &self,
        endpoint: &SshEndpoint,
        forward: &SshPortForward,
    ) -> Result<(), SshError> {
        self.start_forward_internal(endpoint, None, None, forward, self.forward_policy)
            .await
    }

    async fn start_forward_with_policy(
        &self,
        endpoint: &SshEndpoint,
        forward: &SshPortForward,
        policy: PortForwardPolicy,
    ) -> Result<(), SshError> {
        self.start_forward_internal(endpoint, None, None, forward, policy)
            .await
    }

    async fn start_forward_with_auth(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        forward: &SshPortForward,
        policy: PortForwardPolicy,
    ) -> Result<(), SshError> {
        self.start_forward_internal(endpoint, Some(auth), None, forward, policy)
            .await
    }

    async fn start_forward_with_auth_and_proxy_jump(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        proxy_jump: &[SshEndpoint],
        forward: &SshPortForward,
        policy: PortForwardPolicy,
    ) -> Result<(), SshError> {
        self.start_forward_internal(endpoint, Some(auth), Some(proxy_jump), forward, policy)
            .await
    }

    async fn stop_forward(
        &self,
        endpoint: &SshEndpoint,
        forward: &SshPortForward,
    ) -> Result<(), SshError> {
        self.stop_forward_internal(endpoint, None, None, forward)
            .await
    }

    async fn stop_forward_with_auth(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        forward: &SshPortForward,
    ) -> Result<(), SshError> {
        self.stop_forward_internal(endpoint, Some(auth), None, forward)
            .await
    }

    async fn stop_forward_with_auth_and_proxy_jump(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        proxy_jump: &[SshEndpoint],
        forward: &SshPortForward,
    ) -> Result<(), SshError> {
        self.stop_forward_internal(endpoint, Some(auth), Some(proxy_jump), forward)
            .await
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
        self.exec_command_with_stdin_and_proxy_jump(
            endpoint,
            auth,
            command,
            &[],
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
        self.exec_command_with_stdin_and_proxy_jump(
            endpoint,
            auth,
            command,
            stdin,
            &[],
            timeout,
            max_output_bytes,
            cancel,
        )
        .await
    }

    async fn exec_command_with_stdin_and_proxy_jump(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        command: &str,
        stdin: &[u8],
        proxy_jump: &[SshEndpoint],
        timeout: Duration,
        max_output_bytes: usize,
        cancel: &mut CancelSignal,
    ) -> Result<SshExecOutcome, SshError> {
        self.reject_control_master_if_os_confined()?;
        let cred_guard = self.materialize_auth(endpoint, auth).await?;
        let askpass_cfg = cred_guard
            .as_ref()
            .and_then(EphemeralCredentialGuard::askpass_config);
        let fallback_jump;
        let effective_proxy_jump: &[SshEndpoint] = if proxy_jump.is_empty() {
            fallback_jump = self.proxy_jump_for(endpoint);
            &fallback_jump
        } else {
            proxy_jump
        };

        let mux_socket = if let Some(manager) = &self.control_master {
            if manager.is_enabled() {
                manager
                    .master_for_with_proxy_jump(endpoint, auth, effective_proxy_jump)
                    .map(|entry| (entry.socket_path, entry.persist_ttl.as_secs()))
            } else {
                None
            }
        } else {
            None
        };

        let control_master_mode = match &mux_socket {
            Some((socket_path, persist_secs)) => ControlMasterArgMode::Auto {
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
            proxy_jump: effective_proxy_jump,
            remote_command: Some(command),
            no_stdin: stdin.is_empty(),
            ..OpenSshCommandOptions::default()
        };
        let built = self.builder.build_with_options(endpoint, auth, &options)?;
        let extra = self.build_extra_access(
            cred_guard.as_ref(),
            askpass_cfg.as_ref().map(|cfg| cfg.program.as_path()),
            !effective_proxy_jump.is_empty(),
        );
        let outcome = self
            .spawn_and_capture(&built, stdin, timeout, max_output_bytes, cancel, &extra)
            .await;
        drop(cred_guard);
        outcome
    }

    fn isolates_forwards_by_route(&self) -> bool {
        true
    }

    async fn close_session_auth(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
    ) -> Result<(), SshError> {
        self.close_session_auth_internal(endpoint, auth, None).await
    }

    async fn close_session_auth_with_proxy_jump(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        proxy_jump: &[SshEndpoint],
    ) -> Result<(), SshError> {
        self.close_session_auth_internal(endpoint, auth, Some(proxy_jump))
            .await
    }

    async fn close_connection(&self, endpoint: &SshEndpoint) -> Result<(), SshError> {
        let id = host_id(endpoint);
        let tunnels = self.lock_tunnels().remove(&id).unwrap_or_default();
        let mut first_error: Option<SshError> = None;
        for mut tunnel in tunnels {
            if let Err(err) = self.stop_tunnel(&mut tunnel).await {
                if first_error.is_none() {
                    first_error = Some(err);
                }
            }
        }

        if let Some(manager) = &self.control_master {
            let entries = manager.masters_for_host(&endpoint.host, endpoint.port);
            for entry in &entries {
                if let Err(err) = self
                    .exit_control_master(
                        &entry.endpoint,
                        &entry.socket_path,
                        Duration::from_secs(5),
                    )
                    .await
                {
                    if first_error.is_none() {
                        first_error = Some(err);
                    }
                }
            }
            drop(manager.remove_masters_for_host(&endpoint.host, endpoint.port));
        }

        self.lock_endpoint_auth()
            .retain(|(host, port, _), _| !(*host == id.0 && *port == id.1));
        self.lock_endpoint_proxy_jumps()
            .retain(|(host, port, _), _| !(*host == id.0 && *port == id.1));
        self.lock_scanned_keys().remove(&id);

        match first_error {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

impl ConfinedOpenSshTransport {
    async fn open_connection_internal(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        explicit_proxy_jump: Option<&[SshEndpoint]>,
        _compat: bool,
    ) -> Result<SshHostInfo, SshError> {
        self.reject_control_master_if_os_confined()?;
        let cred_guard = self.materialize_auth(endpoint, auth).await?;
        let askpass_cfg = cred_guard
            .as_ref()
            .and_then(EphemeralCredentialGuard::askpass_config);
        let proxy_jump = match explicit_proxy_jump {
            Some(hops) => hops.to_vec(),
            None => self.proxy_jump_for(endpoint),
        };

        // Reserve ControlMaster capacity BEFORE spawning `ssh -oControlMaster=auto` so reaching
        // `max_masters` fails closed without spawning an untracked background master process or
        // leaking a socket file.
        let mut cm_reservation =
            if let Some(manager) = &self.control_master {
                if manager.is_enabled() {
                    let (entry, newly_inserted) = manager
                        .reserve_or_refresh_master_with_proxy_jump(endpoint, auth, &proxy_jump)?;
                    let guard = ControlMasterReservationGuard {
                        manager: Arc::clone(manager),
                        endpoint: endpoint.clone(),
                        auth: auth.clone(),
                        proxy_jump: proxy_jump.clone(),
                        newly_inserted,
                        armed: true,
                    };
                    Some((entry.socket_path, entry.persist_ttl.as_secs(), guard))
                } else {
                    None
                }
            } else {
                None
            };

        let control_master_mode = match &cm_reservation {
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
            !proxy_jump.is_empty(),
        );
        let mut cancel = CancelSignal::never();
        let outcome_res = self
            .spawn_and_capture(
                &built,
                &[],
                Duration::from_secs(15),
                4096,
                &mut cancel,
                &extra,
            )
            .await;
        drop(cred_guard);

        let outcome = match outcome_res {
            Ok(outcome) if outcome.exit_code == Some(0) => outcome,
            Ok(outcome) => {
                if let Some((socket_path, _, guard)) = &cm_reservation {
                    if guard.newly_inserted && socket_path.exists() {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort cleanup of newly spawned master after failed probe"
                        )]
                        let _ = self
                            .exit_control_master(endpoint, socket_path, Duration::from_secs(2))
                            .await;
                    }
                }
                return Err(SshError::Transport(format!(
                    "ssh probe failed (exit {:?}): {}",
                    outcome.exit_code,
                    outcome.stderr.trim()
                )));
            }
            Err(error) => {
                if let Some((socket_path, _, guard)) = &cm_reservation {
                    if guard.newly_inserted && socket_path.exists() {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort cleanup of newly spawned master after spawn/capture error"
                        )]
                        let _ = self
                            .exit_control_master(endpoint, socket_path, Duration::from_secs(2))
                            .await;
                    }
                }
                return Err(error);
            }
        };

        if let Some((_, _, guard)) = &mut cm_reservation {
            guard.defuse();
        }

        let id = host_id(endpoint);
        if let Some(scan) = self.lock_scanned_keys().get_mut(&id) {
            scan.connected = true;
        }
        {
            let mut auth_map = self.lock_endpoint_auth();
            let entry = auth_map.entry(endpoint_key(endpoint)).or_default();
            if !entry.contains(auth) {
                entry.push(auth.clone());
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

    async fn close_session_auth_internal(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        explicit_proxy_jump: Option<&[SshEndpoint]>,
    ) -> Result<(), SshError> {
        let id = host_id(endpoint);
        let matching_tunnels = {
            let mut tunnels = self.lock_tunnels();
            let mut removed = Vec::new();
            if let Some(list) = tunnels.get_mut(&id) {
                let mut idx = 0;
                while idx < list.len() {
                    let is_match = list.get(idx).is_some_and(|tunnel| {
                        tunnel.endpoint.username == endpoint.username
                            && tunnel.auth == *auth
                            && explicit_proxy_jump.is_none_or(|hops| tunnel.proxy_jump == hops)
                    });
                    if is_match {
                        removed.push(list.remove(idx));
                    } else {
                        idx = idx.saturating_add(1);
                    }
                }
                if list.is_empty() {
                    tunnels.remove(&id);
                }
            }
            removed
        };

        let mut first_error: Option<SshError> = None;
        for mut tunnel in matching_tunnels {
            if let Err(err) = self.stop_tunnel(&mut tunnel).await {
                if first_error.is_none() {
                    first_error = Some(err);
                }
            }
        }

        let mut still_has_other_route_master = false;
        if let Some(manager) = &self.control_master {
            if let Some(hops) = explicit_proxy_jump {
                if let Some(entry) = manager.master_for_with_proxy_jump(endpoint, auth, hops) {
                    if let Err(err) = self
                        .exit_control_master(
                            &entry.endpoint,
                            &entry.socket_path,
                            Duration::from_secs(5),
                        )
                        .await
                    {
                        if first_error.is_none() {
                            first_error = Some(err);
                        }
                    }
                }
                drop(manager.remove_master_with_proxy_jump(endpoint, auth, hops));
                still_has_other_route_master =
                    !manager.masters_for_endpoint_auth(endpoint, auth).is_empty();
            } else {
                let entries = manager.masters_for_endpoint_auth(endpoint, auth);
                for entry in &entries {
                    if let Err(err) = self
                        .exit_control_master(
                            &entry.endpoint,
                            &entry.socket_path,
                            Duration::from_secs(5),
                        )
                        .await
                    {
                        if first_error.is_none() {
                            first_error = Some(err);
                        }
                    }
                }
                drop(manager.remove_masters_for_endpoint_auth(endpoint, auth));
            }
        }

        if !still_has_other_route_master {
            let ep_key = endpoint_key(endpoint);
            let mut auth_map = self.lock_endpoint_auth();
            if let Some(list) = auth_map.get_mut(&ep_key) {
                list.retain(|active| active != auth);
                if list.is_empty() {
                    auth_map.remove(&ep_key);
                }
            }
        }

        match first_error {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    async fn stop_forward_internal(
        &self,
        endpoint: &SshEndpoint,
        explicit_auth: Option<&AuthMethod>,
        explicit_proxy_jump: Option<&[SshEndpoint]>,
        forward: &SshPortForward,
    ) -> Result<(), SshError> {
        let id = host_id(endpoint);
        let removed = {
            let mut tunnels = self.lock_tunnels();
            let mut found = None;
            if let Some(list) = tunnels.get_mut(&id) {
                if let Some(pos) = list.iter().position(|tunnel| {
                    tunnel.forward == *forward
                        && tunnel.endpoint.username == endpoint.username
                        && explicit_auth.is_none_or(|auth| tunnel.auth == *auth)
                        && explicit_proxy_jump.is_none_or(|hops| tunnel.proxy_jump == hops)
                }) {
                    found = Some(list.remove(pos));
                }
                if list.is_empty() {
                    tunnels.remove(&id);
                }
            }
            found
        };

        if let Some(mut tunnel) = removed {
            if let Err(err) = self.stop_tunnel(&mut tunnel).await {
                // Re-insert so the tunnel remains tracked for retry/cleanup when `-O cancel` fails.
                self.lock_tunnels().entry(id).or_default().push(tunnel);
                return Err(err);
            }
        }
        Ok(())
    }
}
