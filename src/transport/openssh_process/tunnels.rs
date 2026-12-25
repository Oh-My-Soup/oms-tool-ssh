//! Port-forward tunnel lifecycle (`-L`, `-R`, `-D`) over `ControlMaster` (`-O forward` /
//! `-O cancel`) or supervised dedicated OpenSSH tunnel processes (`-N -oExitOnForwardFailure=yes`)
//! with strict [`PortForwardPolicy`] enforcement.

use std::{path::Path, time::Duration};

use oms_confinement::StdioConfig;
use oms_sdk::CancelSignal;

use super::{
    ConfinedOpenSshTransport,
    child::{ActiveTunnel, MAX_TUNNEL_DIAGNOSTIC_BYTES, TunnelKind, TunnelOutputDrains},
    host_id,
};
use crate::{
    auth::AuthMethod,
    control_master::ControlCommand,
    credential_broker::EphemeralCredentialGuard,
    endpoint::SshEndpoint,
    error::SshError,
    security::{PortForwardPolicy, SshPortForward, enforce_port_forward_policy},
    transport::openssh_command::{ControlMasterArgMode, OpenSshCommandOptions},
};

impl ConfinedOpenSshTransport {
    pub(super) async fn start_forward_internal(
        &self,
        endpoint: &SshEndpoint,
        explicit_auth: Option<&AuthMethod>,
        forward: &SshPortForward,
        policy: PortForwardPolicy,
    ) -> Result<(), SshError> {
        enforce_port_forward_policy(forward, policy, false, &[])?;

        let id = host_id(endpoint);
        let auth = match explicit_auth {
            Some(auth) => auth.clone(),
            None => self.resolve_endpoint_auth(endpoint)?,
        };

        // Idempotent reuse ONLY if an active tunnel is already running for this exact
        // (username, auth, forward) so sibling users/credentials never hijack each other's tunnels.
        {
            let mut tunnels = self.lock_tunnels();
            if let Some(list) = tunnels.get_mut(&id) {
                let mut existing_alive = false;
                list.retain_mut(|tunnel| {
                    if tunnel.forward != *forward
                        || tunnel.endpoint.username != endpoint.username
                        || tunnel.auth != auth
                    {
                        return true;
                    }
                    match &mut tunnel.kind {
                        TunnelKind::ControlMasterManaged { .. } => {
                            existing_alive = true;
                            true
                        }
                        TunnelKind::DedicatedProcess { child, .. } => {
                            if matches!(child.try_wait(), Ok(None)) {
                                existing_alive = true;
                                true
                            } else {
                                false
                            }
                        }
                    }
                });
                if existing_alive {
                    return Ok(());
                }
            }
        }

        // Mode A: Multiplexed ControlMaster `-O forward`.
        if let Some(manager) = &self.control_master {
            if manager.is_enabled() {
                if let Some(master) = manager.master_for(endpoint, &auth) {
                    let forwards = [forward.clone()];
                    let options = OpenSshCommandOptions {
                        forwards: &forwards,
                        control_master: ControlMasterArgMode::ControlOp {
                            command: ControlCommand::Forward,
                            socket_path: &master.socket_path,
                        },
                        clear_all_forwardings: Some(false),
                        ..OpenSshCommandOptions::default()
                    };
                    let built = self.builder.build_with_options(endpoint, &auth, &options)?;
                    let extra =
                        self.build_extra_access(None, None, Some(manager.socket_dir()), false);
                    let outcome = self
                        .spawn_and_capture(
                            &built,
                            &[],
                            Duration::from_secs(15),
                            MAX_TUNNEL_DIAGNOSTIC_BYTES,
                            &mut CancelSignal::never(),
                            &extra,
                        )
                        .await?;
                    if outcome.exit_code != Some(0) {
                        let stderr_trimmed = outcome.stderr.trim();
                        let detail = if stderr_trimmed.is_empty() {
                            String::new()
                        } else {
                            format!(": {stderr_trimmed}")
                        };
                        return Err(SshError::Transport(format!(
                            "cannot open port forwards: ControlMaster `-O forward {} {}` failed (exit {:?}){detail}",
                            forward.flag, forward.spec, outcome.exit_code
                        )));
                    }
                    manager.record_forward(endpoint, &auth, forward);
                    self.lock_tunnels()
                        .entry(id)
                        .or_default()
                        .push(ActiveTunnel {
                            endpoint: endpoint.clone(),
                            auth,
                            forward: forward.clone(),
                            kind: TunnelKind::ControlMasterManaged {
                                socket_path: master.socket_path,
                            },
                        });
                    return Ok(());
                }
            }
        }

        // Mode B: Dedicated supervised tunnel process (`-N -oExitOnForwardFailure=yes`).
        let cred_guard = self.materialize_auth(endpoint, &auth).await?;
        let askpass_cfg = cred_guard
            .as_ref()
            .and_then(EphemeralCredentialGuard::askpass_config);
        let proxy_jump = self.proxy_jump_for(endpoint);
        let forwards = [forward.clone()];
        let options = OpenSshCommandOptions {
            forwards: &forwards,
            identity_file_from_broker: cred_guard
                .as_ref()
                .and_then(EphemeralCredentialGuard::identity_file_path),
            askpass: askpass_cfg.as_ref(),
            control_master: ControlMasterArgMode::Disabled,
            proxy_jump: &proxy_jump,
            clear_all_forwardings: Some(false),
            exit_on_forward_failure: true,
            no_stdin: true,
            no_remote_command: true,
            ..OpenSshCommandOptions::default()
        };
        let built = self.builder.build_with_options(endpoint, &auth, &options)?;
        let extra = self.build_extra_access(
            cred_guard.as_ref(),
            askpass_cfg.as_ref().map(|cfg| cfg.program.as_path()),
            None,
            !proxy_jump.is_empty(),
        );
        let mut child = self.spawn_child(&built, StdioConfig::NullStdinPipedOutputs, &extra)?;
        // Drain stdout/stderr continuously starting BEFORE the readiness probe so the tunnel
        // process can never block on a full kernel pipe buffer during startup or long-lived runs.
        let mut output_drains = TunnelOutputDrains::spawn(&mut child);

        let early_exit = tokio::select! {
            wait_res = child.wait() => Some(wait_res),
            () = tokio::time::sleep(self.forward_startup_probe) => None,
        };

        if let Some(wait_res) = early_exit {
            child.kill_tree().await;
            let stderr_text = output_drains.collect_stderr_on_exit().await;
            drop(output_drains);
            drop(child);
            drop(cred_guard);
            let exit_desc = match wait_res {
                Ok(status) => format!("exit {:?}", status.code()),
                Err(error) => format!("wait error: {error}"),
            };
            let detail = if stderr_text.is_empty() {
                String::new()
            } else {
                format!(": {stderr_text}")
            };
            return Err(SshError::Transport(format!(
                "cannot open port forwards: tunnel process for `{} {}` exited prematurely ({exit_desc}){detail}",
                forward.flag, forward.spec
            )));
        }

        self.lock_tunnels()
            .entry(id)
            .or_default()
            .push(ActiveTunnel {
                endpoint: endpoint.clone(),
                auth,
                forward: forward.clone(),
                kind: TunnelKind::DedicatedProcess {
                    child: Box::new(child),
                    credential_guard: cred_guard,
                    output_drains,
                },
            });
        Ok(())
    }

    /// Stop one tracked tunnel, returning `Err` if a `ControlMaster` `-O cancel` command fails so
    /// callers never observe false `Ok(())` when a forward remains active on the master.
    pub(super) async fn stop_tunnel(&self, tunnel: &mut ActiveTunnel) -> Result<(), SshError> {
        match &mut tunnel.kind {
            TunnelKind::DedicatedProcess {
                child,
                credential_guard,
                output_drains,
            } => {
                child.kill_tree().await;
                output_drains.abort();
                drop(credential_guard.take());
                Ok(())
            }
            TunnelKind::ControlMasterManaged { socket_path } => {
                let forwards = [tunnel.forward.clone()];
                let options = OpenSshCommandOptions {
                    forwards: &forwards,
                    control_master: ControlMasterArgMode::ControlOp {
                        command: ControlCommand::Cancel,
                        socket_path,
                    },
                    clear_all_forwardings: Some(false),
                    ..OpenSshCommandOptions::default()
                };
                let built =
                    self.builder
                        .build_with_options(&tunnel.endpoint, &tunnel.auth, &options)?;
                let extra = self.build_extra_access(
                    None,
                    None,
                    self.control_master
                        .as_ref()
                        .map(|manager| manager.socket_dir()),
                    false,
                );
                let outcome = self
                    .spawn_and_capture(
                        &built,
                        &[],
                        Duration::from_secs(10),
                        MAX_TUNNEL_DIAGNOSTIC_BYTES,
                        &mut CancelSignal::never(),
                        &extra,
                    )
                    .await?;
                if outcome.exit_code != Some(0) {
                    let stderr_trimmed = outcome.stderr.trim();
                    let detail = if stderr_trimmed.is_empty() {
                        String::new()
                    } else {
                        format!(": {stderr_trimmed}")
                    };
                    return Err(SshError::Transport(format!(
                        "ControlMaster `-O cancel {} {}` failed (exit {:?}){detail}",
                        tunnel.forward.flag, tunnel.forward.spec, outcome.exit_code
                    )));
                }
                if let Some(manager) = &self.control_master {
                    manager.remove_forward(&tunnel.endpoint, &tunnel.auth, &tunnel.forward);
                }
                Ok(())
            }
        }
    }

    /// Send `-O exit` to a `ControlMaster` socket. Treats an already-dead control socket as clean
    /// teardown while propagating real spawn or exit failures.
    pub(super) async fn exit_control_master(
        &self,
        endpoint: &SshEndpoint,
        socket_path: &Path,
        socket_dir: &Path,
        timeout: Duration,
    ) -> Result<(), SshError> {
        let options = OpenSshCommandOptions {
            control_master: ControlMasterArgMode::ControlOp {
                command: ControlCommand::Exit,
                socket_path,
            },
            ..OpenSshCommandOptions::default()
        };
        let built = self
            .builder
            .build_with_options(endpoint, &AuthMethod::Agent, &options)?;
        let extra = self.build_extra_access(None, None, Some(socket_dir), false);
        let outcome = self
            .spawn_and_capture(
                &built,
                &[],
                timeout,
                MAX_TUNNEL_DIAGNOSTIC_BYTES,
                &mut CancelSignal::never(),
                &extra,
            )
            .await?;
        if outcome.exit_code == Some(0) {
            return Ok(());
        }
        let stderr_lower = outcome.stderr.to_ascii_lowercase();
        if stderr_lower.contains("no such file or directory")
            || stderr_lower.contains("connection refused")
            || stderr_lower.contains("not running")
        {
            return Ok(());
        }
        let stderr_trimmed = outcome.stderr.trim();
        let detail = if stderr_trimmed.is_empty() {
            String::new()
        } else {
            format!(": {stderr_trimmed}")
        };
        Err(SshError::Transport(format!(
            "ControlMaster `-O exit` failed for `{}` (exit {:?}){detail}",
            endpoint.format_address(),
            outcome.exit_code
        )))
    }
}
