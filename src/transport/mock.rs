//! Deterministic mock transport for offline tests and changed host key simulation.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use async_trait::async_trait;
use oms_sdk::CancelSignal;

use super::ssh_transport::{SshExecOutcome, SshTransport};
use crate::{
    auth::AuthMethod, endpoint::SshEndpoint, error::SshError, host_info::SshHostInfo,
    known_hosts::PresentedHostKey, security::SshPortForward,
};

#[derive(Clone)]
struct MockHostEntry {
    host_key: PresentedHostKey,
    host_info: SshHostInfo,
    canned_commands: BTreeMap<String, SshExecOutcome>,
}

/// Recorded remote command execution audit entry on [`MockSshTransport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedSshExec {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub auth_kind: String,
    pub command: String,
}

#[derive(Default)]
struct MockSshState {
    hosts: BTreeMap<(String, u16), MockHostEntry>,
    connected: BTreeMap<(String, u16), bool>,
    forwards: BTreeMap<(String, u16), Vec<SshPortForward>>,
    exec_log: Vec<RecordedSshExec>,
}

/// Deterministic mock SSH server/transport supporting genuine RFC 8709 Ed25519 host-key
/// presentation, live MITM key-rotation simulation, OS/shell host-info probing (`linux/bash`,
/// `windows/bash (compat)`), port forwarding, and remote command execution.
#[derive(Default, Clone)]
pub struct MockSshTransport {
    state: Arc<Mutex<MockSshState>>,
}

impl MockSshTransport {
    pub fn new() -> Self {
        Self::default()
    }

    #[expect(
        clippy::expect_used,
        reason = "the lock is only poisoned if an earlier holder panicked"
    )]
    fn lock_state(&self) -> MutexGuard<'_, MockSshState> {
        self.state.lock().expect("mutex not poisoned")
    }

    /// Register a simulated SSH server at `(host, port)` presenting `host_key` and `host_info`.
    pub fn register_host(
        &self,
        host: impl Into<String>,
        port: u16,
        host_key: PresentedHostKey,
        host_info: SshHostInfo,
    ) {
        let key = (host.into().to_ascii_lowercase(), port);
        self.lock_state().hosts.insert(
            key,
            MockHostEntry {
                host_key,
                host_info,
                canned_commands: BTreeMap::new(),
            },
        );
    }

    /// Simulate a MITM attacker or unexpected server host-key change on `(host, port)`.
    pub fn rotate_host_key(
        &self,
        host: impl Into<String>,
        port: u16,
        new_host_key: PresentedHostKey,
    ) {
        let key = (host.into().to_ascii_lowercase(), port);
        if let Some(entry) = self.lock_state().hosts.get_mut(&key) {
            entry.host_key = new_host_key;
        }
    }

    /// Configure a canned [`SshExecOutcome`] for an exact `command` on `(host, port)`.
    pub fn set_command_response(
        &self,
        host: impl Into<String>,
        port: u16,
        command: impl Into<String>,
        outcome: SshExecOutcome,
    ) {
        let key = (host.into().to_ascii_lowercase(), port);
        if let Some(entry) = self.lock_state().hosts.get_mut(&key) {
            entry.canned_commands.insert(command.into(), outcome);
        }
    }

    pub fn active_forwards(&self, host: &str, port: u16) -> Vec<SshPortForward> {
        self.lock_state()
            .forwards
            .get(&(host.to_ascii_lowercase(), port))
            .cloned()
            .unwrap_or_default()
    }

    pub fn executed_commands(&self) -> Vec<RecordedSshExec> {
        self.lock_state().exec_log.clone()
    }
}

#[async_trait]
impl SshTransport for MockSshTransport {
    async fn fetch_host_key(&self, endpoint: &SshEndpoint) -> Result<PresentedHostKey, SshError> {
        let guard = self.lock_state();
        let entry = guard
            .hosts
            .get(&(endpoint.host.to_ascii_lowercase(), endpoint.port))
            .ok_or_else(|| {
                SshError::Transport(format!(
                    "mock SSH host `{}:{}` is unreachable",
                    endpoint.host, endpoint.port
                ))
            })?;
        Ok(entry.host_key.clone())
    }

    async fn open_connection(
        &self,
        endpoint: &SshEndpoint,
        _auth: &AuthMethod,
        compat: bool,
    ) -> Result<SshHostInfo, SshError> {
        let mut guard = self.lock_state();
        let key = (endpoint.host.to_ascii_lowercase(), endpoint.port);
        let entry = guard.hosts.get(&key).ok_or_else(|| {
            SshError::Transport(format!(
                "mock SSH host `{}:{}` is unreachable",
                endpoint.host, endpoint.port
            ))
        })?;
        let mut info = entry.host_info.clone();
        if info.os == "windows" && !compat {
            info.compat_enabled = false;
        }
        guard.connected.insert(key, true);
        Ok(info)
    }

    async fn start_forward(
        &self,
        endpoint: &SshEndpoint,
        forward: &SshPortForward,
    ) -> Result<(), SshError> {
        let mut guard = self.lock_state();
        let list = guard
            .forwards
            .entry((endpoint.host.to_ascii_lowercase(), endpoint.port))
            .or_default();
        if !list.contains(forward) {
            list.push(forward.clone());
        }
        Ok(())
    }

    async fn stop_forward(
        &self,
        endpoint: &SshEndpoint,
        forward: &SshPortForward,
    ) -> Result<(), SshError> {
        let mut guard = self.lock_state();
        if let Some(list) = guard
            .forwards
            .get_mut(&(endpoint.host.to_ascii_lowercase(), endpoint.port))
        {
            list.retain(|active| active != forward);
        }
        Ok(())
    }

    async fn exec_command(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        command: &str,
        _timeout: Duration,
        max_output_bytes: usize,
        cancel: &mut CancelSignal,
    ) -> Result<SshExecOutcome, SshError> {
        if cancel.is_cancelled() {
            return Err(SshError::Cancelled(
                "mock SSH exec cancelled before dispatch".into(),
            ));
        }
        let mut guard = self.lock_state();
        let key = (endpoint.host.to_ascii_lowercase(), endpoint.port);
        let entry = guard
            .hosts
            .get(&key)
            .ok_or_else(|| {
                SshError::Transport(format!(
                    "mock SSH host `{}:{}` is unreachable",
                    endpoint.host, endpoint.port
                ))
            })?
            .clone();

        guard.exec_log.push(RecordedSshExec {
            host: endpoint.host.clone(),
            port: endpoint.port,
            username: endpoint.username.clone(),
            auth_kind: auth.public_kind().to_owned(),
            command: command.to_owned(),
        });

        let mut outcome = entry
            .canned_commands
            .get(command)
            .cloned()
            .unwrap_or_else(|| SshExecOutcome {
                exit_code: Some(0),
                stdout: format!("exec-ok:{command}\n"),
                stderr: String::new(),
                timed_out: false,
                truncated: false,
            });

        if outcome.stdout.len() > max_output_bytes {
            outcome.stdout.truncate(max_output_bytes);
            outcome.truncated = true;
        }
        Ok(outcome)
    }

    async fn close_connection(&self, endpoint: &SshEndpoint) -> Result<(), SshError> {
        let mut guard = self.lock_state();
        let key = (endpoint.host.to_ascii_lowercase(), endpoint.port);
        guard.connected.remove(&key);
        guard.forwards.remove(&key);
        Ok(())
    }
}
