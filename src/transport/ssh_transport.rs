//! Pluggable SSH client boundary and the outcome of a remote command.

use std::time::Duration;

use async_trait::async_trait;
use oms_sdk::CancelSignal;
use serde::{Deserialize, Serialize};

use crate::{
    auth::AuthMethod,
    endpoint::SshEndpoint,
    error::SshError,
    host_info::SshHostInfo,
    known_hosts::PresentedHostKey,
    security::{PortForwardPolicy, SshPortForward},
};

/// Outcome of a remote command executed over [`crate::SshTransport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshExecOutcome {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
    pub truncated: bool,
}

/// Pluggable async SSH client transport boundary.
#[async_trait]
pub trait SshTransport: Send + Sync {
    /// Retrieve the remote server's presented host public key for mandatory `known_hosts`
    /// SHA-256 fingerprint verification prior to authentication or command execution.
    async fn fetch_host_key(&self, endpoint: &SshEndpoint) -> Result<PresentedHostKey, SshError>;

    /// All host keys of the server, one per key type. The default is the one key of
    /// [`Self::fetch_host_key`].
    async fn fetch_host_keys(
        &self,
        endpoint: &SshEndpoint,
    ) -> Result<Vec<PresentedHostKey>, SshError> {
        Ok(vec![self.fetch_host_key(endpoint).await?])
    }

    /// Establish/verify an SSH session and return probed remote OS/shell metadata.
    async fn open_connection(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        compat: bool,
    ) -> Result<SshHostInfo, SshError>;

    /// Start an authorized port-forward tunnel (`-L`, `-R`, or `-D`) on `endpoint`.
    async fn start_forward(
        &self,
        endpoint: &SshEndpoint,
        forward: &SshPortForward,
    ) -> Result<(), SshError>;

    /// Start an authorized port-forward tunnel on `endpoint` with an explicit [`PortForwardPolicy`].
    ///
    /// Default implementation delegates to [`Self::start_forward`] so existing transports remain
    /// 100% backwards-compatible.
    async fn start_forward_with_policy(
        &self,
        endpoint: &SshEndpoint,
        forward: &SshPortForward,
        policy: PortForwardPolicy,
    ) -> Result<(), SshError> {
        let _ = policy;
        self.start_forward(endpoint, forward).await
    }

    /// Stop an active port-forward tunnel on `endpoint`.
    async fn stop_forward(
        &self,
        endpoint: &SshEndpoint,
        forward: &SshPortForward,
    ) -> Result<(), SshError>;

    /// Execute a bounded remote command over an established SSH session.
    async fn exec_command(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        command: &str,
        timeout: Duration,
        max_output_bytes: usize,
        cancel: &mut CancelSignal,
    ) -> Result<SshExecOutcome, SshError>;

    /// Execute a bounded remote command with optional binary `stdin` bytes (used by CAS file
    /// transfers).
    ///
    /// Default implementation delegates empty `stdin` to [`Self::exec_command`] and fails closed
    /// on non-empty `stdin` so existing transports remain 100% backwards-compatible.
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors `exec_command` with one additive `stdin` byte slice"
    )]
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
        if stdin.is_empty() {
            return self
                .exec_command(endpoint, auth, command, timeout, max_output_bytes, cancel)
                .await;
        }
        Err(SshError::Transport(
            "this SSH transport does not support piped stdin transfers".to_owned(),
        ))
    }

    /// Tear down the SSH connection and all associated tunnels for the host of `endpoint`. Called
    /// after the last session of the host was closed.
    async fn close_connection(&self, endpoint: &SshEndpoint) -> Result<(), SshError>;
}
