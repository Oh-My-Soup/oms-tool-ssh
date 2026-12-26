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

    /// Host keys of a server that is reached through `proxy_jump`. `None` if they cannot be known
    /// before the login. A transport may return that only if it compares the key with
    /// `known_hosts` itself on every connection.
    async fn fetch_host_keys_with_proxy_jump(
        &self,
        endpoint: &SshEndpoint,
        proxy_jump: &[SshEndpoint],
    ) -> Result<Option<Vec<PresentedHostKey>>, SshError> {
        let _ = proxy_jump;
        self.fetch_host_keys(endpoint).await.map(Some)
    }

    /// Whether the transport can turn key and password handles into credentials.
    fn resolves_secret_handles(&self) -> bool {
        true
    }

    /// Bind validated `ProxyJump` bastion hops for connections targeting `endpoint` (an empty
    /// slice clears any previously bound endpoint-specific hops).
    fn set_proxy_jump(&self, endpoint: &SshEndpoint, hops: &[SshEndpoint]) {
        let _ = (endpoint, hops);
    }

    /// Establish/verify an SSH session and return probed remote OS/shell metadata.
    async fn open_connection(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        compat: bool,
    ) -> Result<SshHostInfo, SshError>;

    /// Establish/verify an SSH session using explicit per-session `ProxyJump` hops so concurrent
    /// sessions targeting the same host over distinct routes never clobber shared transport state
    /// or share a `ControlMaster` socket.
    ///
    /// Default implementation delegates to [`Self::open_connection`].
    async fn open_connection_with_proxy_jump(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        proxy_jump: &[SshEndpoint],
        compat: bool,
    ) -> Result<SshHostInfo, SshError> {
        let _ = proxy_jump;
        self.open_connection(endpoint, auth, compat).await
    }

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

    /// Start an authorized port-forward tunnel on `endpoint` with an explicit [`AuthMethod`] and
    /// [`PortForwardPolicy`] so sibling credentials on the same `(host, port)` never share or
    /// hijack each other's `ControlMaster` socket.
    ///
    /// Default implementation delegates to [`Self::start_forward_with_policy`].
    async fn start_forward_with_auth(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        forward: &SshPortForward,
        policy: PortForwardPolicy,
    ) -> Result<(), SshError> {
        let _ = auth;
        self.start_forward_with_policy(endpoint, forward, policy)
            .await
    }

    /// Start an authorized port-forward tunnel on `endpoint` with explicit [`AuthMethod`],
    /// per-session `ProxyJump` hops, and [`PortForwardPolicy`].
    ///
    /// Default implementation delegates to [`Self::start_forward_with_auth`].
    async fn start_forward_with_auth_and_proxy_jump(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        proxy_jump: &[SshEndpoint],
        forward: &SshPortForward,
        policy: PortForwardPolicy,
    ) -> Result<(), SshError> {
        let _ = proxy_jump;
        self.start_forward_with_auth(endpoint, auth, forward, policy)
            .await
    }

    /// Stop an active port-forward tunnel on `endpoint`.
    async fn stop_forward(
        &self,
        endpoint: &SshEndpoint,
        forward: &SshPortForward,
    ) -> Result<(), SshError>;

    /// Stop an active port-forward tunnel bound to `(endpoint, auth)`.
    ///
    /// Default implementation delegates to [`Self::stop_forward`].
    async fn stop_forward_with_auth(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        forward: &SshPortForward,
    ) -> Result<(), SshError> {
        let _ = auth;
        self.stop_forward(endpoint, forward).await
    }

    /// Stop an active port-forward tunnel bound to `(endpoint, auth, proxy_jump)`.
    ///
    /// Default implementation delegates to [`Self::stop_forward_with_auth`].
    async fn stop_forward_with_auth_and_proxy_jump(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        proxy_jump: &[SshEndpoint],
        forward: &SshPortForward,
    ) -> Result<(), SshError> {
        let _ = proxy_jump;
        self.stop_forward_with_auth(endpoint, auth, forward).await
    }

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

    /// Execute a bounded remote command with optional binary `stdin` and explicit per-call
    /// `ProxyJump` hops (used by `SshTool` and `SshFileTransfer` so concurrent callers targeting
    /// the same host with different `ProxyJump` routes never race on shared transport state).
    ///
    /// Default implementation delegates to [`Self::exec_command_with_stdin`].
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors `exec_command_with_stdin` with one additive `proxy_jump` slice"
    )]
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
        let _ = proxy_jump;
        self.exec_command_with_stdin(
            endpoint,
            auth,
            command,
            stdin,
            timeout,
            max_output_bytes,
            cancel,
        )
        .await
    }

    /// Returns `true` when this transport isolates port-forward tunnels per
    /// `(host, port, username, auth, proxy_jump)` (such as [`crate::ConfinedOpenSshTransport`]),
    /// and `false` when tunnels are shared host-wide per `(host, port)` (such as legacy
    /// transports implementing only [`Self::start_forward`] and [`Self::stop_forward`]).
    fn isolates_forwards_by_route(&self) -> bool {
        false
    }

    /// Tear down credential-scoped state (such as a `ControlMaster` socket) for `(endpoint, auth)`
    /// when a session disconnects while sibling sessions with different users/credentials remain
    /// open on the same host.
    async fn close_session_auth(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
    ) -> Result<(), SshError> {
        let _ = (endpoint, auth);
        Ok(())
    }

    /// Tear down route- and credential-scoped state for `(endpoint, auth, proxy_jump)` when a
    /// session disconnects while sibling sessions remain open on the same host.
    ///
    /// Default implementation delegates to [`Self::close_session_auth`].
    async fn close_session_auth_with_proxy_jump(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        proxy_jump: &[SshEndpoint],
    ) -> Result<(), SshError> {
        let _ = proxy_jump;
        self.close_session_auth(endpoint, auth).await
    }

    /// Tear down the SSH connection and all associated tunnels for the host of `endpoint`. Called
    /// after the last session of the host was closed.
    async fn close_connection(&self, endpoint: &SshEndpoint) -> Result<(), SshError>;
}
