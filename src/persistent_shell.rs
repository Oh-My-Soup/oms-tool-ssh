//! Retained persistent remote POSIX shell state (`cwd` and exported `env` tracking) using
//! per-invocation cryptographic sentinel framing and private FD 9 isolation matching
//! `oms-tool-shell` safety invariants (CS-34, CS-37, CS-54, CS-56, R19).

mod frame;

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use oms_sdk::CancelSignal;
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _},
    sync::Mutex as AsyncMutex,
};

use self::frame::decode_utf8_streaming;
pub use self::frame::{
    ParsedShellFrame, ShellFrameParser, build_framed_shell_packet, generate_frame_nonce,
};
use crate::{
    auth::AuthMethod,
    credential_broker::EphemeralCredentialGuard,
    endpoint::SshEndpoint,
    error::SshError,
    transport::{ConfinedOpenSshTransport, SpawnedShellProcess},
};

/// Default maximum captured command stdout/stderr bytes per invocation (64 KiB).
pub const DEFAULT_SHELL_MAX_OUTPUT_BYTES: usize = 64 * 1024;

/// Hard upper bound on captured command output bytes per invocation (512 KiB).
pub const MAX_SHELL_OUTPUT_BYTES_CAP: usize = 512 * 1024;

/// Hard upper bound on the captured `:cwd` / `:env` state trailer (512 KiB, CS-37).
pub const MAX_STATE_TRAILER_BYTES: usize = 512 * 1024;

/// Hard ceiling on retained concurrent persistent shell sessions (CS-37).
pub const MAX_PERSISTENT_SHELL_SESSIONS_CAP: usize = 64;

/// Hard upper bound on a single command dispatched to a persistent remote shell (64 KiB, CS-37).
pub const MAX_PERSISTENT_SHELL_COMMAND_BYTES: usize = 64 * 1024;

/// POSIX shell dialect used for a retained persistent remote shell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PosixRemoteShell {
    Sh,
    Bash,
    Zsh,
}

impl PosixRemoteShell {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sh => "sh",
            Self::Bash => "bash",
            Self::Zsh => "zsh",
        }
    }
}

/// Explicit resource bounds for [`PersistentRemoteShell`] and [`PersistentShellManager`] (CS-37).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PersistentShellLimits {
    pub max_output_bytes: usize,
    pub max_state_trailer_bytes: usize,
    pub max_env_vars: usize,
    pub max_env_value_bytes: usize,
    pub max_cwd_bytes: usize,
    pub max_sessions: usize,
}

impl Default for PersistentShellLimits {
    fn default() -> Self {
        Self {
            max_output_bytes: DEFAULT_SHELL_MAX_OUTPUT_BYTES,
            max_state_trailer_bytes: MAX_STATE_TRAILER_BYTES,
            max_env_vars: 256,
            max_env_value_bytes: 16 * 1024,
            max_cwd_bytes: 4096,
            max_sessions: 32,
        }
    }
}

impl PersistentShellLimits {
    fn normalized(mut self) -> Self {
        self.max_output_bytes = self.max_output_bytes.clamp(1, MAX_SHELL_OUTPUT_BYTES_CAP);
        self.max_state_trailer_bytes = self
            .max_state_trailer_bytes
            .clamp(1024, MAX_STATE_TRAILER_BYTES);
        self.max_env_vars = self.max_env_vars.clamp(1, 1024);
        self.max_env_value_bytes = self.max_env_value_bytes.clamp(64, 64 * 1024);
        self.max_cwd_bytes = self.max_cwd_bytes.clamp(64, 16 * 1024);
        self.max_sessions = self
            .max_sessions
            .clamp(1, MAX_PERSISTENT_SHELL_SESSIONS_CAP);
        self
    }
}

/// Observed state of a retained remote POSIX shell (`cwd` and exported `env` vars).
///
/// [`fmt::Debug`] redacts all environment variable values as `"<redacted>"` (CS-54, CS-56).
#[derive(Clone, PartialEq, Eq)]
pub struct RemoteShellState {
    shell: PosixRemoteShell,
    cwd: Option<String>,
    exported_env: BTreeMap<String, String>,
    last_exit_code: Option<i32>,
    command_count: u64,
}

impl fmt::Debug for RemoteShellState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let env_keys: Vec<(&str, &str)> = self
            .exported_env
            .keys()
            .map(|key| (key.as_str(), "<redacted>"))
            .collect();
        formatter
            .debug_struct("RemoteShellState")
            .field("shell", &self.shell)
            .field("cwd", &self.cwd)
            .field("exported_env", &env_keys)
            .field("last_exit_code", &self.last_exit_code)
            .field("command_count", &self.command_count)
            .finish()
    }
}

impl RemoteShellState {
    pub fn new(shell: PosixRemoteShell) -> Self {
        Self {
            shell,
            cwd: None,
            exported_env: BTreeMap::new(),
            last_exit_code: None,
            command_count: 0,
        }
    }

    pub const fn shell(&self) -> PosixRemoteShell {
        self.shell
    }

    pub fn cwd(&self) -> Option<&str> {
        self.cwd.as_deref()
    }

    pub fn exported_env(&self) -> &BTreeMap<String, String> {
        &self.exported_env
    }

    pub fn get_env(&self, name: &str) -> Option<&str> {
        self.exported_env.get(name).map(String::as_str)
    }

    pub const fn last_exit_code(&self) -> Option<i32> {
        self.last_exit_code
    }

    pub const fn command_count(&self) -> u64 {
        self.command_count
    }
}

/// Result of executing one framed command on a [`PersistentRemoteShell`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteShellExecOutcome {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub state: RemoteShellState,
    pub timed_out: bool,
    pub truncated: bool,
    pub state_captured: bool,
}

/// Active persistent remote POSIX shell backed by async byte streams (either a real confined
/// OpenSSH `ssh -T ... "<shell> -s 2>&1"` subprocess or an in-memory/local shell pipe).
pub struct PersistentRemoteShell {
    writer: Box<dyn AsyncWrite + Unpin + Send>,
    reader: Box<dyn AsyncRead + Unpin + Send>,
    process: Option<SpawnedShellProcessHandle>,
    limits: PersistentShellLimits,
    state: RemoteShellState,
    initialized_fd9: bool,
    closed: bool,
}

struct SpawnedShellProcessHandle {
    child: crate::transport::openssh_process::SpawnedShellProcessChild,
    credential_guard: Option<EphemeralCredentialGuard>,
}

impl fmt::Debug for PersistentRemoteShell {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PersistentRemoteShell")
            .field("state", &self.state)
            .field("initialized_fd9", &self.initialized_fd9)
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

impl PersistentRemoteShell {
    /// Construct a [`PersistentRemoteShell`] over any async `(writer, reader)` stream pair
    /// (e.g., local `/bin/sh -s` pipes or `tokio::io::duplex` streams in tests).
    pub fn from_streams<W, R>(
        writer: W,
        reader: R,
        shell: PosixRemoteShell,
        limits: PersistentShellLimits,
    ) -> Self
    where
        W: AsyncWrite + Unpin + Send + 'static,
        R: AsyncRead + Unpin + Send + 'static,
    {
        Self {
            writer: Box::new(writer),
            reader: Box::new(reader),
            process: None,
            limits: limits.normalized(),
            state: RemoteShellState::new(shell),
            initialized_fd9: false,
            closed: false,
        }
    }

    /// Open a retained persistent POSIX shell over a hardened [`ConfinedOpenSshTransport`]
    /// (`ssh -T ... "<shell> -s 2>&1"`).
    pub async fn connect_via_openssh(
        transport: &ConfinedOpenSshTransport,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        shell: PosixRemoteShell,
        limits: PersistentShellLimits,
    ) -> Result<Self, SshError> {
        let remote_cmd = format!("{} -s 2>&1", shell.as_str());
        let (
            SpawnedShellProcess {
                child,
                stdin,
                stdout,
            },
            cred_guard,
        ) = transport
            .spawn_remote_shell_process(endpoint, auth, &remote_cmd)
            .await?;
        Ok(Self {
            writer: Box::new(stdin),
            reader: Box::new(stdout),
            process: Some(SpawnedShellProcessHandle {
                child,
                credential_guard: cred_guard,
            }),
            limits: limits.normalized(),
            state: RemoteShellState::new(shell),
            initialized_fd9: false,
            closed: false,
        })
    }

    pub fn state(&self) -> &RemoteShellState {
        &self.state
    }

    pub const fn is_closed(&self) -> bool {
        self.closed
    }

    /// Execute one command on this retained shell, updating tracked `cwd` and exported `env`
    /// atomically from the verified sentinel-framed trailer.
    pub async fn execute(
        &mut self,
        command: &str,
        timeout: Duration,
        cancel: &mut CancelSignal,
    ) -> Result<RemoteShellExecOutcome, SshError> {
        if self.closed {
            return Err(SshError::ConnectionLost(
                "persistent remote SSH shell is already closed".to_owned(),
            ));
        }
        if cancel.is_cancelled() {
            return Err(SshError::Cancelled(
                "persistent remote SSH shell command cancelled before dispatch".to_owned(),
            ));
        }

        let token = generate_frame_nonce();
        let packet = build_framed_shell_packet(command, &token, !self.initialized_fd9)?;
        self.initialized_fd9 = true;

        let deadline = tokio::time::Instant::now() + timeout;
        let write_result = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                self.close().await;
                return Err(SshError::Cancelled(
                    "persistent remote SSH shell command cancelled during dispatch".to_owned(),
                ));
            }
            () = tokio::time::sleep_until(deadline) => {
                self.close().await;
                return Ok(RemoteShellExecOutcome {
                    exit_code: None,
                    stdout: String::new(),
                    state: self.state.clone(),
                    timed_out: true,
                    truncated: false,
                    state_captured: false,
                });
            }
            res = async {
                self.writer.write_all(packet.as_bytes()).await?;
                self.writer.flush().await
            } => res,
        };
        if let Err(error) = write_result {
            self.close().await;
            return Err(SshError::ConnectionLost(format!(
                "failed writing command to persistent SSH shell: {error}"
            )));
        }

        let mut parser = ShellFrameParser::new(token, self.limits);
        let mut utf8_carry: Vec<u8> = Vec::new();
        let mut read_buf = [0u8; 4096];

        loop {
            let read_res = tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    self.close().await;
                    return Err(SshError::Cancelled(
                        "persistent remote SSH shell command cancelled".to_owned(),
                    ));
                }
                () = tokio::time::sleep_until(deadline) => {
                    let partial = parser.partial_output().to_owned();
                    let truncated = parser.is_truncated();
                    self.close().await;
                    return Ok(RemoteShellExecOutcome {
                        exit_code: None,
                        stdout: partial,
                        state: self.state.clone(),
                        timed_out: true,
                        truncated,
                        state_captured: false,
                    });
                }
                bytes_read = self.reader.read(&mut read_buf) => bytes_read,
            };

            match read_res {
                Ok(0) => {
                    if !utf8_carry.is_empty() {
                        let lossy = String::from_utf8_lossy(&utf8_carry).into_owned();
                        utf8_carry.clear();
                        if let Some(frame) = parser.push(&lossy) {
                            return Ok(self.apply_frame(frame));
                        }
                    }
                    self.close().await;
                    return Err(SshError::ConnectionLost(
                        "persistent remote SSH shell exited before completing the command"
                            .to_owned(),
                    ));
                }
                Ok(count) => {
                    let slice = read_buf.get(..count).unwrap_or_default();
                    let decoded = decode_utf8_streaming(&mut utf8_carry, slice);
                    if let Some(frame) = parser.push(&decoded) {
                        return Ok(self.apply_frame(frame));
                    }
                }
                Err(error) => {
                    self.close().await;
                    return Err(SshError::ConnectionLost(format!(
                        "persistent remote SSH shell read failed: {error}"
                    )));
                }
            }
        }
    }

    fn apply_frame(&mut self, frame: ParsedShellFrame) -> RemoteShellExecOutcome {
        self.state.last_exit_code = Some(frame.exit_code);
        self.state.command_count = self.state.command_count.saturating_add(1);
        if frame.state_captured {
            if let Some(cwd) = frame.captured_cwd {
                self.state.cwd = Some(cwd);
            }
            if let Some(env_map) = frame.captured_env {
                self.state.exported_env = env_map;
            }
        }
        RemoteShellExecOutcome {
            exit_code: Some(frame.exit_code),
            stdout: frame.stdout,
            state: self.state.clone(),
            timed_out: false,
            truncated: frame.truncated,
            state_captured: frame.state_captured,
        }
    }

    /// Deterministically terminate the shell and release any subprocess & credential guard.
    pub async fn close(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort stdin pipe EOF during shell teardown; remote peer may already be closed"
        )]
        let _ = self.writer.shutdown().await;
        if let Some(mut handle) = self.process.take() {
            handle.child.kill_tree().await;
            drop(handle.credential_guard);
        }
    }
}

/// Monotonic invalidation epoch preventing disconnected/closed shells from being resurrected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShellEpoch {
    pub owner: u64,
    pub host: u64,
    pub all_hosts: u64,
}

type ShellSlotKey = (String, String, u16, PosixRemoteShell);

struct ManagedSlot {
    shell: Arc<AsyncMutex<PersistentRemoteShell>>,
}

#[derive(Default)]
struct ManagerInner {
    slots: BTreeMap<ShellSlotKey, ManagedSlot>,
    owner_epochs: BTreeMap<String, u64>,
    host_epochs: BTreeMap<(String, u16), u64>,
    all_hosts_epoch: u64,
    exhausted_owners: BTreeSet<String>,
    exhausted_hosts: BTreeSet<(String, u16)>,
    all_hosts_exhausted: bool,
}

impl ManagerInner {
    fn is_scope_exhausted(&self, owner_id: &str, host: &str, port: u16) -> bool {
        self.all_hosts_exhausted
            || self.exhausted_owners.contains(owner_id)
            || self
                .exhausted_hosts
                .contains(&(host.to_ascii_lowercase(), port))
    }
}

/// Manages owner- and endpoint-isolated retained [`PersistentRemoteShell`] instances with
/// monotonic epoch invalidation and hard capacity bounds (CS-37).
pub struct PersistentShellManager {
    limits: PersistentShellLimits,
    inner: Mutex<ManagerInner>,
}

impl fmt::Debug for PersistentShellManager {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.lock_inner().slots.len();
        formatter
            .debug_struct("PersistentShellManager")
            .field("limits", &self.limits)
            .field("active_shell_count", &count)
            .finish_non_exhaustive()
    }
}

impl PersistentShellManager {
    pub fn new(limits: PersistentShellLimits) -> Self {
        Self {
            limits: limits.normalized(),
            inner: Mutex::new(ManagerInner::default()),
        }
    }

    fn lock_inner(&self) -> MutexGuard<'_, ManagerInner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn remove_slot_if_same(
        &self,
        key: &ShellSlotKey,
        slot_arc: &Arc<AsyncMutex<PersistentRemoteShell>>,
    ) {
        let mut inner = self.lock_inner();
        if inner
            .slots
            .get(key)
            .is_some_and(|slot| Arc::ptr_eq(&slot.shell, slot_arc))
        {
            drop(inner.slots.remove(key));
        }
    }

    /// Snapshot the current monotonic invalidation epoch for `(owner_id, endpoint)`.
    pub fn epoch(&self, owner_id: &str, endpoint: &SshEndpoint) -> ShellEpoch {
        let inner = self.lock_inner();
        ShellEpoch {
            owner: inner.owner_epochs.get(owner_id).copied().unwrap_or(0),
            host: inner
                .host_epochs
                .get(&(endpoint.host.to_ascii_lowercase(), endpoint.port))
                .copied()
                .unwrap_or(0),
            all_hosts: inner.all_hosts_epoch,
        }
    }

    /// Attach a pre-opened [`PersistentRemoteShell`] to `(owner_id, endpoint)` subject to
    /// `max_sessions` capacity limits.
    pub fn register_shell(
        &self,
        owner_id: impl Into<String>,
        endpoint: &SshEndpoint,
        shell: PersistentRemoteShell,
    ) -> Result<(), SshError> {
        let owner = owner_id.into();
        let host_lower = endpoint.host.to_ascii_lowercase();
        let key = (
            owner.clone(),
            host_lower,
            endpoint.port,
            shell.state().shell(),
        );
        let mut inner = self.lock_inner();
        if inner.is_scope_exhausted(&owner, &endpoint.host, endpoint.port) {
            return Err(SshError::Transport(
                "persistent SSH shell epoch space exhausted".to_owned(),
            ));
        }
        if !inner.slots.contains_key(&key) && inner.slots.len() >= self.limits.max_sessions {
            return Err(SshError::CapabilityDenied(format!(
                "persistent SSH shell capacity reached ({} active shells)",
                self.limits.max_sessions
            )));
        }
        inner.slots.insert(
            key,
            ManagedSlot {
                shell: Arc::new(AsyncMutex::new(shell)),
            },
        );
        Ok(())
    }

    /// Execute a command on the retained shell for `(owner_id, endpoint, shell_kind)`, verifying
    /// `expected_epoch` if provided so disconnected sessions cannot resurrect stale shells.
    #[expect(
        clippy::too_many_arguments,
        reason = "combines slot identity, command, timeout, epoch fence, and cancel signal"
    )]
    pub async fn execute_registered(
        &self,
        owner_id: &str,
        endpoint: &SshEndpoint,
        shell_kind: PosixRemoteShell,
        command: &str,
        timeout: Duration,
        expected_epoch: Option<ShellEpoch>,
        cancel: &mut CancelSignal,
    ) -> Result<RemoteShellExecOutcome, SshError> {
        if self
            .lock_inner()
            .is_scope_exhausted(owner_id, &endpoint.host, endpoint.port)
        {
            return Err(SshError::Transport(
                "persistent SSH shell epoch space exhausted".to_owned(),
            ));
        }
        if let Some(expected) = expected_epoch {
            if self.epoch(owner_id, endpoint) != expected {
                return Err(SshError::Cancelled(
                    "persistent remote SSH shell epoch invalidated by teardown".to_owned(),
                ));
            }
        }
        let key = (
            owner_id.to_owned(),
            endpoint.host.to_ascii_lowercase(),
            endpoint.port,
            shell_kind,
        );
        let slot_arc = self
            .lock_inner()
            .slots
            .get(&key)
            .map(|slot| Arc::clone(&slot.shell))
            .ok_or_else(|| {
                SshError::NotFound(format!(
                    "no retained persistent SSH shell for `{}` on `{}:{}`",
                    owner_id, endpoint.host, endpoint.port
                ))
            })?;

        let mut guard = slot_arc.lock().await;
        if self
            .lock_inner()
            .is_scope_exhausted(owner_id, &endpoint.host, endpoint.port)
        {
            guard.close().await;
            drop(guard);
            self.remove_slot_if_same(&key, &slot_arc);
            return Err(SshError::Transport(
                "persistent SSH shell epoch space exhausted".to_owned(),
            ));
        }
        if let Some(expected) = expected_epoch {
            if self.epoch(owner_id, endpoint) != expected {
                guard.close().await;
                drop(guard);
                self.remove_slot_if_same(&key, &slot_arc);
                return Err(SshError::Cancelled(
                    "persistent remote SSH shell epoch invalidated before execution".to_owned(),
                ));
            }
        }
        let result = guard.execute(command, timeout, cancel).await;
        if guard.is_closed() {
            drop(guard);
            self.remove_slot_if_same(&key, &slot_arc);
        }
        result
    }

    /// Close all shells belonging to `owner_id` and bump its epoch (failing closed on `u64::MAX`
    /// epoch overflow while still closing all active shells).
    pub async fn close_owner(&self, owner_id: &str) -> Result<(), SshError> {
        let (removed, overflow) = {
            let mut inner = self.lock_inner();
            let current = inner.owner_epochs.get(owner_id).copied().unwrap_or(0);
            let overflow = if let Some(next) = current.checked_add(1) {
                inner.owner_epochs.insert(owner_id.to_owned(), next);
                false
            } else {
                inner.exhausted_owners.insert(owner_id.to_owned());
                true
            };
            let keys: Vec<ShellSlotKey> = inner
                .slots
                .keys()
                .filter(|(owner, _, _, _)| owner == owner_id)
                .cloned()
                .collect();
            let removed = keys
                .into_iter()
                .filter_map(|key| inner.slots.remove(&key).map(|slot| slot.shell))
                .collect::<Vec<_>>();
            (removed, overflow)
        };
        for shell in removed {
            shell.lock().await.close().await;
        }
        if overflow {
            return Err(SshError::Transport(
                "persistent SSH shell owner epoch space exhausted".to_owned(),
            ));
        }
        Ok(())
    }

    /// Close all shells targeting `endpoint`'s `(host, port)` and bump its host epoch (failing
    /// closed on `u64::MAX` epoch overflow while still closing all active shells).
    pub async fn close_host(&self, endpoint: &SshEndpoint) -> Result<(), SshError> {
        let host_key = (endpoint.host.to_ascii_lowercase(), endpoint.port);
        let (removed, overflow) = {
            let mut inner = self.lock_inner();
            let current = inner.host_epochs.get(&host_key).copied().unwrap_or(0);
            let overflow = if let Some(next) = current.checked_add(1) {
                inner.host_epochs.insert(host_key.clone(), next);
                false
            } else {
                inner.exhausted_hosts.insert(host_key.clone());
                true
            };
            let keys: Vec<ShellSlotKey> = inner
                .slots
                .keys()
                .filter(|(_, host, port, _)| (*host == host_key.0) && (*port == host_key.1))
                .cloned()
                .collect();
            let removed = keys
                .into_iter()
                .filter_map(|key| inner.slots.remove(&key).map(|slot| slot.shell))
                .collect::<Vec<_>>();
            (removed, overflow)
        };
        for shell in removed {
            shell.lock().await.close().await;
        }
        if overflow {
            return Err(SshError::Transport(
                "persistent SSH shell host epoch space exhausted".to_owned(),
            ));
        }
        Ok(())
    }

    /// Close every retained shell and bump the global invalidation epoch (failing closed on
    /// `u64::MAX` epoch overflow while still closing all active shells).
    pub async fn close_all(&self) -> Result<(), SshError> {
        let (removed, overflow) = {
            let mut inner = self.lock_inner();
            let overflow = if let Some(next) = inner.all_hosts_epoch.checked_add(1) {
                inner.all_hosts_epoch = next;
                false
            } else {
                inner.all_hosts_exhausted = true;
                true
            };
            let taken = std::mem::take(&mut inner.slots);
            let removed = taken
                .into_values()
                .map(|slot| slot.shell)
                .collect::<Vec<_>>();
            (removed, overflow)
        };
        for shell in removed {
            shell.lock().await.close().await;
        }
        if overflow {
            return Err(SshError::Transport(
                "persistent SSH shell global epoch space exhausted".to_owned(),
            ));
        }
        Ok(())
    }

    /// Number of currently retained active shells.
    pub fn active_count(&self) -> usize {
        self.lock_inner().slots.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_shell_state_redacts_env_values_in_debug() {
        let mut state = RemoteShellState::new(PosixRemoteShell::Sh);
        state
            .exported_env
            .insert("API_TOKEN".to_owned(), "SUPER_SECRET_VALUE".to_owned());
        let dbg = format!("{state:?}");
        assert!(!dbg.contains("SUPER_SECRET_VALUE"), "{dbg}");
        assert!(dbg.contains("<redacted>"), "{dbg}");
    }

    #[tokio::test]
    async fn shell_epoch_overflow_fails_closed_for_owner_host_and_global_scopes() {
        let ep = SshEndpoint {
            host: "epoch.example.com".to_owned(),
            username: None,
            port: 22,
            explicit_port: false,
        };

        // Owner epoch overflow
        let owner_mgr = PersistentShellManager::new(PersistentShellLimits::default());
        owner_mgr
            .lock_inner()
            .owner_epochs
            .insert("owner-a".to_owned(), u64::MAX);
        let owner_err = owner_mgr
            .close_owner("owner-a")
            .await
            .expect_err("owner epoch overflow must fail closed");
        assert!(matches!(owner_err, SshError::Transport(_)), "{owner_err:?}");
        let (w1, _r1) = tokio::io::duplex(64);
        let (_w2, r2) = tokio::io::duplex(64);
        let dummy1 = PersistentRemoteShell::from_streams(
            w1,
            r2,
            PosixRemoteShell::Sh,
            PersistentShellLimits::default(),
        );
        assert!(
            matches!(
                owner_mgr.register_shell("owner-a", &ep, dummy1),
                Err(SshError::Transport(_))
            ),
            "exhausted owner must reject further registration"
        );

        // Host epoch overflow
        let host_mgr = PersistentShellManager::new(PersistentShellLimits::default());
        host_mgr
            .lock_inner()
            .host_epochs
            .insert(("epoch.example.com".to_owned(), 22), u64::MAX);
        let host_err = host_mgr
            .close_host(&ep)
            .await
            .expect_err("host epoch overflow must fail closed");
        assert!(matches!(host_err, SshError::Transport(_)), "{host_err:?}");

        // Global epoch overflow
        let global_mgr = PersistentShellManager::new(PersistentShellLimits::default());
        global_mgr.lock_inner().all_hosts_epoch = u64::MAX;
        let global_err = global_mgr
            .close_all()
            .await
            .expect_err("global epoch overflow must fail closed");
        assert!(
            matches!(global_err, SshError::Transport(_)),
            "{global_err:?}"
        );
    }
}
