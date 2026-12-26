//! OpenSSH `ControlMaster` connection multiplexing manager with owner-private `0700` socket
//! directory verification, `sun_path` length budgeting, bounded `ControlPersist` TTL, and
//! deterministic socket cleanup on session teardown and drop (CS-37, R19).

use std::{
    collections::{BTreeMap, hash_map::RandomState},
    fmt, fs,
    hash::{BuildHasher as _, Hasher as _},
    path::{Path, PathBuf},
    sync::{
        Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use sha2::{Digest as _, Sha256};
use tempfile::TempDir;

use crate::{auth::AuthMethod, endpoint::SshEndpoint, error::SshError, security::SshPortForward};

/// Default `ControlPersist` TTL in seconds (5 minutes).
pub const DEFAULT_CONTROL_PERSIST_SECS: u64 = 300;

/// Minimum allowed `ControlPersist` TTL in seconds.
pub const MIN_CONTROL_PERSIST_SECS: u64 = 10;

/// Maximum allowed `ControlPersist` TTL in seconds (1 hour, CS-37).
pub const MAX_CONTROL_PERSIST_SECS: u64 = 3600;

/// Default maximum simultaneously tracked `ControlMaster` sockets.
pub const DEFAULT_MAX_CONTROL_MASTERS: usize = 32;

/// Hard ceiling on simultaneously tracked `ControlMaster` sockets (CS-37).
pub const MAX_CONTROL_MASTERS_CAP: usize = 128;

/// Extra bytes OpenSSH `muxserver_listen` appends (`"."` + 16 random chars) before atomic rename.
const MUX_TEMP_SUFFIX_BYTES: usize = 17;

/// Length of a generated socket basename (`m-` + 16 lowercase hex chars + `.sock`).
const SOCKET_BASENAME_BYTES: usize = 2 + 16 + 5;

/// Short prefix for ephemeral `ControlMaster` socket directories (keeps paths well inside macOS's
/// 104-byte `sun_path` budget).
const EPHEMERAL_DIR_PREFIX: &str = "ocm-";

static SALT_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Returns `true` on platforms where OpenSSH supports Unix-domain `ControlMaster` multiplexing.
pub const fn supports_control_master() -> bool {
    cfg!(unix)
}

/// Returns `true` when `socket_path` plus OpenSSH's 17-byte temporary bind suffix fits strictly
/// inside the platform `sockaddr_un.sun_path` limit (104 bytes on macOS, 108 bytes on Linux/Unix).
pub fn control_path_fits_sun_path(socket_path: &Path, is_macos: bool) -> bool {
    let sun_path_limit: usize = if is_macos { 104 } else { 108 };
    socket_path
        .as_os_str()
        .len()
        .checked_add(MUX_TEMP_SUFFIX_BYTES)
        .is_some_and(|total| total < sun_path_limit)
}

/// OpenSSH `-O <ctl_cmd>` multiplexing control commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ControlCommand {
    /// Verify the master process is alive (`-O check`).
    Check,
    /// Request a port forward on the active master (`-O forward`).
    Forward,
    /// Cancel a port forward on the active master (`-O cancel`).
    Cancel,
    /// Stop accepting new sessions and exit once active sessions close (`-O stop`).
    Stop,
    /// Immediately terminate the multiplexing master (`-O exit`).
    Exit,
}

impl ControlCommand {
    /// OpenSSH CLI argument value passed after `-O`.
    pub const fn as_arg(self) -> &'static str {
        match self {
            Self::Check => "check",
            Self::Forward => "forward",
            Self::Cancel => "cancel",
            Self::Stop => "stop",
            Self::Exit => "exit",
        }
    }
}

/// Configuration for [`ControlMasterManager`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlMasterConfig {
    /// Owner-private (`0700`) directory storing Unix-domain control sockets.
    pub socket_dir: PathBuf,
    /// Bounded `ControlPersist` idle TTL in seconds (`MIN_CONTROL_PERSIST_SECS..=MAX_CONTROL_PERSIST_SECS`).
    pub persist_secs: u64,
    /// Maximum concurrently tracked master connections (`1..=MAX_CONTROL_MASTERS_CAP`).
    pub max_masters: usize,
    /// Enable multiplexing (defaults to [`supports_control_master()`]).
    pub enabled: bool,
}

impl ControlMasterConfig {
    /// Construct a [`ControlMasterConfig`] rooted at `socket_dir` with bounded defaults.
    pub fn new(socket_dir: impl Into<PathBuf>) -> Self {
        Self {
            socket_dir: socket_dir.into(),
            persist_secs: DEFAULT_CONTROL_PERSIST_SECS,
            max_masters: DEFAULT_MAX_CONTROL_MASTERS,
            enabled: supports_control_master(),
        }
    }

    /// Configure `ControlPersist` TTL, clamped to [`MIN_CONTROL_PERSIST_SECS`]..=[`MAX_CONTROL_PERSIST_SECS`].
    pub fn with_persist_secs(mut self, secs: u64) -> Self {
        self.persist_secs = secs.clamp(MIN_CONTROL_PERSIST_SECS, MAX_CONTROL_PERSIST_SECS);
        self
    }

    /// Configure maximum tracked masters, clamped to `1..=MAX_CONTROL_MASTERS_CAP`.
    pub fn with_max_masters(mut self, max_masters: usize) -> Self {
        self.max_masters = max_masters.clamp(1, MAX_CONTROL_MASTERS_CAP);
        self
    }

    /// Explicitly enable or disable multiplexing (disabled automatically on non-Unix targets).
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled && supports_control_master();
        self
    }
}

/// Tracked metadata for an active `ControlMaster` connection (never stores raw secrets or handles).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlMasterEntry {
    pub endpoint: SshEndpoint,
    pub socket_path: PathBuf,
    pub persist_ttl: Duration,
    pub created_at: Instant,
    pub last_used_at: Instant,
    pub active_forwards: Vec<SshPortForward>,
}

impl ControlMasterEntry {
    /// Returns `true` if `now` is at or past `last_used_at + persist_ttl`.
    pub fn is_expired_at(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.last_used_at) >= self.persist_ttl
    }
}

/// Public snapshot of a tracked `ControlMaster` entry for inspection and diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlMasterSnapshot {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub socket_path: PathBuf,
    pub persist_secs: u64,
    pub forward_count: usize,
}

/// Credential-, user-, and `ProxyJump`-route-isolated map key for tracked `ControlMaster` entries.
///
/// Stores only a SHA-256 digest of any opaque `SecretHandleId` (never raw handle text).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct MasterKey {
    host: String,
    port: u16,
    username: Option<String>,
    auth_kind: &'static str,
    auth_handle_digest: Option<[u8; 32]>,
    proxy_jump: Vec<(String, u16, Option<String>)>,
}

#[derive(Default)]
struct ManagerState {
    masters: BTreeMap<MasterKey, ControlMasterEntry>,
}

/// Manages OpenSSH `ControlMaster` sockets inside an owner-private `0700` directory with bounded
/// `ControlPersist` TTL and deterministic socket cleanup on teardown and [`Drop`].
pub struct ControlMasterManager {
    config: ControlMasterConfig,
    owned_tempdir: Option<TempDir>,
    salt: [u8; 16],
    state: Mutex<ManagerState>,
}

impl fmt::Debug for ControlMasterManager {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.lock_state().masters.len();
        formatter
            .debug_struct("ControlMasterManager")
            .field("socket_dir", &self.config.socket_dir)
            .field("persist_secs", &self.config.persist_secs)
            .field("max_masters", &self.config.max_masters)
            .field("enabled", &self.config.enabled)
            .field("active_master_count", &count)
            .finish_non_exhaustive()
    }
}

impl ControlMasterManager {
    /// Create a [`ControlMasterManager`], creating and verifying its owner-private `0700` socket
    /// directory.
    pub fn new(mut config: ControlMasterConfig) -> Result<Self, SshError> {
        config.persist_secs = config
            .persist_secs
            .clamp(MIN_CONTROL_PERSIST_SECS, MAX_CONTROL_PERSIST_SECS);
        config.max_masters = config.max_masters.clamp(1, MAX_CONTROL_MASTERS_CAP);
        config.enabled = config.enabled && supports_control_master();

        if config.enabled {
            ensure_private_socket_dir(&config.socket_dir)?;
            let probe_path = config.socket_dir.join(format!("m-{}.sock", "0".repeat(16)));
            if !control_path_fits_sun_path(&probe_path, cfg!(target_os = "macos")) {
                return Err(SshError::InvalidArgument(format!(
                    "ControlMaster socket directory `{}` exceeds Unix sun_path budget ({SOCKET_BASENAME_BYTES} + {MUX_TEMP_SUFFIX_BYTES} bytes required)",
                    config.socket_dir.display()
                )));
            }
        }

        Ok(Self {
            config,
            owned_tempdir: None,
            salt: generate_manager_salt(),
            state: Mutex::new(ManagerState::default()),
        })
    }

    /// Create a [`ControlMasterManager`] backed by an owned ephemeral `0700` temporary directory
    /// that is cleaned up automatically on [`Drop`].
    ///
    /// Automatically selects a short base directory (falling back to `/tmp` on Unix when
    /// `std::env::temp_dir()` would exceed the platform `sun_path` limit, e.g. macOS
    /// `/var/folders/.../T/`).
    pub fn ephemeral(persist_secs: u64) -> Result<Self, SshError> {
        let tempdir = create_ephemeral_socket_dir()?;
        let config = ControlMasterConfig::new(tempdir.path()).with_persist_secs(persist_secs);
        let mut manager = Self::new(config)?;
        manager.owned_tempdir = Some(tempdir);
        Ok(manager)
    }

    fn lock_state(&self) -> MutexGuard<'_, ManagerState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    pub fn socket_dir(&self) -> &Path {
        &self.config.socket_dir
    }

    pub fn persist_secs(&self) -> u64 {
        self.config.persist_secs
    }

    /// Compute the deterministic, credential-isolated socket path for `(endpoint, auth)`.
    ///
    /// Re-verifies the `0700` socket directory boundary before returning the path.
    pub fn socket_path_for(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
    ) -> Result<PathBuf, SshError> {
        self.socket_path_for_with_proxy_jump(endpoint, auth, &[])
    }

    /// Compute the deterministic, credential- and `ProxyJump`-route-isolated socket path for
    /// `(endpoint, auth, proxy_jump)`.
    pub fn socket_path_for_with_proxy_jump(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        proxy_jump: &[SshEndpoint],
    ) -> Result<PathBuf, SshError> {
        if !self.config.enabled {
            return Err(SshError::InvalidArgument(
                "ControlMaster multiplexing is disabled on this platform or configuration"
                    .to_owned(),
            ));
        }
        ensure_private_socket_dir(&self.config.socket_dir)?;

        let mut hasher = Sha256::new();
        hasher.update(self.salt);
        hasher.update(endpoint.host.to_ascii_lowercase().as_bytes());
        hasher.update([0]);
        hasher.update(endpoint.port.to_be_bytes());
        hasher.update([0]);
        match &endpoint.username {
            Some(user) => {
                hasher.update([1]);
                hasher.update(user.as_bytes());
            }
            None => hasher.update([0]),
        }
        hasher.update([0]);
        hasher.update(auth.public_kind().as_bytes());
        hasher.update([0]);
        match auth.secret_handle() {
            Some(handle) => {
                hasher.update([1]);
                hasher.update(handle.as_str().as_bytes());
            }
            None => hasher.update([0]),
        }
        hasher.update([0]);
        hasher.update((proxy_jump.len() as u64).to_be_bytes());
        for hop in proxy_jump {
            hasher.update([1]);
            hasher.update(hop.host.to_ascii_lowercase().as_bytes());
            hasher.update([0]);
            hasher.update(hop.port.to_be_bytes());
            hasher.update([0]);
            match &hop.username {
                Some(user) => {
                    hasher.update([1]);
                    hasher.update(user.as_bytes());
                }
                None => hasher.update([0]),
            }
        }
        let digest = hasher.finalize();
        let short_hex = hex::encode(digest.get(..8).unwrap_or_default());
        let socket_path = self.config.socket_dir.join(format!("m-{short_hex}.sock"));

        if !control_path_fits_sun_path(&socket_path, cfg!(target_os = "macos")) {
            return Err(SshError::InvalidArgument(format!(
                "ControlMaster socket path `{}` exceeds Unix sun_path limit",
                socket_path.display()
            )));
        }
        Ok(socket_path)
    }

    /// Register or refresh an active `ControlMaster` entry for `(endpoint, auth)`.
    ///
    /// Refreshing an already-registered `(endpoint, auth)` updates its TTL and last-used timestamp
    /// without resetting `active_forwards` or disturbing sibling users/credentials on the same host.
    pub fn register_master(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
    ) -> Result<ControlMasterEntry, SshError> {
        self.register_master_at(endpoint, auth, Instant::now())
    }

    /// Like [`Self::register_master`] with an explicit timestamp for deterministic TTL testing.
    pub fn register_master_at(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        now: Instant,
    ) -> Result<ControlMasterEntry, SshError> {
        self.reserve_or_refresh_master_at(endpoint, auth, &[], now)
            .map(|(entry, _)| entry)
    }

    /// Reserve capacity for or refresh `(endpoint, auth, proxy_jump)`, returning
    /// `(entry, newly_inserted)`.
    pub(crate) fn reserve_or_refresh_master_with_proxy_jump(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        proxy_jump: &[SshEndpoint],
    ) -> Result<(ControlMasterEntry, bool), SshError> {
        self.reserve_or_refresh_master_at(endpoint, auth, proxy_jump, Instant::now())
    }

    fn reserve_or_refresh_master_at(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        proxy_jump: &[SshEndpoint],
        now: Instant,
    ) -> Result<(ControlMasterEntry, bool), SshError> {
        let socket_path = self.socket_path_for_with_proxy_jump(endpoint, auth, proxy_jump)?;
        let key = master_key(endpoint, auth, proxy_jump);
        let mut state = self.lock_state();

        // Opportunistically reclaim expired entries before enforcing `max_masters`.
        prune_expired_locked(&mut state, now);

        if let Some(existing) = state.masters.get_mut(&key) {
            existing.endpoint = endpoint.clone();
            existing.persist_ttl = Duration::from_secs(self.config.persist_secs);
            existing.last_used_at = now;
            return Ok((existing.clone(), false));
        }

        if state.masters.len() >= self.config.max_masters {
            return Err(SshError::CapabilityDenied(format!(
                "ControlMaster capacity reached ({} active masters)",
                self.config.max_masters
            )));
        }

        let entry = ControlMasterEntry {
            endpoint: endpoint.clone(),
            socket_path,
            persist_ttl: Duration::from_secs(self.config.persist_secs),
            created_at: now,
            last_used_at: now,
            active_forwards: Vec::new(),
        };
        state.masters.insert(key, entry.clone());
        Ok((entry, true))
    }

    /// Look up the active (non-expired) `ControlMaster` entry for `(endpoint, auth)`.
    pub fn master_for(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
    ) -> Option<ControlMasterEntry> {
        self.master_for_at_with_proxy_jump(endpoint, auth, &[], Instant::now())
    }

    /// Look up the active (non-expired) `ControlMaster` entry for `(endpoint, auth, proxy_jump)`.
    pub fn master_for_with_proxy_jump(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        proxy_jump: &[SshEndpoint],
    ) -> Option<ControlMasterEntry> {
        self.master_for_at_with_proxy_jump(endpoint, auth, proxy_jump, Instant::now())
    }

    /// Like [`Self::master_for`] using an explicit `now` timestamp.
    pub fn master_for_at(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        now: Instant,
    ) -> Option<ControlMasterEntry> {
        self.master_for_at_with_proxy_jump(endpoint, auth, &[], now)
    }

    /// Like [`Self::master_for_with_proxy_jump`] using an explicit `now` timestamp.
    pub fn master_for_at_with_proxy_jump(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        proxy_jump: &[SshEndpoint],
        now: Instant,
    ) -> Option<ControlMasterEntry> {
        let key = master_key(endpoint, auth, proxy_jump);
        let mut state = self.lock_state();
        let expired = state
            .masters
            .get(&key)
            .is_some_and(|entry| entry.is_expired_at(now));
        if expired {
            if let Some(removed) = state.masters.remove(&key) {
                remove_socket_file(&removed.socket_path);
            }
            return None;
        }
        let entry = state.masters.get_mut(&key)?;
        entry.last_used_at = now;
        Some(entry.clone())
    }

    /// Record a port forward hosted by the active `ControlMaster` for `(endpoint, auth)`.
    pub fn record_forward(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        forward: &SshPortForward,
    ) {
        self.record_forward_with_proxy_jump(endpoint, auth, &[], forward);
    }

    /// Record a port forward hosted by the active `ControlMaster` for `(endpoint, auth, proxy_jump)`.
    pub fn record_forward_with_proxy_jump(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        proxy_jump: &[SshEndpoint],
        forward: &SshPortForward,
    ) {
        let key = master_key(endpoint, auth, proxy_jump);
        let mut state = self.lock_state();
        if let Some(entry) = state.masters.get_mut(&key) {
            entry.last_used_at = Instant::now();
            if !entry.active_forwards.contains(forward) {
                entry.active_forwards.push(forward.clone());
            }
        }
    }

    /// Remove a port forward record from the active `ControlMaster` for `(endpoint, auth)`.
    pub fn remove_forward(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        forward: &SshPortForward,
    ) {
        self.remove_forward_with_proxy_jump(endpoint, auth, &[], forward);
    }

    /// Remove a port forward record from the active `ControlMaster` for `(endpoint, auth, proxy_jump)`.
    pub fn remove_forward_with_proxy_jump(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        proxy_jump: &[SshEndpoint],
        forward: &SshPortForward,
    ) {
        let key = master_key(endpoint, auth, proxy_jump);
        let mut state = self.lock_state();
        if let Some(entry) = state.masters.get_mut(&key) {
            entry.active_forwards.retain(|active| active != forward);
        }
    }

    /// Deterministically remove the `ControlMaster` entry for `(endpoint, auth)` and unlink its
    /// socket.
    pub fn remove_master(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
    ) -> Option<ControlMasterEntry> {
        self.remove_master_with_proxy_jump(endpoint, auth, &[])
    }

    /// Deterministically remove the `ControlMaster` entry for `(endpoint, auth, proxy_jump)` and
    /// unlink its socket.
    pub fn remove_master_with_proxy_jump(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        proxy_jump: &[SshEndpoint],
    ) -> Option<ControlMasterEntry> {
        let key = master_key(endpoint, auth, proxy_jump);
        let removed = self.lock_state().masters.remove(&key);
        if let Some(entry) = &removed {
            remove_socket_file(&entry.socket_path);
        }
        removed
    }

    /// Return all tracked `ControlMaster` entries matching `(endpoint, auth)` across any
    /// `ProxyJump` route (for non-route-scoped teardown).
    pub(crate) fn masters_for_endpoint_auth(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
    ) -> Vec<ControlMasterEntry> {
        let base = master_key(endpoint, auth, &[]);
        self.lock_state()
            .masters
            .iter()
            .filter(|(key, _)| {
                key.host == base.host
                    && key.port == base.port
                    && key.username == base.username
                    && key.auth_kind == base.auth_kind
                    && key.auth_handle_digest == base.auth_handle_digest
            })
            .map(|(_, entry)| entry.clone())
            .collect()
    }

    /// Deterministically remove and unlink every `ControlMaster` matching `(endpoint, auth)`.
    pub(crate) fn remove_masters_for_endpoint_auth(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
    ) -> Vec<ControlMasterEntry> {
        let base = master_key(endpoint, auth, &[]);
        let mut state = self.lock_state();
        let keys: Vec<MasterKey> = state
            .masters
            .keys()
            .filter(|key| {
                key.host == base.host
                    && key.port == base.port
                    && key.username == base.username
                    && key.auth_kind == base.auth_kind
                    && key.auth_handle_digest == base.auth_handle_digest
            })
            .cloned()
            .collect();
        let mut removed = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some(entry) = state.masters.remove(&key) {
                removed.push(entry);
            }
        }
        drop(state);
        for entry in &removed {
            remove_socket_file(&entry.socket_path);
        }
        removed
    }

    /// Return all tracked `ControlMaster` entries matching `(host, port)` across all usernames and
    /// credentials (for host-wide teardown).
    pub fn masters_for_host(&self, host: &str, port: u16) -> Vec<ControlMasterEntry> {
        let host_lower = host.to_ascii_lowercase();
        self.lock_state()
            .masters
            .iter()
            .filter(|(key, _)| key.host == host_lower && key.port == port)
            .map(|(_, entry)| entry.clone())
            .collect()
    }

    /// Deterministically remove and unlink every `ControlMaster` entry matching `(host, port)`.
    pub fn remove_masters_for_host(&self, host: &str, port: u16) -> Vec<ControlMasterEntry> {
        let host_lower = host.to_ascii_lowercase();
        let mut state = self.lock_state();
        let keys: Vec<MasterKey> = state
            .masters
            .keys()
            .filter(|key| key.host == host_lower && key.port == port)
            .cloned()
            .collect();
        let mut removed = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some(entry) = state.masters.remove(&key) {
                removed.push(entry);
            }
        }
        drop(state);
        for entry in &removed {
            remove_socket_file(&entry.socket_path);
        }
        removed
    }

    /// Reclaim all entries whose `ControlPersist` TTL has expired as of `now` and unlink their
    /// sockets.
    pub fn cleanup_expired_at(&self, now: Instant) -> Vec<ControlMasterEntry> {
        let mut state = self.lock_state();
        prune_expired_locked(&mut state, now)
    }

    /// Reclaim all expired entries as of [`Instant::now()`].
    pub fn cleanup_expired(&self) -> Vec<ControlMasterEntry> {
        self.cleanup_expired_at(Instant::now())
    }

    /// Deterministically remove every tracked master and unlink its socket file.
    pub fn cleanup_all(&self) -> Vec<ControlMasterEntry> {
        let mut state = self.lock_state();
        let entries: Vec<ControlMasterEntry> = state.masters.values().cloned().collect();
        state.masters.clear();
        drop(state);
        for entry in &entries {
            remove_socket_file(&entry.socket_path);
        }
        entries
    }

    /// Snapshot currently tracked active masters (never exposes credentials or secret handles).
    pub fn list_active_masters(&self) -> Vec<ControlMasterSnapshot> {
        self.lock_state()
            .masters
            .values()
            .map(|entry| ControlMasterSnapshot {
                host: entry.endpoint.host.clone(),
                port: entry.endpoint.port,
                username: entry.endpoint.username.clone(),
                socket_path: entry.socket_path.clone(),
                persist_secs: entry.persist_ttl.as_secs(),
                forward_count: entry.active_forwards.len(),
            })
            .collect()
    }
}

impl Drop for ControlMasterManager {
    fn drop(&mut self) {
        let _ = self.cleanup_all();
    }
}

fn master_key(endpoint: &SshEndpoint, auth: &AuthMethod, proxy_jump: &[SshEndpoint]) -> MasterKey {
    let auth_handle_digest = auth
        .secret_handle()
        .map(|handle| Sha256::digest(handle.as_str().as_bytes()).into());
    MasterKey {
        host: endpoint.host.to_ascii_lowercase(),
        port: endpoint.port,
        username: endpoint.username.clone(),
        auth_kind: auth.public_kind(),
        auth_handle_digest,
        proxy_jump: proxy_jump
            .iter()
            .map(|hop| {
                (
                    hop.host.to_ascii_lowercase(),
                    hop.port,
                    hop.username.clone(),
                )
            })
            .collect(),
    }
}

/// Extra bytes to reserve on macOS because `/var/...` temp paths canonicalize under `/private/var/...`.
const MACOS_PRIVATE_PREFIX_MARGIN: usize = 8;

fn select_ephemeral_base_dir(temp_dir: &Path, is_macos: bool) -> PathBuf {
    let probe_socket = temp_dir
        .join(format!("{EPHEMERAL_DIR_PREFIX}000000"))
        .join(format!("m-{}.sock", "0".repeat(16)));
    let fits_with_margin = if is_macos {
        let already_private = temp_dir.starts_with("/private/");
        let margin = if already_private {
            0
        } else {
            MACOS_PRIVATE_PREFIX_MARGIN
        };
        probe_socket
            .as_os_str()
            .len()
            .checked_add(MUX_TEMP_SUFFIX_BYTES)
            .and_then(|total| total.checked_add(margin))
            .is_some_and(|total| total < 104)
    } else {
        control_path_fits_sun_path(&probe_socket, false)
    };
    if fits_with_margin {
        return temp_dir.to_path_buf();
    }
    PathBuf::from("/tmp")
}

fn create_ephemeral_socket_dir() -> Result<TempDir, SshError> {
    if supports_control_master() {
        let preferred_base =
            select_ephemeral_base_dir(&std::env::temp_dir(), cfg!(target_os = "macos"));
        if preferred_base.is_dir() {
            return tempfile::Builder::new()
                .prefix(EPHEMERAL_DIR_PREFIX)
                .tempdir_in(&preferred_base)
                .map_err(|error| {
                    SshError::Transport(format!(
                        "failed creating ephemeral ControlMaster socket dir in `{}`: {error}",
                        preferred_base.display()
                    ))
                });
        }
    }
    tempfile::Builder::new()
        .prefix(EPHEMERAL_DIR_PREFIX)
        .tempdir()
        .map_err(|error| {
            SshError::Transport(format!(
                "failed creating ephemeral ControlMaster socket dir: {error}"
            ))
        })
}

fn prune_expired_locked(state: &mut ManagerState, now: Instant) -> Vec<ControlMasterEntry> {
    let expired_keys: Vec<MasterKey> = state
        .masters
        .iter()
        .filter(|(_, entry)| entry.is_expired_at(now))
        .map(|(key, _)| key.clone())
        .collect();
    let mut removed = Vec::with_capacity(expired_keys.len());
    for key in expired_keys {
        if let Some(entry) = state.masters.remove(&key) {
            remove_socket_file(&entry.socket_path);
            removed.push(entry);
        }
    }
    removed
}

fn remove_socket_file(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if !meta.is_dir() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort socket unlink during cleanup/Drop; file may already be removed by ssh"
            )]
            let _ = fs::remove_file(path);
        }
    }
}

#[cfg(unix)]
fn ensure_private_socket_dir(dir: &Path) -> Result<(), SshError> {
    ensure_private_socket_dir_with(
        dir,
        oms_platform_user::private::restrict_existing,
        oms_platform_user::private::check_private,
    )
}

#[cfg(unix)]
fn ensure_private_socket_dir_with<R, C>(
    dir: &Path,
    restrict_fn: R,
    check_private_fn: C,
) -> Result<(), SshError>
where
    R: FnOnce(&Path) -> std::io::Result<()>,
    C: FnOnce(&Path) -> std::io::Result<()>,
{
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};

    if dir.as_os_str().is_empty() {
        return Err(SshError::InvalidArgument(
            "ControlMaster socket directory must not be empty".to_owned(),
        ));
    }

    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(SshError::CapabilityDenied(format!(
                    "ControlMaster socket directory `{}` must be a real directory (not a symlink)",
                    dir.display()
                )));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|create_err| {
                    SshError::Transport(format!(
                        "failed creating ControlMaster socket directory `{}`: {create_err}",
                        dir.display()
                    ))
                })?;
        }
        Err(error) => {
            return Err(SshError::Transport(format!(
                "failed inspecting ControlMaster socket directory `{}`: {error}",
                dir.display()
            )));
        }
    }

    restrict_fn(dir).map_err(|error| {
        SshError::CapabilityDenied(format!(
            "failed enforcing 0700 owner-private permissions on ControlMaster socket directory `{}`: {error}",
            dir.display()
        ))
    })?;

    let verified = fs::symlink_metadata(dir).map_err(|error| {
        SshError::Transport(format!(
            "failed verifying ControlMaster socket directory `{}`: {error}",
            dir.display()
        ))
    })?;
    if verified.file_type().is_symlink() || !verified.is_dir() || (verified.mode() & 0o777) != 0o700
    {
        return Err(SshError::CapabilityDenied(format!(
            "ControlMaster socket directory `{}` failed 0700 owner-private verification",
            dir.display()
        )));
    }

    check_private_fn(dir).map_err(|error| {
        SshError::CapabilityDenied(format!(
            "ControlMaster socket directory `{}` failed owner-private check: {error}",
            dir.display()
        ))
    })?;
    Ok(())
}

#[cfg(not(unix))]
fn ensure_private_socket_dir(dir: &Path) -> Result<(), SshError> {
    if dir.as_os_str().is_empty() {
        return Err(SshError::InvalidArgument(
            "ControlMaster socket directory must not be empty".to_owned(),
        ));
    }
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(SshError::CapabilityDenied(format!(
                    "ControlMaster socket directory `{}` must be a real directory",
                    dir.display()
                )));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir).map_err(|create_err| {
                SshError::Transport(format!(
                    "failed creating ControlMaster socket directory `{}`: {create_err}",
                    dir.display()
                ))
            })?;
        }
        Err(error) => {
            return Err(SshError::Transport(format!(
                "failed inspecting ControlMaster socket directory `{}`: {error}",
                dir.display()
            )));
        }
    }
    Ok(())
}

fn generate_manager_salt() -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(SALT_COUNTER.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    let epoch_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    hasher.update(epoch_ns.to_le_bytes());
    for _ in 0..4 {
        let state = RandomState::new();
        hasher.update(state.build_hasher().finish().to_le_bytes());
    }
    #[cfg(unix)]
    {
        use std::io::Read as _;
        if let Ok(mut urandom) = fs::File::open("/dev/urandom") {
            let mut entropy = [0u8; 16];
            if urandom.read_exact(&mut entropy).is_ok() {
                hasher.update(entropy);
            }
        }
    }
    let digest = hasher.finalize();
    let mut salt = [0u8; 16];
    if let Some(prefix) = digest.get(..16) {
        salt.copy_from_slice(prefix);
    }
    salt
}

#[cfg(test)]
mod tests;
