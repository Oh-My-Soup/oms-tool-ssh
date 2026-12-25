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

type MasterKey = (String, u16);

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
    pub fn ephemeral(persist_secs: u64) -> Result<Self, SshError> {
        let tempdir = tempfile::Builder::new()
            .prefix("oms-ssh-cm-")
            .tempdir()
            .map_err(|error| {
                SshError::Transport(format!(
                    "failed creating ephemeral ControlMaster socket dir: {error}"
                ))
            })?;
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
        if let Some(user) = &endpoint.username {
            hasher.update(user.as_bytes());
        }
        hasher.update([0]);
        hasher.update(auth.public_kind().as_bytes());
        hasher.update([0]);
        if let Some(handle) = auth.secret_handle() {
            hasher.update(handle.as_str().as_bytes());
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
        let socket_path = self.socket_path_for(endpoint, auth)?;
        let key = master_key(endpoint);
        let mut state = self.lock_state();

        // Opportunistically reclaim expired entries before enforcing `max_masters`.
        prune_expired_locked(&mut state, now);

        if !state.masters.contains_key(&key) && state.masters.len() >= self.config.max_masters {
            return Err(SshError::CapabilityDenied(format!(
                "ControlMaster capacity reached ({} active masters)",
                self.config.max_masters
            )));
        }

        if let Some(existing) = state.masters.get(&key) {
            if existing.socket_path != socket_path {
                remove_socket_file(&existing.socket_path);
            }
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
        Ok(entry)
    }

    /// Look up the active (non-expired) `ControlMaster` entry for `endpoint`.
    pub fn master_for(&self, endpoint: &SshEndpoint) -> Option<ControlMasterEntry> {
        self.master_for_at(endpoint, Instant::now())
    }

    /// Like [`Self::master_for`] using an explicit `now` timestamp.
    pub fn master_for_at(
        &self,
        endpoint: &SshEndpoint,
        now: Instant,
    ) -> Option<ControlMasterEntry> {
        let key = master_key(endpoint);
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

    /// Record a port forward hosted by the active `ControlMaster` for `endpoint`.
    pub fn record_forward(&self, endpoint: &SshEndpoint, forward: &SshPortForward) {
        let key = master_key(endpoint);
        let mut state = self.lock_state();
        if let Some(entry) = state.masters.get_mut(&key) {
            entry.last_used_at = Instant::now();
            if !entry.active_forwards.contains(forward) {
                entry.active_forwards.push(forward.clone());
            }
        }
    }

    /// Remove a port forward record from the active `ControlMaster` for `endpoint`.
    pub fn remove_forward(&self, endpoint: &SshEndpoint, forward: &SshPortForward) {
        let key = master_key(endpoint);
        let mut state = self.lock_state();
        if let Some(entry) = state.masters.get_mut(&key) {
            entry.active_forwards.retain(|active| active != forward);
        }
    }

    /// Deterministically remove the `ControlMaster` entry for `endpoint` and unlink its socket.
    pub fn remove_master(&self, endpoint: &SshEndpoint) -> Option<ControlMasterEntry> {
        let key = master_key(endpoint);
        let removed = self.lock_state().masters.remove(&key);
        if let Some(entry) = &removed {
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

fn master_key(endpoint: &SshEndpoint) -> MasterKey {
    (endpoint.host.to_ascii_lowercase(), endpoint.port)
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
            drop(fs::remove_file(path));
        }
    }
}

#[cfg(unix)]
fn ensure_private_socket_dir(dir: &Path) -> Result<(), SshError> {
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};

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

    // Setting mode 0700 fails with EPERM if another non-root user owns the directory.
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|error| {
        SshError::CapabilityDenied(format!(
            "failed enforcing 0700 permissions on ControlMaster socket directory `{}`: {error}",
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
mod tests {
    use oms_contracts::SecretHandleId;

    use super::*;

    #[test]
    fn control_path_sun_path_budget_respects_macos_and_linux_limits() {
        let fits_both = Path::new("/tmp/oms-cm/m-0123456789abcdef.sock");
        assert!(control_path_fits_sun_path(fits_both, true));
        assert!(control_path_fits_sun_path(fits_both, false));

        // 88 + 17 = 105: exceeds macOS 104, fits Linux 108.
        let macos_overflow = PathBuf::from(format!("/{}.sock", "a".repeat(82)));
        assert_eq!(macos_overflow.as_os_str().len(), 88);
        assert!(!control_path_fits_sun_path(&macos_overflow, true));
        assert!(control_path_fits_sun_path(&macos_overflow, false));

        // 91 + 17 = 108: fails both (< limit is required by OpenSSH).
        let linux_overflow = PathBuf::from(format!("/{}.sock", "a".repeat(85)));
        assert_eq!(linux_overflow.as_os_str().len(), 91);
        assert!(!control_path_fits_sun_path(&linux_overflow, false));
    }

    #[test]
    fn control_master_config_clamps_ttl_and_capacity_bounds() {
        let cfg = ControlMasterConfig::new("/tmp/cm")
            .with_persist_secs(1)
            .with_max_masters(0);
        assert_eq!(cfg.persist_secs, MIN_CONTROL_PERSIST_SECS);
        assert_eq!(cfg.max_masters, 1);

        let big = ControlMasterConfig::new("/tmp/cm")
            .with_persist_secs(999_999)
            .with_max_masters(9_999);
        assert_eq!(big.persist_secs, MAX_CONTROL_PERSIST_SECS);
        assert_eq!(big.max_masters, MAX_CONTROL_MASTERS_CAP);
    }

    #[cfg(unix)]
    #[test]
    fn control_master_lifecycle_enforces_private_dir_ttl_expiry_and_deterministic_cleanup() {
        use std::os::unix::fs::MetadataExt as _;

        let manager = ControlMasterManager::ephemeral(30).expect("ephemeral manager");
        assert!(manager.is_enabled());
        assert_eq!(
            fs::symlink_metadata(manager.socket_dir()).unwrap().mode() & 0o777,
            0o700
        );

        let ep = SshEndpoint {
            host: "prod.example.com".to_owned(),
            username: Some("deploy".to_owned()),
            port: 22,
            explicit_port: false,
        };
        let key_handle = SecretHandleId::new("sec_handle_1").unwrap();
        let key_handle_two = SecretHandleId::new("sec_handle_2").unwrap();

        let sock_one = manager
            .socket_path_for(&ep, &AuthMethod::KeyHandle(key_handle.clone()))
            .expect("sock one");
        let sock_two = manager
            .socket_path_for(&ep, &AuthMethod::KeyHandle(key_handle_two))
            .expect("sock two");
        assert_ne!(
            sock_one, sock_two,
            "distinct secret handles must never share a ControlMaster socket"
        );
        assert!(
            !sock_one.to_string_lossy().contains("sec_handle_1"),
            "socket path must never expose opaque handle string"
        );

        let now = Instant::now();
        let entry = manager
            .register_master_at(&ep, &AuthMethod::KeyHandle(key_handle), now)
            .expect("register master");
        fs::write(&entry.socket_path, b"placeholder").expect("create dummy socket file");
        assert!(entry.socket_path.exists());
        assert_eq!(manager.list_active_masters().len(), 1);

        // Before TTL expires, master stays active.
        let before_expiry = now + Duration::from_secs(15);
        assert!(manager.master_for_at(&ep, before_expiry).is_some());

        // Past TTL, cleanup_expired_at removes entry AND unlinks socket file deterministically.
        let after_expiry = before_expiry + Duration::from_secs(31);
        let expired = manager.cleanup_expired_at(after_expiry);
        assert_eq!(expired.len(), 1);
        assert!(!entry.socket_path.exists());
        assert_eq!(manager.list_active_masters(), Vec::new());

        // Symlink socket directory is rejected fail-closed!
        let tmp = tempfile::tempdir().expect("tempdir");
        let real_dir = tmp.path().join("real");
        fs::create_dir(&real_dir).unwrap();
        let link_dir = tmp.path().join("link");
        std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();
        let err = ControlMasterManager::new(ControlMasterConfig::new(&link_dir))
            .expect_err("symlink control socket directory must fail closed");
        assert!(matches!(err, SshError::CapabilityDenied(_)), "{err:?}");
    }
}
