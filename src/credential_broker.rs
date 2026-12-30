//! Host-brokered SSH credential resolution (`key_handle`, `password_handle`) with zeroization,
//! redacted `Debug`, and ephemeral `0600` private materialization cleaned up immediately on drop
//! (RFC-0001 R19, CS-37, CS-54, CS-56).

use std::{
    collections::BTreeMap,
    fmt,
    fs::{self, OpenOptions},
    io::Write as _,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use async_trait::async_trait;
use oms_contracts::SecretHandleId;
use tempfile::TempDir;
use zeroize::Zeroizing;

use crate::{endpoint::SshEndpoint, error::SshError};

/// Hard upper bound on a brokered private key payload (128 KiB, CS-37).
pub const MAX_BROKERED_KEY_BYTES: usize = 128 * 1024;

/// Hard upper bound on a brokered password payload (4 KiB, CS-37).
pub const MAX_BROKERED_PASSWORD_BYTES: usize = 4 * 1024;

/// Environment variable carrying the ephemeral `0600` secret file path (never the secret itself)
/// into the ephemeral `SSH_ASKPASS` helper script.
pub const ASKPASS_SECRET_FILE_ENV: &str = "OMS_SSH_SECRET_FILE";

/// Zeroizing wrapper for a broker-resolved private key payload.
///
/// [`fmt::Debug`] always prints `[REDACTED]` and never exposes bytes or length.
#[derive(Clone)]
pub struct BrokeredPrivateKey {
    bytes: Zeroizing<Vec<u8>>,
}

impl BrokeredPrivateKey {
    /// Validate and wrap broker-resolved private key bytes.
    pub fn new(bytes: Vec<u8>) -> Result<Self, SshError> {
        let wrapped = Zeroizing::new(bytes);
        if wrapped.is_empty() {
            return Err(SshError::InvalidArgument(
                "brokered SSH private key must not be empty".to_owned(),
            ));
        }
        if wrapped.len() > MAX_BROKERED_KEY_BYTES {
            return Err(SshError::InvalidArgument(format!(
                "brokered SSH private key exceeds {MAX_BROKERED_KEY_BYTES} byte limit"
            )));
        }
        if wrapped.contains(&0) {
            return Err(SshError::InvalidArgument(
                "brokered SSH private key must not contain NUL bytes".to_owned(),
            ));
        }
        Ok(Self { bytes: wrapped })
    }

    fn as_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }
}

impl fmt::Debug for BrokeredPrivateKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BrokeredPrivateKey([REDACTED])")
    }
}

/// Zeroizing wrapper for a broker-resolved password payload.
///
/// [`fmt::Debug`] always prints `[REDACTED]` and never exposes content or length.
#[derive(Clone)]
pub struct BrokeredPassword {
    secret: Zeroizing<String>,
}

impl BrokeredPassword {
    /// Validate and wrap a broker-resolved password string.
    pub fn new(password: String) -> Result<Self, SshError> {
        let wrapped = Zeroizing::new(password);
        if wrapped.is_empty() {
            return Err(SshError::InvalidArgument(
                "brokered SSH password must not be empty".to_owned(),
            ));
        }
        if wrapped.len() > MAX_BROKERED_PASSWORD_BYTES {
            return Err(SshError::InvalidArgument(format!(
                "brokered SSH password exceeds {MAX_BROKERED_PASSWORD_BYTES} byte limit"
            )));
        }
        if wrapped
            .bytes()
            .any(|byte| matches!(byte, 0 | b'\r' | b'\n'))
        {
            return Err(SshError::InvalidArgument(
                "brokered SSH password must not contain NUL or newline characters".to_owned(),
            ));
        }
        Ok(Self { secret: wrapped })
    }

    fn as_str(&self) -> &str {
        self.secret.as_str()
    }
}

impl fmt::Debug for BrokeredPassword {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BrokeredPassword([REDACTED])")
    }
}

/// Host credential broker boundary resolving opaque [`SecretHandleId`] handles into ephemeral
/// zeroizing material strictly at the OpenSSH transport boundary (RFC-0001 R19).
#[async_trait]
pub trait SshCredentialBroker: Send + Sync {
    /// Resolve an opaque `key_handle` for `endpoint`.
    async fn resolve_key(
        &self,
        handle: &SecretHandleId,
        endpoint: &SshEndpoint,
    ) -> Result<BrokeredPrivateKey, SshError>;

    /// Resolve an opaque `password_handle` for `endpoint`.
    async fn resolve_password(
        &self,
        handle: &SecretHandleId,
        endpoint: &SshEndpoint,
    ) -> Result<BrokeredPassword, SshError>;
}

#[derive(Default)]
struct InMemoryBrokerState {
    keys: BTreeMap<SecretHandleId, BrokeredPrivateKey>,
    passwords: BTreeMap<SecretHandleId, BrokeredPassword>,
}

/// Thread-safe in-memory [`SshCredentialBroker`] holding zeroizing credentials behind opaque
/// [`SecretHandleId`] handles.
///
/// [`fmt::Debug`] exposes only entry counts and never leaks handles or secret material.
#[derive(Clone, Default)]
pub struct InMemorySshCredentialBroker {
    state: Arc<Mutex<InMemoryBrokerState>>,
}

impl fmt::Debug for InMemorySshCredentialBroker {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.lock_state();
        formatter
            .debug_struct("InMemorySshCredentialBroker")
            .field("key_count", &state.keys.len())
            .field("password_count", &state.passwords.len())
            .finish()
    }
}

impl InMemorySshCredentialBroker {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock_state(&self) -> MutexGuard<'_, InMemoryBrokerState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Bind an opaque [`SecretHandleId`] to a private key payload.
    pub fn register_key(&self, handle: SecretHandleId, key_bytes: Vec<u8>) -> Result<(), SshError> {
        let material = BrokeredPrivateKey::new(key_bytes)?;
        let mut state = self.lock_state();
        state.passwords.remove(&handle);
        state.keys.insert(handle, material);
        Ok(())
    }

    /// Bind an opaque [`SecretHandleId`] to a password payload.
    pub fn register_password(
        &self,
        handle: SecretHandleId,
        password: String,
    ) -> Result<(), SshError> {
        let material = BrokeredPassword::new(password)?;
        let mut state = self.lock_state();
        state.keys.remove(&handle);
        state.passwords.insert(handle, material);
        Ok(())
    }

    /// Remove and zeroize any credential bound to `handle`.
    pub fn remove(&self, handle: &SecretHandleId) -> bool {
        let mut state = self.lock_state();
        let removed_key = state.keys.remove(handle).is_some();
        let removed_pw = state.passwords.remove(handle).is_some();
        removed_key || removed_pw
    }

    /// Remove and zeroize every credential held by this broker.
    pub fn clear(&self) {
        let mut state = self.lock_state();
        state.keys.clear();
        state.passwords.clear();
    }
}

#[async_trait]
impl SshCredentialBroker for InMemorySshCredentialBroker {
    async fn resolve_key(
        &self,
        handle: &SecretHandleId,
        _endpoint: &SshEndpoint,
    ) -> Result<BrokeredPrivateKey, SshError> {
        self.lock_state().keys.get(handle).cloned().ok_or_else(|| {
            SshError::CapabilityDenied(
                "SSH credential broker has no private key bound for the requested key_handle"
                    .to_owned(),
            )
        })
    }

    async fn resolve_password(
        &self,
        handle: &SecretHandleId,
        _endpoint: &SshEndpoint,
    ) -> Result<BrokeredPassword, SshError> {
        self.lock_state()
            .passwords
            .get(handle)
            .cloned()
            .ok_or_else(|| {
                SshError::CapabilityDenied(
                    "SSH credential broker has no password bound for the requested password_handle"
                        .to_owned(),
                )
            })
    }
}

/// Ephemeral `SSH_ASKPASS` helper specification referencing an owner-private `0600` secret file.
#[derive(Clone, PartialEq, Eq)]
pub struct AskpassConfig {
    pub program: PathBuf,
    pub secret_file: PathBuf,
}

impl fmt::Debug for AskpassConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AskpassConfig")
            .field("program", &self.program)
            .field("secret_file", &"[REDACTED_PATH]")
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MaterializedKind {
    PrivateKey,
    PasswordAskpass,
}

/// RAII guard for ephemeral `0600` credential materialization inside an owner-private `0700`
/// temporary directory.
///
/// On [`Drop`], every secret file is overwritten with zero bytes before being unlinked and its
/// private temporary directory is removed.
pub struct EphemeralCredentialGuard {
    kind: MaterializedKind,
    dir: TempDir,
    secret_file: PathBuf,
    askpass_program: Option<PathBuf>,
}

impl fmt::Debug for EphemeralCredentialGuard {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EphemeralCredentialGuard")
            .field("kind", &self.kind)
            .field("secret_redacted", &true)
            .finish_non_exhaustive()
    }
}

impl EphemeralCredentialGuard {
    /// Materialize a [`BrokeredPrivateKey`] into an ephemeral `0600` file inside a `0700` directory.
    pub fn materialize_private_key(key: &BrokeredPrivateKey) -> Result<Self, SshError> {
        let dir = create_private_temp_dir("oms-ssh-key-")?;
        let key_path = dir.path().join("identity");
        let mut payload = Zeroizing::new(key.as_bytes().to_vec());
        if !payload.ends_with(b"\n") {
            payload.push(b'\n');
        }
        write_private_file(&key_path, payload.as_slice(), 0o600)?;
        Ok(Self {
            kind: MaterializedKind::PrivateKey,
            dir,
            secret_file: key_path,
            askpass_program: None,
        })
    }

    /// Materialize a [`BrokeredPassword`] into an ephemeral `0600` secret file plus an `0700`
    /// `SSH_ASKPASS` helper script that reads from [`ASKPASS_SECRET_FILE_ENV`] without placing the
    /// password in command-line arguments or process environment variables.
    pub fn materialize_password(password: &BrokeredPassword) -> Result<Self, SshError> {
        let dir = create_private_temp_dir("oms-ssh-pw-")?;
        let secret_file = dir.path().join("secret");
        let mut payload = Zeroizing::new(password.as_str().as_bytes().to_vec());
        if cfg!(windows) {
            payload.extend_from_slice(b"\r\n");
        } else {
            payload.push(b'\n');
        }
        write_private_file(&secret_file, payload.as_slice(), 0o600)?;

        #[cfg(unix)]
        let askpass_program = {
            let script_path = dir.path().join("askpass.sh");
            write_unix_private_askpass_script(
                &script_path,
                "#!/bin/sh\nIFS= read -r pw < \"$OMS_SSH_SECRET_FILE\"\nprintf '%s\\n' \"$pw\"\n",
            )?;
            script_path
        };
        #[cfg(not(unix))]
        let askpass_program = {
            let script_path = dir.path().join("askpass.cmd");
            write_private_file(
                &script_path,
                b"@echo off\r\ntype \"%OMS_SSH_SECRET_FILE%\"\r\n",
                0o700,
            )?;
            script_path
        };

        Ok(Self {
            kind: MaterializedKind::PasswordAskpass,
            dir,
            secret_file,
            askpass_program: Some(askpass_program),
        })
    }

    /// Ephemeral `0600` identity file path for `-i`, when materialized from a `KeyHandle`.
    pub fn identity_file_path(&self) -> Option<&Path> {
        (self.kind == MaterializedKind::PrivateKey).then_some(self.secret_file.as_path())
    }

    /// Ephemeral `SSH_ASKPASS` helper configuration, when materialized from a `PasswordHandle`.
    pub fn askpass_config(&self) -> Option<AskpassConfig> {
        if self.kind != MaterializedKind::PasswordAskpass {
            return None;
        }
        self.askpass_program.as_ref().map(|program| AskpassConfig {
            program: program.clone(),
            secret_file: self.secret_file.clone(),
        })
    }

    /// Private temporary directory holding materialized files (for confinement allowlists).
    pub fn private_dir(&self) -> &Path {
        self.dir.path()
    }
}

impl Drop for EphemeralCredentialGuard {
    fn drop(&mut self) {
        scrub_and_remove_file(&self.secret_file);
        if let Some(program) = &self.askpass_program {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "Drop cannot return errors; owning TempDir drop also removes remaining files"
            )]
            let _ = fs::remove_file(program);
        }
    }
}

fn create_private_temp_dir(prefix: &str) -> Result<TempDir, SshError> {
    let dir = tempfile::Builder::new()
        .prefix(prefix)
        .tempdir()
        .map_err(|error| {
            SshError::Transport(format!(
                "failed creating private temporary SSH credential directory: {error}"
            ))
        })?;
    enforce_owner_private_dir(dir.path())?;
    Ok(dir)
}

#[cfg(unix)]
fn enforce_owner_private_dir(path: &Path) -> Result<(), SshError> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let meta = fs::symlink_metadata(path).map_err(|error| {
        SshError::Transport(format!("failed inspecting SSH credential dir: {error}"))
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(SshError::CapabilityDenied(
            "SSH credential directory must be a real owner-private directory".to_owned(),
        ));
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|error| {
        SshError::Transport(format!(
            "failed hardening SSH credential directory to 0700: {error}"
        ))
    })?;
    let verified = fs::symlink_metadata(path).map_err(|error| {
        SshError::Transport(format!("failed re-verifying SSH credential dir: {error}"))
    })?;
    if verified.file_type().is_symlink() || !verified.is_dir() || (verified.mode() & 0o777) != 0o700
    {
        return Err(SshError::CapabilityDenied(
            "SSH credential directory failed 0700 owner-private verification".to_owned(),
        ));
    }
    oms_platform_user::private::check_private(path).map_err(|error| {
        SshError::CapabilityDenied(format!(
            "SSH credential directory failed owner-private check: {error}"
        ))
    })?;
    Ok(())
}

#[cfg(windows)]
fn enforce_owner_private_dir(path: &Path) -> Result<(), SshError> {
    let meta = fs::symlink_metadata(path).map_err(|error| {
        SshError::Transport(format!("failed inspecting SSH credential dir: {error}"))
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(SshError::CapabilityDenied(
            "SSH credential directory must be a real owner-private directory".to_owned(),
        ));
    }
    oms_platform_user::private::restrict_existing(path).map_err(|error| {
        SshError::CapabilityDenied(format!(
            "failed restricting SSH credential directory ACL to owner-only: {error}"
        ))
    })?;
    oms_platform_user::private::check_private(path).map_err(|error| {
        SshError::CapabilityDenied(format!(
            "SSH credential directory failed owner-private ACL verification: {error}"
        ))
    })?;
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn enforce_owner_private_dir(path: &Path) -> Result<(), SshError> {
    let meta = fs::symlink_metadata(path).map_err(|error| {
        SshError::Transport(format!("failed inspecting SSH credential dir: {error}"))
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(SshError::CapabilityDenied(
            "SSH credential directory must be a real directory".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn write_unix_private_askpass_script(path: &Path, body: &str) -> Result<(), SshError> {
    use std::{
        os::unix::fs::{MetadataExt as _, PermissionsExt as _},
        process::{Command, Stdio},
    };

    // Materialize the static, secret-free askpass helper in a short-lived `/bin/sh` child so this
    // multi-threaded process never holds a writable fd to an executable file (preventing Linux
    // ETXTBSY failures when sibling threads concurrently fork).
    let status = Command::new("/bin/sh")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .args([
            "-c",
            r#"umask 077 && set -C && printf '%s' "$2" > "$1""#,
            "sh",
        ])
        .arg(path)
        .arg(body)
        .status()
        .map_err(|error| {
            SshError::Transport(format!(
                "failed spawning /bin/sh to materialize ephemeral askpass helper: {error}"
            ))
        })?;
    if !status.success() {
        return Err(SshError::Transport(format!(
            "ephemeral askpass helper creation exited with status {status}"
        )));
    }

    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|error| {
        SshError::Transport(format!(
            "failed setting 0700 permissions on ephemeral askpass helper: {error}"
        ))
    })?;
    let meta = fs::symlink_metadata(path).map_err(|error| {
        SshError::Transport(format!(
            "failed verifying ephemeral askpass helper permissions: {error}"
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() || (meta.mode() & 0o777) != 0o700 {
        return Err(SshError::CapabilityDenied(
            "ephemeral askpass helper failed 0700 owner-private verification".to_owned(),
        ));
    }
    oms_platform_user::private::check_private(path).map_err(|error| {
        SshError::CapabilityDenied(format!(
            "ephemeral askpass helper failed owner-private verification: {error}"
        ))
    })?;
    Ok(())
}

fn write_private_file(path: &Path, bytes: &[u8], unix_mode: u32) -> Result<(), SshError> {
    #[cfg(windows)]
    let mut file = {
        let _ = unix_mode;
        oms_platform_user::private::create_new_file(path).map_err(|error| {
            SshError::Transport(format!(
                "failed creating ephemeral private SSH credential file: {error}"
            ))
        })?
    };

    #[cfg(not(windows))]
    let mut file = {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(unix_mode);
        }
        #[cfg(not(unix))]
        let _ = unix_mode;

        options.open(path).map_err(|error| {
            SshError::Transport(format!(
                "failed creating ephemeral private SSH credential file: {error}"
            ))
        })?
    };

    file.write_all(bytes).map_err(|error| {
        SshError::Transport(format!(
            "failed writing ephemeral SSH credential file: {error}"
        ))
    })?;
    file.sync_all().map_err(|error| {
        SshError::Transport(format!(
            "failed syncing ephemeral SSH credential file: {error}"
        ))
    })?;
    drop(file);

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        fs::set_permissions(path, fs::Permissions::from_mode(unix_mode)).map_err(|error| {
            SshError::Transport(format!(
                "failed setting permissions on ephemeral SSH credential file: {error}"
            ))
        })?;
        let meta = fs::symlink_metadata(path).map_err(|error| {
            SshError::Transport(format!(
                "failed verifying ephemeral SSH credential file permissions: {error}"
            ))
        })?;
        if meta.file_type().is_symlink() || (meta.mode() & 0o777) != unix_mode {
            return Err(SshError::CapabilityDenied(
                "ephemeral SSH credential file failed permission verification".to_owned(),
            ));
        }
    }
    #[cfg(any(unix, windows))]
    {
        oms_platform_user::private::check_private(path).map_err(|error| {
            SshError::CapabilityDenied(format!(
                "ephemeral SSH credential file failed owner-private verification: {error}"
            ))
        })?;
    }
    Ok(())
}

fn scrub_and_remove_file(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if !meta.file_type().is_symlink() && meta.is_file() {
            let file_len = usize::try_from(meta.len()).unwrap_or(MAX_BROKERED_KEY_BYTES);
            let scrub_len = file_len.min(MAX_BROKERED_KEY_BYTES.saturating_add(16));
            if let Ok(mut file) = OpenOptions::new().write(true).open(path) {
                let zeros = vec![0u8; scrub_len];
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "Drop-time zero-overwrite scrub is best-effort before unlinking the ephemeral secret file"
                )]
                let _ = file.write_all(&zeros);
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "Drop-time flush is best-effort before unlinking the ephemeral secret file"
                )]
                let _ = file.flush();
            }
        }
    }
    #[expect(
        clippy::let_underscore_must_use,
        reason = "Drop-time unlink is best-effort; owning TempDir drop also removes the directory"
    )]
    let _ = fs::remove_file(path);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn brokered_secrets_redact_debug_and_reject_invalid_payloads() {
        let key = BrokeredPrivateKey::new(b"-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n".to_vec())
            .expect("valid key");
        assert_eq!(format!("{key:?}"), "BrokeredPrivateKey([REDACTED])");
        assert!(BrokeredPrivateKey::new(Vec::new()).is_err());
        assert!(BrokeredPrivateKey::new(vec![b'a', 0, b'b']).is_err());
        assert!(BrokeredPrivateKey::new(vec![b'x'; MAX_BROKERED_KEY_BYTES + 1]).is_err());

        let password = BrokeredPassword::new("s3cr3t$!'\"\\".to_owned()).expect("valid password");
        assert_eq!(format!("{password:?}"), "BrokeredPassword([REDACTED])");
        assert!(BrokeredPassword::new(String::new()).is_err());
        assert!(BrokeredPassword::new("line1\nline2".to_owned()).is_err());
        assert!(BrokeredPassword::new("line1\rline2".to_owned()).is_err());
        assert!(BrokeredPassword::new("a\0b".to_owned()).is_err());
        assert!(BrokeredPassword::new("x".repeat(MAX_BROKERED_PASSWORD_BYTES + 1)).is_err());
    }

    #[test]
    fn ephemeral_key_and_password_guards_enforce_permissions_and_cleanup_on_drop() {
        let key = BrokeredPrivateKey::new(b"KEY_MATERIAL_DO_NOT_LEAK".to_vec()).expect("key");
        let guard = EphemeralCredentialGuard::materialize_private_key(&key).expect("materialize");
        let key_path = guard.identity_file_path().expect("key path").to_path_buf();
        let dir_path = guard.private_dir().to_path_buf();
        assert!(key_path.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            assert_eq!(
                fs::symlink_metadata(&dir_path).unwrap().mode() & 0o777,
                0o700
            );
            assert_eq!(
                fs::symlink_metadata(&key_path).unwrap().mode() & 0o777,
                0o600
            );
        }
        assert!(!format!("{guard:?}").contains("KEY_MATERIAL"));
        drop(guard);
        assert!(!key_path.exists());
        assert!(!dir_path.exists());

        let pw = BrokeredPassword::new("p@ss$w0rd 'quoted' \\slash".to_owned()).expect("pw");
        let pw_guard = EphemeralCredentialGuard::materialize_password(&pw).expect("materialize pw");
        let askpass = pw_guard.askpass_config().expect("askpass config");
        let pw_dir = pw_guard.private_dir().to_path_buf();
        assert!(askpass.program.is_file());
        assert!(askpass.secret_file.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            assert_eq!(
                fs::symlink_metadata(&askpass.secret_file).unwrap().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::symlink_metadata(&askpass.program).unwrap().mode() & 0o777,
                0o700
            );
            let output = std::process::Command::new(&askpass.program)
                .env(ASKPASS_SECRET_FILE_ENV, &askpass.secret_file)
                .output()
                .expect("run askpass helper on first attempt without ETXTBSY");
            assert!(output.status.success(), "{output:?}");
            assert_eq!(
                String::from_utf8(output.stdout).unwrap(),
                "p@ss$w0rd 'quoted' \\slash\n"
            );
        }
        drop(pw_guard);
        assert!(!askpass.secret_file.exists());
        assert!(!askpass.program.exists());
        assert!(!pw_dir.exists());
    }

    #[cfg(unix)]
    #[test]
    fn materialized_askpass_helper_executes_on_first_attempt_under_concurrent_forks() {
        use std::{
            process::{Command, Stdio},
            sync::{
                Barrier,
                atomic::{AtomicBool, Ordering},
            },
            thread,
        };

        const WORKER_COUNT: usize = 4;
        const FORK_STORM_THREADS: usize = 2;
        const ITERATIONS_PER_WORKER: usize = 12;

        let barrier = Arc::new(Barrier::new(WORKER_COUNT + FORK_STORM_THREADS));
        let stop = Arc::new(AtomicBool::new(false));

        let mut fork_handles = Vec::with_capacity(FORK_STORM_THREADS);
        for _ in 0..FORK_STORM_THREADS {
            let start = Arc::clone(&barrier);
            let done = Arc::clone(&stop);
            fork_handles.push(thread::spawn(move || {
                start.wait();
                while !done.load(Ordering::Acquire) {
                    let status = Command::new("/bin/sh")
                        .env_clear()
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .args(["-c", "true"])
                        .status()
                        .expect("spawn concurrent /bin/sh fork-storm child");
                    assert!(status.success(), "fork-storm child failed: {status}");
                }
            }));
        }

        let mut worker_handles = Vec::with_capacity(WORKER_COUNT);
        for worker_idx in 0..WORKER_COUNT {
            let start = Arc::clone(&barrier);
            worker_handles.push(thread::spawn(move || {
                start.wait();
                for iter in 0..ITERATIONS_PER_WORKER {
                    let expected = format!("p@ss-{worker_idx}-{iter} 'quoted' \\slash");
                    let password = BrokeredPassword::new(expected.clone()).expect("valid password");
                    let guard = EphemeralCredentialGuard::materialize_password(&password)
                        .expect("materialize password helper");
                    let askpass = guard.askpass_config().expect("askpass config");
                    let pw_dir = guard.private_dir().to_path_buf();

                    // First-attempt execution must succeed deterministically with zero retries
                    // even while sibling threads fork continuously (no Linux ETXTBSY).
                    let output = Command::new(&askpass.program)
                        .env(ASKPASS_SECRET_FILE_ENV, &askpass.secret_file)
                        .output()
                        .unwrap_or_else(|err| {
                            panic!(
                                "first-attempt askpass execution failed on worker {worker_idx} iter {iter}: {err}"
                            )
                        });
                    assert!(output.status.success(), "{output:?}");
                    assert_eq!(
                        String::from_utf8(output.stdout).unwrap(),
                        format!("{expected}\n")
                    );

                    drop(guard);
                    assert!(!askpass.program.exists());
                    assert!(!askpass.secret_file.exists());
                    assert!(!pw_dir.exists());
                }
            }));
        }

        for handle in worker_handles {
            handle.join().expect("askpass worker thread panicked");
        }
        stop.store(true, Ordering::Release);
        for handle in fork_handles {
            handle.join().expect("fork-storm thread panicked");
        }
    }
}
