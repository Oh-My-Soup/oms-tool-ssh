//! Handle-relative confined filesystem access, strict owner-private permission verification,
//! symlink/junction ancestry rejection, and private OS file locking backing
//! [`SshHostConfigWriter`](super::SshHostConfigWriter).

use std::{
    fs::{self, File, TryLockError},
    io::{self, Read as _},
    path::{Component, Path, PathBuf},
};
#[cfg(unix)]
use std::{
    os::unix::fs::{MetadataExt as _, PermissionsExt as _},
    process,
    sync::atomic::{AtomicU64, Ordering},
};

use oms_platform_fs_safe::{
    ConfinedRoot, EntryKind, FsSafeError, is_reserved_metadata_component, validate_relative_path,
};
use oms_platform_user::private;

use super::SshConfigWriterError;
#[cfg(target_os = "macos")]
use crate::security::macos_acl::{MacOsAclError, MacOsEntryKind, verify_owner_private_macos_acl};
use crate::security::validate_no_control_chars;

/// Maximum attempts to open or atomically initialize the confined lockfile when racing with a
/// concurrent first writer before treating repeated disappearance as hostile replacement.
const MAX_LOCK_ACQUIRE_ATTEMPTS: usize = 4;

#[cfg(unix)]
static NEXT_TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// RAII guard holding an OS file lock on the confined sibling lockfile for `ssh.json`.
pub(super) struct ConfigLockGuard {
    file: File,
}

impl Drop for ConfigLockGuard {
    fn drop(&mut self) {
        drop(self.file.unlock());
    }
}

/// RAII cleanup guard for a single-component temporary seed file inside a [`ConfinedRoot`].
#[cfg(unix)]
struct ConfinedSeedGuard<'dir> {
    dir: &'dir ConfinedRoot,
    name: String,
    armed: bool,
}

#[cfg(unix)]
impl<'dir> ConfinedSeedGuard<'dir> {
    const fn new(dir: &'dir ConfinedRoot, name: String) -> Self {
        Self {
            dir,
            name,
            armed: true,
        }
    }

    const fn defuse(&mut self) {
        self.armed = false;
    }
}

#[cfg(unix)]
impl Drop for ConfinedSeedGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        drop(self.dir.remove_file(&self.name));
    }
}

/// Open handle to the verified owner-private directory containing `ssh.json` and its sibling
/// lockfile.
///
/// Once opened, every lock, read, temporary file creation, sync, atomic rename, and directory
/// sync executes strictly handle-relative through [`ConfinedRoot`] without touching ambient paths.
pub(super) struct ConfinedConfigDir {
    dir: ConfinedRoot,
    leaf_name: String,
    lock_name: String,
    target_display_path: PathBuf,
    lock_display_path: PathBuf,
}

impl ConfinedConfigDir {
    /// Open an existing verified owner-private directory containing `relative_path` beneath
    /// `root_dir`, returning `Ok(None)` if `root_dir` or any intermediate directory does not
    /// exist yet.
    pub(super) fn open_existing(
        root_dir: &Path,
        relative_path: &str,
    ) -> Result<Option<Self>, SshConfigWriterError> {
        Self::open_impl(root_dir, relative_path, false)
    }

    /// Open (or privately create when missing) the verified owner-private directory containing
    /// `relative_path` beneath `root_dir`.
    ///
    /// Rejects any existing root or intermediate directory whose ownership or permissions are not
    /// strictly owner-private, without modifying unsafe legacy roots.
    pub(super) fn open_or_create(
        root_dir: &Path,
        relative_path: &str,
    ) -> Result<Self, SshConfigWriterError> {
        Self::open_impl(root_dir, relative_path, true)?.ok_or_else(|| SshConfigWriterError::Io {
            operation: "create private config directory",
            detail: "config directory was unexpectedly absent after creation".to_owned(),
        })
    }

    fn open_impl(
        root_dir: &Path,
        relative_path: &str,
        create_if_missing: bool,
    ) -> Result<Option<Self>, SshConfigWriterError> {
        let (parent_components, leaf_name, lock_name) = split_config_components(relative_path)?;
        validate_ancestor_chain(root_dir)?;

        match fs::symlink_metadata(root_dir) {
            Ok(_) => verify_owner_private_dir(root_dir)?,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if !create_if_missing {
                    return Ok(None);
                }
                create_missing_private_dirs(root_dir)?;
                verify_owner_private_dir(root_dir)?;
            }
            Err(err) => {
                return Err(SshConfigWriterError::Io {
                    operation: "inspect config parent directory",
                    detail: err.to_string(),
                });
            }
        }

        let root = ConfinedRoot::open(root_dir).map_err(|err| map_fs_safe_error(err, root_dir))?;
        let mut target_dir_path = root_dir.to_path_buf();

        if !parent_components.is_empty() {
            let mut rel_prefix = String::new();
            for component in &parent_components {
                if !rel_prefix.is_empty() {
                    rel_prefix.push('/');
                }
                rel_prefix.push_str(component);
                target_dir_path.push(component);

                match root.stat_entry(&rel_prefix) {
                    Ok(info) if info.kind == EntryKind::Directory => {
                        verify_owner_private_dir(&target_dir_path)?;
                    }
                    Ok(info) if info.kind == EntryKind::Symlink => {
                        return Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
                            path: target_dir_path.display().to_string(),
                            reason: "config subdirectory is a symlink".to_owned(),
                        });
                    }
                    Ok(info) => {
                        return Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
                            path: target_dir_path.display().to_string(),
                            reason: format!("expected directory, found {:?}", info.kind),
                        });
                    }
                    Err(FsSafeError::NotFound { .. }) => {
                        if !create_if_missing {
                            return Ok(None);
                        }
                        private::create_dir_all(&target_dir_path).map_err(|err| {
                            map_private_fs_error(
                                &err,
                                "create private config subdirectory",
                                &target_dir_path,
                            )
                        })?;
                        verify_owner_private_dir(&target_dir_path)?;
                        let info = root
                            .stat_entry(&rel_prefix)
                            .map_err(|err| map_fs_safe_error(err, &target_dir_path))?;
                        if info.kind != EntryKind::Directory {
                            return Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
                                path: target_dir_path.display().to_string(),
                                reason: format!("expected directory, found {:?}", info.kind),
                            });
                        }
                    }
                    Err(err) => return Err(map_fs_safe_error(err, &target_dir_path)),
                }
            }
        }

        let target_dir_root = if parent_components.is_empty() {
            root
        } else {
            validate_ancestor_chain(&target_dir_path)?;
            verify_owner_private_dir(&target_dir_path)?;
            ConfinedRoot::open(&target_dir_path)
                .map_err(|err| map_fs_safe_error(err, &target_dir_path))?
        };

        let target_display_path = target_dir_path.join(&leaf_name);
        let lock_display_path = target_dir_path.join(&lock_name);

        #[cfg(target_os = "macos")]
        {
            verify_existing_macos_entry_private(
                &target_dir_root,
                &leaf_name,
                &target_display_path,
                "target ssh.json",
            )?;
            verify_existing_macos_entry_private(
                &target_dir_root,
                &lock_name,
                &lock_display_path,
                "config lockfile",
            )?;
        }

        #[cfg(windows)]
        {
            verify_existing_windows_entry_private(
                &target_dir_root,
                &leaf_name,
                &target_display_path,
                "target ssh.json",
            )?;
            verify_existing_windows_entry_private(
                &target_dir_root,
                &lock_name,
                &lock_display_path,
                "config lockfile",
            )?;
        }

        Ok(Some(Self {
            dir: target_dir_root,
            leaf_name,
            lock_name,
            target_display_path,
            lock_display_path,
        }))
    }

    /// Check handle-relatively whether the target `ssh.json` exists as a regular file, failing
    /// closed on symlinks or non-regular entries.
    pub(super) fn target_exists_regular(&self) -> Result<bool, SshConfigWriterError> {
        match self.dir.stat_entry(&self.leaf_name) {
            Ok(info) if info.kind == EntryKind::File => Ok(true),
            Ok(info) if info.kind == EntryKind::Symlink => {
                Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
                    path: self.target_display_path.display().to_string(),
                    reason: "target ssh.json path is a symlink".to_owned(),
                })
            }
            Ok(info) => Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
                path: self.target_display_path.display().to_string(),
                reason: format!("target ssh.json is not a regular file ({:?})", info.kind),
            }),
            Err(FsSafeError::NotFound { .. }) => Ok(false),
            Err(err) => Err(map_fs_safe_error(err, &self.target_display_path)),
        }
    }

    /// Acquire a shared OS lock on the confined sibling lockfile when present, strictly through
    /// the open confined directory handle.
    pub(super) fn try_acquire_shared_lock(
        &self,
    ) -> Result<Option<ConfigLockGuard>, SshConfigWriterError> {
        let file = match self.dir.open_file_readonly(&self.lock_name) {
            Ok(handle) => handle,
            Err(FsSafeError::NotFound { .. }) => return Ok(None),
            Err(err) => return Err(map_fs_safe_error(err, &self.lock_display_path)),
        };

        verify_opened_private_file(&file, &self.lock_display_path, "config lockfile")?;
        file.lock_shared().map_err(|err| SshConfigWriterError::Io {
            operation: "acquire shared ssh.json lock",
            detail: err.to_string(),
        })?;
        verify_locked_file_identity(&self.dir, &self.lock_name, &self.lock_display_path, &file)?;

        Ok(Some(ConfigLockGuard { file }))
    }

    /// Acquire an exclusive OS lock on the confined sibling lockfile, creating it privately and
    /// atomically (handle-relative) if absent, and verifying identity after locking so lockfile
    /// replacement fails closed.
    pub(super) fn acquire_exclusive_lock(&self) -> Result<ConfigLockGuard, SshConfigWriterError> {
        self.acquire_exclusive_lock_inner(|| {})
    }

    #[cfg(test)]
    pub(super) fn acquire_exclusive_lock_with_hook<HookFn>(
        &self,
        before_lock: HookFn,
    ) -> Result<ConfigLockGuard, SshConfigWriterError>
    where
        HookFn: FnOnce(),
    {
        self.acquire_exclusive_lock_inner(before_lock)
    }

    fn acquire_exclusive_lock_inner<HookFn>(
        &self,
        before_lock: HookFn,
    ) -> Result<ConfigLockGuard, SshConfigWriterError>
    where
        HookFn: FnOnce(),
    {
        let mut hook = Some(before_lock);
        for _ in 0..MAX_LOCK_ACQUIRE_ATTEMPTS {
            match self.dir.open_file_readonly(&self.lock_name) {
                Ok(file) => {
                    verify_opened_private_file(&file, &self.lock_display_path, "config lockfile")?;
                    if let Some(callback) = hook.take() {
                        callback();
                    }
                    file.lock().map_err(|err| SshConfigWriterError::Io {
                        operation: "acquire exclusive ssh.json lock",
                        detail: err.to_string(),
                    })?;
                    verify_locked_file_identity(
                        &self.dir,
                        &self.lock_name,
                        &self.lock_display_path,
                        &file,
                    )?;
                    return Ok(ConfigLockGuard { file });
                }
                Err(FsSafeError::NotFound { .. }) => {
                    self.create_private_lockfile_if_absent()?;
                }
                Err(err) => return Err(map_fs_safe_error(err, &self.lock_display_path)),
            }
        }

        Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
            path: self.lock_display_path.display().to_string(),
            reason: "config lockfile disappeared repeatedly during lock acquisition".to_owned(),
        })
    }

    /// Read at most `max_bytes` from `ssh.json` strictly through the open confined directory
    /// handle, verifying trusted owner-private permissions on the opened descriptor before reading.
    pub(super) fn read_target_bounded(
        &self,
        max_bytes: usize,
    ) -> Result<Option<(Vec<u8>, bool)>, SshConfigWriterError> {
        let file = match self.dir.open_file_readonly(&self.leaf_name) {
            Ok(handle) => handle,
            Err(FsSafeError::NotFound { .. }) => return Ok(None),
            Err(err) => return Err(map_fs_safe_error(err, &self.target_display_path)),
        };

        verify_opened_private_file(&file, &self.target_display_path, "ssh.json")?;

        let read_cap = u64::try_from(max_bytes)
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        let mut bytes = Vec::with_capacity(max_bytes.min(64 * 1024));
        file.take(read_cap)
            .read_to_end(&mut bytes)
            .map_err(|err| SshConfigWriterError::Io {
                operation: "read ssh.json",
                detail: err.to_string(),
            })?;

        let truncated = bytes.len() > max_bytes;
        if truncated {
            bytes.truncate(max_bytes);
        }
        Ok(Some((bytes, truncated)))
    }

    /// Atomically write `content` to `ssh.json` strictly through the open confined directory
    /// handle with `0o600` (Unix) / inherited owner-only ACL (Windows) permissions, durable temp
    /// sync, atomic rename, and directory sync.
    pub(super) fn write_target_atomic_private(
        &self,
        content: &[u8],
    ) -> Result<(), SshConfigWriterError> {
        match self.dir.open_file_readonly(&self.leaf_name) {
            Ok(existing) => {
                verify_opened_private_file(&existing, &self.target_display_path, "ssh.json")?;
                #[cfg(unix)]
                let exact_private_mode = {
                    let meta = existing
                        .metadata()
                        .map_err(|err| SshConfigWriterError::Io {
                            operation: "inspect existing ssh.json permissions",
                            detail: err.to_string(),
                        })?;
                    (meta.mode() & 0o777) == 0o600
                };
                drop(existing);

                #[cfg(unix)]
                if !exact_private_mode {
                    return self.write_unix_private_via_seed(content, true);
                }

                self.dir
                    .write_file_atomic(&self.leaf_name, content, false, true)
                    .map_err(|err| map_fs_safe_error(err, &self.target_display_path))
            }
            Err(FsSafeError::NotFound { .. }) => {
                #[cfg(unix)]
                {
                    self.write_unix_private_via_seed(content, false)
                }
                #[cfg(not(unix))]
                {
                    self.dir
                        .write_file_atomic(&self.leaf_name, content, false, false)
                        .map_err(|err| map_fs_safe_error(err, &self.target_display_path))
                }
            }
            Err(err) => Err(map_fs_safe_error(err, &self.target_display_path)),
        }
    }

    /// Create the sibling lockfile privately without replacing an existing lockfile inode.
    fn create_private_lockfile_if_absent(&self) -> Result<(), SshConfigWriterError> {
        #[cfg(unix)]
        {
            let seed_name = next_seed_name("lock-init");
            self.dir
                .write_file_atomic(&seed_name, b"", false, false)
                .map_err(|err| map_fs_safe_error(err, &self.lock_display_path))?;
            let mut guard = ConfinedSeedGuard::new(&self.dir, seed_name);

            let seed_file = self
                .dir
                .open_file_readonly(&guard.name)
                .map_err(|err| map_fs_safe_error(err, &self.lock_display_path))?;
            seed_file
                .set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|err| SshConfigWriterError::Io {
                    operation: "set private 0600 mode on ssh.json lockfile",
                    detail: err.to_string(),
                })?;
            drop(seed_file);

            match self
                .dir
                .rename_file(&guard.name, &self.lock_name, false, false)
            {
                Ok(()) => {
                    guard.defuse();
                    Ok(())
                }
                Err(FsSafeError::AlreadyExists { .. }) => Ok(()),
                Err(err) => Err(map_fs_safe_error(err, &self.lock_display_path)),
            }
        }

        #[cfg(not(unix))]
        {
            match self
                .dir
                .write_file_atomic(&self.lock_name, b"", false, false)
            {
                Ok(()) | Err(FsSafeError::AlreadyExists { .. }) => Ok(()),
                Err(err) => Err(map_fs_safe_error(err, &self.lock_display_path)),
            }
        }
    }

    /// Publish `content` with exact `0o600` mode on Unix without ever writing config bytes to a
    /// non-private mode: an empty seed file is `fchmod(0o600)`'d via its open fd, populated
    /// atomically through `ConfinedRoot::write_file_atomic` (which preserves `0o600` from the
    /// seed's mode before writing any bytes), and atomically renamed into `leaf_name`.
    #[cfg(unix)]
    fn write_unix_private_via_seed(
        &self,
        content: &[u8],
        overwrite_target: bool,
    ) -> Result<(), SshConfigWriterError> {
        let seed_name = next_seed_name("cfg-seed");
        self.dir
            .write_file_atomic(&seed_name, b"", false, false)
            .map_err(|err| map_fs_safe_error(err, &self.target_display_path))?;
        let mut guard = ConfinedSeedGuard::new(&self.dir, seed_name);

        let seed_file = self
            .dir
            .open_file_readonly(&guard.name)
            .map_err(|err| map_fs_safe_error(err, &self.target_display_path))?;
        seed_file
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|err| SshConfigWriterError::Io {
                operation: "set private 0600 mode on ssh.json staging file",
                detail: err.to_string(),
            })?;
        drop(seed_file);

        self.dir
            .write_file_atomic(&guard.name, content, false, true)
            .map_err(|err| map_fs_safe_error(err, &self.target_display_path))?;
        self.dir
            .rename_file(&guard.name, &self.leaf_name, false, overwrite_target)
            .map_err(|err| map_fs_safe_error(err, &self.target_display_path))?;
        guard.defuse();
        Ok(())
    }
}

#[cfg(unix)]
fn next_seed_name(tag: &str) -> String {
    let seq = NEXT_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    format!(".ssh-{tag}-{}-{seq}", process::id())
}

pub(super) fn split_config_components(
    relative_path: &str,
) -> Result<(Vec<String>, String, String), SshConfigWriterError> {
    let mut components = validate_relative_path(relative_path).map_err(|err| {
        SshConfigWriterError::SymlinkOrEscapeBlocked {
            path: relative_path.to_owned(),
            reason: err.to_string(),
        }
    })?;
    let leaf_name =
        components
            .pop()
            .ok_or_else(|| SshConfigWriterError::SymlinkOrEscapeBlocked {
                path: relative_path.to_owned(),
                reason: "config path has no filename".to_owned(),
            })?;
    if is_reserved_metadata_component(&leaf_name) {
        return Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
            path: relative_path.to_owned(),
            reason: format!("config filename `{leaf_name}` uses a reserved metadata name"),
        });
    }

    let preferred_lock = format!(".{leaf_name}.lock");
    let lock_name = if is_reserved_metadata_component(&preferred_lock)
        || validate_relative_path(&preferred_lock).is_err()
    {
        format!(".lock-{leaf_name}")
    } else {
        preferred_lock
    };
    validate_relative_path(&lock_name).map_err(|err| {
        SshConfigWriterError::SymlinkOrEscapeBlocked {
            path: lock_name.clone(),
            reason: err.to_string(),
        }
    })?;
    if is_reserved_metadata_component(&lock_name) {
        return Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
            path: lock_name,
            reason: "derived lockfile name uses a reserved metadata name".to_owned(),
        });
    }

    Ok((components, leaf_name, lock_name))
}

fn verify_owner_private_dir(dir: &Path) -> Result<(), SshConfigWriterError> {
    let meta = fs::symlink_metadata(dir).map_err(|err| SshConfigWriterError::Io {
        operation: "inspect config directory permissions",
        detail: err.to_string(),
    })?;
    if meta.file_type().is_symlink() {
        return Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
            path: dir.display().to_string(),
            reason: "config directory is a symlink or junction".to_owned(),
        });
    }
    if !meta.is_dir() {
        return Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
            path: dir.display().to_string(),
            reason: "config path is not a directory".to_owned(),
        });
    }
    private::check_private(dir)
        .map_err(|err| map_private_fs_error(&err, "verify owner-private config directory", dir))?;
    #[cfg(target_os = "macos")]
    {
        let expected_uid = oms_platform_user::unix::effective_user_id();
        verify_owner_private_macos_acl(
            dir,
            MacOsEntryKind::Directory,
            expected_uid,
            meta.dev(),
            meta.ino(),
        )
        .map_err(|err| {
            map_macos_acl_config_error(&err, "verify macOS extended ACL on config directory", dir)
        })?;
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn verify_existing_macos_entry_private(
    dir: &ConfinedRoot,
    entry_name: &str,
    display_path: &Path,
    label: &'static str,
) -> Result<(), SshConfigWriterError> {
    let file = match dir.open_file_readonly(entry_name) {
        Ok(handle) => handle,
        Err(FsSafeError::NotFound { .. }) => return Ok(()),
        Err(err) => return Err(map_fs_safe_error(err, display_path)),
    };
    verify_opened_private_file(&file, display_path, label)?;
    let meta = file.metadata().map_err(|err| SshConfigWriterError::Io {
        operation: "inspect opened ssh config descriptor for macOS ACL check",
        detail: err.to_string(),
    })?;
    let expected_uid = oms_platform_user::unix::effective_user_id();
    verify_owner_private_macos_acl(
        display_path,
        MacOsEntryKind::RegularFile,
        expected_uid,
        meta.dev(),
        meta.ino(),
    )
    .map_err(|err| {
        map_macos_acl_config_error(
            &err,
            "verify macOS extended ACL on ssh config entry",
            display_path,
        )
    })
}

#[cfg(target_os = "macos")]
fn map_macos_acl_config_error(
    error: &MacOsAclError,
    operation: &'static str,
    path: &Path,
) -> SshConfigWriterError {
    match error {
        MacOsAclError::IdentityMismatch(_) => SshConfigWriterError::SymlinkOrEscapeBlocked {
            path: path.display().to_string(),
            reason: error.to_string(),
        },
        MacOsAclError::PermissiveAcl(_) => SshConfigWriterError::InsecurePermissions {
            path: path.display().to_string(),
            reason: error.to_string(),
        },
        MacOsAclError::InspectionFailed(_) => SshConfigWriterError::Io {
            operation,
            detail: error.to_string(),
        },
    }
}

#[cfg(windows)]
fn verify_existing_windows_entry_private(
    dir: &ConfinedRoot,
    entry_name: &str,
    display_path: &Path,
    label: &'static str,
) -> Result<(), SshConfigWriterError> {
    match dir.stat_entry(entry_name) {
        Ok(info) if info.kind == EntryKind::File => {
            private::check_private(display_path).map_err(|err| {
                map_private_fs_error(&err, "verify owner-private ssh config entry", display_path)
            })?;
            Ok(())
        }
        Ok(info) if info.kind == EntryKind::Symlink => {
            Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
                path: display_path.display().to_string(),
                reason: format!("{label} is a symlink or junction"),
            })
        }
        Ok(info) => Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
            path: display_path.display().to_string(),
            reason: format!("{label} is not a regular file ({:?})", info.kind),
        }),
        Err(FsSafeError::NotFound { .. }) => Ok(()),
        Err(err) => Err(map_fs_safe_error(err, display_path)),
    }
}

fn verify_opened_private_file(
    file: &File,
    display_path: &Path,
    label: &'static str,
) -> Result<(), SshConfigWriterError> {
    let meta = file.metadata().map_err(|err| SshConfigWriterError::Io {
        operation: "inspect opened ssh config descriptor",
        detail: err.to_string(),
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
            path: display_path.display().to_string(),
            reason: format!("opened {label} descriptor is not a regular file"),
        });
    }

    #[cfg(unix)]
    {
        let expected_uid = oms_platform_user::unix::effective_user_id();
        if meta.uid() != expected_uid {
            return Err(SshConfigWriterError::InsecurePermissions {
                path: display_path.display().to_string(),
                reason: format!(
                    "{label} belongs to user {}, expected effective user {expected_uid}",
                    meta.uid()
                ),
            });
        }
        if meta.mode() & 0o077 != 0 {
            return Err(SshConfigWriterError::InsecurePermissions {
                path: display_path.display().to_string(),
                reason: format!(
                    "{label} has group/other permissions ({:#05o}); must be owner-private (0600)",
                    meta.mode() & 0o777
                ),
            });
        }
        if meta.mode() & 0o6000 != 0 {
            return Err(SshConfigWriterError::InsecurePermissions {
                path: display_path.display().to_string(),
                reason: format!("{label} must not have setuid/setgid mode bits"),
            });
        }
        if meta.nlink() != 1 {
            return Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
                path: display_path.display().to_string(),
                reason: format!(
                    "{label} must have exactly one hard link (found {})",
                    meta.nlink()
                ),
            });
        }
    }

    Ok(())
}

fn verify_locked_file_identity(
    dir: &ConfinedRoot,
    lock_name: &str,
    lock_display_path: &Path,
    locked_file: &File,
) -> Result<(), SshConfigWriterError> {
    let probe = dir
        .open_file_readonly(lock_name)
        .map_err(|err| map_fs_safe_error(err, lock_display_path))?;
    verify_opened_private_file(&probe, lock_display_path, "config lockfile")?;

    let locked_meta = locked_file
        .metadata()
        .map_err(|err| SshConfigWriterError::Io {
            operation: "inspect locked ssh.json lockfile descriptor",
            detail: err.to_string(),
        })?;
    if !locked_meta.is_file() {
        return Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
            path: lock_display_path.display().to_string(),
            reason: "locked config lockfile descriptor is not a regular file".to_owned(),
        });
    }

    #[cfg(unix)]
    {
        let probe_meta = probe.metadata().map_err(|err| SshConfigWriterError::Io {
            operation: "inspect confined ssh.json lockfile probe descriptor",
            detail: err.to_string(),
        })?;
        if locked_meta.dev() != probe_meta.dev() || locked_meta.ino() != probe_meta.ino() {
            return Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
                path: lock_display_path.display().to_string(),
                reason: "config lockfile changed identity during lock acquisition".to_owned(),
            });
        }
        if locked_meta.nlink() != 1 || probe_meta.nlink() != 1 {
            return Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
                path: lock_display_path.display().to_string(),
                reason: "config lockfile was unlinked or hard-linked during lock acquisition"
                    .to_owned(),
            });
        }
    }

    // Confirm on both Unix and Windows that a fresh handle opened from the confined directory
    // contends with the OS lock held by `locked_file`; if an attacker replaced the lock entry
    // with a distinct unlocked file, `try_lock()` succeeds instead of returning `WouldBlock`.
    match probe.try_lock() {
        Err(TryLockError::WouldBlock) => Ok(()),
        Ok(()) => {
            drop(probe.unlock());
            Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
                path: lock_display_path.display().to_string(),
                reason:
                    "config lockfile was replaced with an unlocked file during lock acquisition"
                        .to_owned(),
            })
        }
        Err(TryLockError::Error(err)) => Err(SshConfigWriterError::Io {
            operation: "verify ssh.json lockfile contention",
            detail: err.to_string(),
        }),
    }
}

fn create_missing_private_dirs(root_dir: &Path) -> Result<(), SshConfigWriterError> {
    let mut prefix = PathBuf::new();
    for component in root_dir.components() {
        prefix.push(component.as_os_str());
        if matches!(component, Component::RootDir | Component::Prefix(_)) {
            continue;
        }
        if cfg!(target_os = "macos") && matches!(prefix.to_str(), Some("/tmp" | "/var" | "/etc")) {
            continue;
        }
        match fs::symlink_metadata(&prefix) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
                        path: prefix.display().to_string(),
                        reason: "ancestor path is a symlink or non-directory".to_owned(),
                    });
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                private::create_dir_all(&prefix).map_err(|create_err| {
                    map_private_fs_error(&create_err, "create private config directory", &prefix)
                })?;
                verify_owner_private_dir(&prefix)?;
            }
            Err(err) => {
                return Err(SshConfigWriterError::Io {
                    operation: "inspect config directory ancestry",
                    detail: err.to_string(),
                });
            }
        }
    }
    Ok(())
}

pub(super) fn validate_no_parent_traversal(path: &Path) -> Result<(), SshConfigWriterError> {
    if let Some(text) = path.to_str() {
        validate_no_control_chars(text, "config_path")
            .map_err(|err| SshConfigWriterError::OptionInjectionBlocked(err.to_string()))?;
    }
    for component in path.components() {
        if matches!(component, Component::ParentDir) {
            return Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
                path: path.display().to_string(),
                reason: "parent directory traversal (`..`) is not allowed".to_owned(),
            });
        }
    }
    Ok(())
}

fn validate_ancestor_chain(dir: &Path) -> Result<(), SshConfigWriterError> {
    let mut prefix = PathBuf::new();
    for component in dir.components() {
        prefix.push(component.as_os_str());
        if matches!(component, Component::RootDir | Component::Prefix(_)) {
            continue;
        }
        if cfg!(target_os = "macos") && matches!(prefix.to_str(), Some("/tmp" | "/var" | "/etc")) {
            continue;
        }
        match fs::symlink_metadata(&prefix) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
                        path: prefix.display().to_string(),
                        reason: "ancestor directory is a symlink or junction".to_owned(),
                    });
                }
                if !meta.is_dir() {
                    return Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
                        path: prefix.display().to_string(),
                        reason: "ancestor path is not a directory".to_owned(),
                    });
                }
                #[cfg(unix)]
                {
                    let mode = meta.mode();
                    if (mode & 0o002 != 0) && (mode & 0o1000 == 0) {
                        return Err(SshConfigWriterError::InsecurePermissions {
                            path: prefix.display().to_string(),
                            reason: format!(
                                "ancestor directory is world-writable without sticky bit ({:#05o})",
                                mode & 0o7777
                            ),
                        });
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                break;
            }
            Err(err) => {
                return Err(SshConfigWriterError::Io {
                    operation: "inspect config directory ancestry",
                    detail: err.to_string(),
                });
            }
        }
    }
    Ok(())
}

pub(super) fn map_fs_safe_error(error: FsSafeError, path: &Path) -> SshConfigWriterError {
    match error {
        FsSafeError::SymlinkBlocked { .. }
        | FsSafeError::PathEscape { .. }
        | FsSafeError::PathTraversal { .. }
        | FsSafeError::AbsolutePathNotAllowed { .. }
        | FsSafeError::ReservedMetadataPath { .. }
        | FsSafeError::InvalidPath { .. }
        | FsSafeError::NotARegularFile { .. }
        | FsSafeError::NotADirectory { .. } => SshConfigWriterError::SymlinkOrEscapeBlocked {
            path: path.display().to_string(),
            reason: error.to_string(),
        },
        FsSafeError::PermissionDenied { .. } => SshConfigWriterError::InsecurePermissions {
            path: path.display().to_string(),
            reason: error.to_string(),
        },
        other => SshConfigWriterError::Io {
            operation: "confined filesystem access",
            detail: other.to_string(),
        },
    }
}

pub(super) fn map_private_fs_error(
    error: &io::Error,
    operation: &'static str,
    path: &Path,
) -> SshConfigWriterError {
    if error.kind() == io::ErrorKind::InvalidInput
        || error.kind() == io::ErrorKind::NotADirectory
        || error.to_string().contains("symlink")
    {
        SshConfigWriterError::SymlinkOrEscapeBlocked {
            path: path.display().to_string(),
            reason: error.to_string(),
        }
    } else if error.kind() == io::ErrorKind::PermissionDenied {
        SshConfigWriterError::InsecurePermissions {
            path: path.display().to_string(),
            reason: error.to_string(),
        }
    } else {
        SshConfigWriterError::Io {
            operation,
            detail: error.to_string(),
        }
    }
}
