//! Confined filesystem traversal, symlink ancestry rejection, and private OS file locking
//! helpers backing [`SshHostConfigWriter`](super::SshHostConfigWriter).

use std::{
    fs::{self, File},
    io,
    path::{Component, Path, PathBuf},
};

use oms_platform_fs_safe::{ConfinedRoot, EntryKind, FsSafeError, validate_relative_path};
use oms_platform_user::private;

use super::SshConfigWriterError;
use crate::security::validate_no_control_chars;

/// RAII guard holding an OS file lock on the confined sibling lockfile for `ssh.json`.
pub(super) struct ConfigLockGuard {
    _file: File,
}

pub(super) fn lock_relative_path(relative_path: &str) -> Result<String, SshConfigWriterError> {
    let mut components = validate_relative_path(relative_path).map_err(|err| {
        SshConfigWriterError::SymlinkOrEscapeBlocked {
            path: relative_path.to_owned(),
            reason: err.to_string(),
        }
    })?;
    let leaf = components
        .pop()
        .ok_or_else(|| SshConfigWriterError::SymlinkOrEscapeBlocked {
            path: relative_path.to_owned(),
            reason: "config path has no filename".to_owned(),
        })?;
    components.push(format!(".{leaf}.lock"));
    Ok(components.join("/"))
}

pub(super) fn open_existing_confined_root(
    root_dir: &Path,
) -> Result<Option<ConfinedRoot>, SshConfigWriterError> {
    reject_symlink_in_ancestry(root_dir)?;
    match fs::symlink_metadata(root_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
                    path: root_dir.display().to_string(),
                    reason: "config parent directory is a symlink".to_owned(),
                });
            }
            if !meta.is_dir() {
                return Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
                    path: root_dir.display().to_string(),
                    reason: "config parent path is not a directory".to_owned(),
                });
            }
            let root =
                ConfinedRoot::open(root_dir).map_err(|err| map_fs_safe_error(err, root_dir))?;
            Ok(Some(root))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(SshConfigWriterError::Io {
            operation: "inspect config parent directory",
            detail: err.to_string(),
        }),
    }
}

pub(super) fn check_existing_target_present(
    root: &ConfinedRoot,
    relative_path: &str,
    target_path: &Path,
) -> Result<bool, SshConfigWriterError> {
    match root.stat_entry(relative_path) {
        Ok(info) if info.kind == EntryKind::File => Ok(true),
        Ok(info) if info.kind == EntryKind::Symlink => {
            Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
                path: target_path.display().to_string(),
                reason: "target ssh.json path is a symlink".to_owned(),
            })
        }
        Ok(info) => Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
            path: target_path.display().to_string(),
            reason: format!("target ssh.json is not a regular file ({:?})", info.kind),
        }),
        Err(FsSafeError::NotFound { .. }) => Ok(false),
        Err(err) => Err(map_fs_safe_error(err, target_path)),
    }
}

pub(super) fn ensure_confined_parent_and_target(
    root_dir: &Path,
    relative_path: &str,
) -> Result<(ConfinedRoot, PathBuf), SshConfigWriterError> {
    reject_symlink_in_ancestry(root_dir)?;
    private::create_dir_all(root_dir)
        .map_err(|err| map_private_fs_error(&err, "create private config directory", root_dir))?;

    let root = ConfinedRoot::open(root_dir).map_err(|err| map_fs_safe_error(err, root_dir))?;

    let components = validate_relative_path(relative_path).map_err(|err| {
        SshConfigWriterError::SymlinkOrEscapeBlocked {
            path: relative_path.to_owned(),
            reason: err.to_string(),
        }
    })?;

    if components.len() > 1 {
        let parent_count = components.len().saturating_sub(1);
        let mut rel_prefix = String::new();
        let mut fs_prefix = root_dir.to_path_buf();
        for component in components.iter().take(parent_count) {
            if !rel_prefix.is_empty() {
                rel_prefix.push('/');
            }
            rel_prefix.push_str(component);
            fs_prefix.push(component);
            match root.stat_entry(&rel_prefix) {
                Ok(info) if info.kind == EntryKind::Directory => {}
                Ok(info) if info.kind == EntryKind::Symlink => {
                    return Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
                        path: fs_prefix.display().to_string(),
                        reason: "config subdirectory is a symlink".to_owned(),
                    });
                }
                Ok(info) => {
                    return Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
                        path: fs_prefix.display().to_string(),
                        reason: format!("expected directory, found {:?}", info.kind),
                    });
                }
                Err(FsSafeError::NotFound { .. }) => {
                    private::create_dir_all(&fs_prefix).map_err(|err| {
                        map_private_fs_error(&err, "create private config subdirectory", &fs_prefix)
                    })?;
                }
                Err(err) => return Err(map_fs_safe_error(err, &fs_prefix)),
            }
        }
    }

    let target_path = root_dir.join(relative_path);
    let _present = check_existing_target_present(&root, relative_path, &target_path)?;
    Ok((root, target_path))
}

pub(super) fn try_acquire_shared_lock(
    root: &ConfinedRoot,
    root_dir: &Path,
    relative_path: &str,
) -> Result<Option<ConfigLockGuard>, SshConfigWriterError> {
    let lock_rel = lock_relative_path(relative_path)?;
    let lock_path = root_dir.join(&lock_rel);
    match root.stat_entry(&lock_rel) {
        Ok(info) if info.kind == EntryKind::File => {}
        Ok(info) if info.kind == EntryKind::Symlink => {
            return Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
                path: lock_path.display().to_string(),
                reason: "config lockfile is a symlink".to_owned(),
            });
        }
        Ok(info) => {
            return Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
                path: lock_path.display().to_string(),
                reason: format!("config lockfile is not a regular file ({:?})", info.kind),
            });
        }
        Err(FsSafeError::NotFound { .. }) => return Ok(None),
        Err(err) => return Err(map_fs_safe_error(err, &lock_path)),
    }

    let file = match root.open_file_readonly(&lock_rel) {
        Ok(handle) => handle,
        Err(FsSafeError::NotFound { .. }) => return Ok(None),
        Err(err) => return Err(map_fs_safe_error(err, &lock_path)),
    };
    file.lock_shared().map_err(|err| SshConfigWriterError::Io {
        operation: "acquire shared ssh.json lock",
        detail: err.to_string(),
    })?;
    Ok(Some(ConfigLockGuard { _file: file }))
}

pub(super) fn acquire_exclusive_lock(
    root: &ConfinedRoot,
    root_dir: &Path,
    relative_path: &str,
) -> Result<ConfigLockGuard, SshConfigWriterError> {
    let lock_rel = lock_relative_path(relative_path)?;
    let lock_path = root_dir.join(&lock_rel);
    match root.stat_entry(&lock_rel) {
        Ok(info) if info.kind == EntryKind::File => {}
        Ok(info) if info.kind == EntryKind::Symlink => {
            return Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
                path: lock_path.display().to_string(),
                reason: "config lockfile is a symlink".to_owned(),
            });
        }
        Ok(info) => {
            return Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
                path: lock_path.display().to_string(),
                reason: format!("config lockfile is not a regular file ({:?})", info.kind),
            });
        }
        Err(FsSafeError::NotFound { .. }) => {}
        Err(err) => return Err(map_fs_safe_error(err, &lock_path)),
    }

    let file = private::open_or_create_file(&lock_path)
        .map_err(|err| map_private_fs_error(&err, "open private ssh.json lockfile", &lock_path))?;
    file.lock().map_err(|err| SshConfigWriterError::Io {
        operation: "acquire exclusive ssh.json lock",
        detail: err.to_string(),
    })?;

    verify_locked_regular_file(root, &lock_rel, &lock_path, &file)?;
    Ok(ConfigLockGuard { _file: file })
}

fn verify_locked_regular_file(
    root: &ConfinedRoot,
    lock_rel: &str,
    lock_path: &Path,
    file: &File,
) -> Result<(), SshConfigWriterError> {
    let info = root
        .stat_entry(lock_rel)
        .map_err(|err| map_fs_safe_error(err, lock_path))?;
    if info.kind != EntryKind::File {
        return Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
            path: lock_path.display().to_string(),
            reason: format!("config lockfile is not a regular file ({:?})", info.kind),
        });
    }
    let path_meta = fs::symlink_metadata(lock_path).map_err(|err| SshConfigWriterError::Io {
        operation: "stat ssh.json lockfile",
        detail: err.to_string(),
    })?;
    if path_meta.file_type().is_symlink() || !path_meta.is_file() {
        return Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
            path: lock_path.display().to_string(),
            reason: "config lockfile is a symlink or non-regular file".to_owned(),
        });
    }
    let fd_meta = file.metadata().map_err(|err| SshConfigWriterError::Io {
        operation: "inspect locked ssh.json lockfile descriptor",
        detail: err.to_string(),
    })?;
    if !fd_meta.is_file() {
        return Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
            path: lock_path.display().to_string(),
            reason: "locked ssh.json lockfile descriptor is not a regular file".to_owned(),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if fd_meta.dev() != path_meta.dev() || fd_meta.ino() != path_meta.ino() {
            return Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
                path: lock_path.display().to_string(),
                reason: "config lockfile changed identity during lock acquisition".to_owned(),
            });
        }
        if fd_meta.nlink() != 1 {
            return Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
                path: lock_path.display().to_string(),
                reason: "config lockfile must not have multiple hard links".to_owned(),
            });
        }
    }
    private::check_private(lock_path)
        .map_err(|err| map_private_fs_error(&err, "verify private ssh.json lockfile", lock_path))?;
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

fn reject_symlink_in_ancestry(dir: &Path) -> Result<(), SshConfigWriterError> {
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
                        reason: "ancestor directory is a symlink".to_owned(),
                    });
                }
                if !meta.is_dir() {
                    return Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
                        path: prefix.display().to_string(),
                        reason: "ancestor path is not a directory".to_owned(),
                    });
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
        | FsSafeError::InvalidPath { .. }
        | FsSafeError::NotARegularFile { .. }
        | FsSafeError::NotADirectory { .. } => SshConfigWriterError::SymlinkOrEscapeBlocked {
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
    } else {
        SshConfigWriterError::Io {
            operation,
            detail: error.to_string(),
        }
    }
}
