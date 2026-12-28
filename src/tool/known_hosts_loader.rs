//! Confined, owner-private loader for per-host `ssh.json` `known_hosts_path` trust stores.
//!
//! Verifies ancestor safety, owner-private parent directory ownership/permissions/ACL
//! (including explicit macOS extended-ACL verification via `/bin/ls -ldnePiq`),
//! handle-relative confined opening through [`ConfinedRoot`], opened-handle non-symlink
//! regular-file checks, trusted ownership, private permissions/ACL, and Unix single-link
//! (`nlink == 1`) invariants before reading or trusting any host key.

#[cfg(test)]
mod tests;

#[cfg(unix)]
use std::os::unix::fs::MetadataExt as _;
#[cfg(windows)]
use std::os::windows::fs::MetadataExt as _;
use std::{
    fs::{self, File},
    io::{self, Read as _},
    path::{Component, Path, PathBuf},
};

use oms_platform_fs_safe::{ConfinedRoot, FsSafeError};
use oms_platform_user::private;

#[cfg(any(target_os = "macos", test))]
use crate::security::macos_acl::MacOsAclError;
#[cfg(target_os = "macos")]
use crate::security::macos_acl::{MacOsEntryKind, verify_owner_private_macos_acl};
use crate::{
    error::SshError, known_hosts::KnownHostsStore, security::validate_no_control_chars,
    ssh_config::MAX_SSH_CONFIG_BYTES,
};

/// Windows `FILE_ATTRIBUTE_REPARSE_POINT` bitmask (`0x0400`), covering symlinks, directory
/// junctions, and volume mount points.
#[cfg(windows)]
const WINDOWS_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Platform-specific identity snapshot for detecting parent-directory replacement across open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DirIdentity {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(windows)]
    file_attributes: u32,
    #[cfg(windows)]
    creation_time: u64,
}

/// Load and parse a per-host `ssh.json` `known_hosts_path` through confinement while enforcing
/// strict parent-directory and opened-file ownership, private permissions/ACL (including macOS
/// extended ACLs), non-symlink, and Unix single-link (`nlink == 1`) checks.
pub(super) fn load_confined_known_hosts(raw_path: &str) -> Result<KnownHostsStore, SshError> {
    load_confined_known_hosts_inner(raw_path, || {}, || {})
}

fn load_confined_known_hosts_inner<BeforeOpenFn, BeforeReadFn>(
    raw_path: &str,
    before_confined_open: BeforeOpenFn,
    after_file_open: BeforeReadFn,
) -> Result<KnownHostsStore, SshError>
where
    BeforeOpenFn: FnOnce(),
    BeforeReadFn: FnOnce(),
{
    let (parent_dir, file_name) = resolve_known_hosts_path(raw_path)?;
    validate_ancestor_chain(&parent_dir, raw_path)?;
    let parent_before = verify_owner_private_dir(&parent_dir, raw_path)?;

    before_confined_open();

    let root =
        ConfinedRoot::open(&parent_dir).map_err(|err| map_known_hosts_fs_error(err, raw_path))?;
    let parent_after = verify_owner_private_dir(&parent_dir, raw_path)?;
    if parent_before != parent_after {
        return Err(SshError::CapabilityDenied(format!(
            "refused ssh.json `known_hosts_path` `{raw_path}`: parent directory changed identity during open"
        )));
    }

    let target_path = parent_dir.join(&file_name);
    let file = root
        .open_file_readonly(&file_name)
        .map_err(|err| map_known_hosts_fs_error(err, raw_path))?;

    after_file_open();

    verify_opened_known_hosts_file(&file, &target_path, raw_path)?;

    let parent_post_open = verify_owner_private_dir(&parent_dir, raw_path)?;
    if parent_post_open != parent_before {
        return Err(SshError::CapabilityDenied(format!(
            "refused ssh.json `known_hosts_path` `{raw_path}`: parent directory changed identity while opening file"
        )));
    }

    let read_cap = u64::try_from(MAX_SSH_CONFIG_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut bytes = Vec::with_capacity(MAX_SSH_CONFIG_BYTES.min(64 * 1024));
    file.take(read_cap).read_to_end(&mut bytes).map_err(|err| {
        SshError::Transport(format!(
            "cannot read ssh.json `known_hosts_path` `{raw_path}`: {err}"
        ))
    })?;
    if bytes.len() > MAX_SSH_CONFIG_BYTES {
        return Err(SshError::InvalidArgument(format!(
            "ssh.json `known_hosts_path` `{raw_path}` exceeds {MAX_SSH_CONFIG_BYTES} byte limit"
        )));
    }
    let content = String::from_utf8(bytes).map_err(|err| {
        SshError::InvalidArgument(format!(
            "ssh.json `known_hosts_path` `{raw_path}` is not valid UTF-8: {err}"
        ))
    })?;
    KnownHostsStore::parse_user_known_hosts(&content)
}

fn resolve_known_hosts_path(raw_path: &str) -> Result<(PathBuf, String), SshError> {
    validate_no_control_chars(raw_path, "known_hosts_path")?;
    if raw_path.is_empty() {
        return Err(SshError::InvalidArgument(
            "ssh.json `known_hosts_path` must not be empty".to_owned(),
        ));
    }
    if raw_path.ends_with('/') || raw_path.ends_with('\\') {
        return Err(SshError::InvalidArgument(format!(
            "ssh.json `known_hosts_path` `{raw_path}` must point to a file, not a directory"
        )));
    }
    let expanded_path = if let Some(tail) = raw_path.strip_prefix("~/") {
        let home = oms_platform_user::home_dir().ok_or_else(|| {
            SshError::InvalidArgument(
                "cannot resolve `~/` in ssh.json `known_hosts_path`: home directory unavailable"
                    .to_owned(),
            )
        })?;
        home.join(tail)
    } else {
        PathBuf::from(raw_path)
    };
    if expanded_path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(SshError::CapabilityDenied(format!(
            "parent traversal is forbidden in ssh.json `known_hosts_path` `{raw_path}`"
        )));
    }

    let anchored_path = if expanded_path.is_absolute() {
        expanded_path
    } else {
        std::env::current_dir()
            .map_err(|err| {
                SshError::Transport(format!(
                    "cannot resolve relative ssh.json `known_hosts_path` `{raw_path}`: {err}"
                ))
            })?
            .join(expanded_path)
    };
    let file_name = anchored_path
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty() && *name != "." && *name != "..")
        .ok_or_else(|| {
            SshError::InvalidArgument(format!(
                "ssh.json `known_hosts_path` `{raw_path}` must end with a UTF-8 filename"
            ))
        })?
        .to_owned();
    let parent_dir = match anchored_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => {
            return Err(SshError::CapabilityDenied(format!(
                "ssh.json `known_hosts_path` `{raw_path}` has no verifiable parent directory"
            )));
        }
    };
    Ok((parent_dir, file_name))
}

fn is_symlink_or_reparse_point(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        meta.file_type().is_symlink()
            || (meta.file_attributes() & WINDOWS_FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn validate_ancestor_chain(parent_dir: &Path, raw_path: &str) -> Result<(), SshError> {
    let mut prefix = PathBuf::new();
    for component in parent_dir.components() {
        if matches!(component, Component::CurDir) {
            continue;
        }
        prefix.push(component.as_os_str());
        if matches!(component, Component::RootDir | Component::Prefix(_)) {
            continue;
        }
        if cfg!(target_os = "macos") && matches!(prefix.to_str(), Some("/tmp" | "/var" | "/etc")) {
            continue;
        }
        let meta = match fs::symlink_metadata(&prefix) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Err(SshError::Transport(format!(
                    "configured ssh.json `known_hosts_path` `{raw_path}` does not exist"
                )));
            }
            Err(err) => {
                return Err(map_private_io_error(
                    &err,
                    "inspect ancestor directory of ssh.json `known_hosts_path`",
                    raw_path,
                ));
            }
        };
        if is_symlink_or_reparse_point(&meta) || !meta.is_dir() {
            return Err(SshError::CapabilityDenied(format!(
                "refused unsafe symlink, junction, or non-directory ancestor `{}` in ssh.json `known_hosts_path` `{raw_path}`",
                prefix.display()
            )));
        }
        #[cfg(unix)]
        {
            let mode = meta.mode();
            if (mode & 0o002 != 0) && (mode & 0o1000 == 0) {
                return Err(SshError::CapabilityDenied(format!(
                    "refused world-writable non-sticky ancestor `{}` ({:#05o}) in ssh.json `known_hosts_path` `{raw_path}`",
                    prefix.display(),
                    mode & 0o7777
                )));
            }
            let expected_uid = oms_platform_user::unix::effective_user_id();
            if meta.uid() != expected_uid && (mode & 0o020 != 0) && (mode & 0o1000 == 0) {
                return Err(SshError::CapabilityDenied(format!(
                    "refused foreign group-writable non-sticky ancestor `{}` ({:#05o}) in ssh.json `known_hosts_path` `{raw_path}`",
                    prefix.display(),
                    mode & 0o7777
                )));
            }
        }
    }
    Ok(())
}

fn verify_owner_private_dir(parent_dir: &Path, raw_path: &str) -> Result<DirIdentity, SshError> {
    let meta = match fs::symlink_metadata(parent_dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(SshError::Transport(format!(
                "configured ssh.json `known_hosts_path` `{raw_path}` does not exist"
            )));
        }
        Err(err) => {
            return Err(map_private_io_error(
                &err,
                "inspect parent directory of ssh.json `known_hosts_path`",
                raw_path,
            ));
        }
    };
    if is_symlink_or_reparse_point(&meta) {
        return Err(SshError::CapabilityDenied(format!(
            "refused symlink or junction parent directory `{}` for ssh.json `known_hosts_path` `{raw_path}`",
            parent_dir.display()
        )));
    }
    if !meta.is_dir() {
        return Err(SshError::CapabilityDenied(format!(
            "parent path `{}` for ssh.json `known_hosts_path` `{raw_path}` is not a directory",
            parent_dir.display()
        )));
    }

    #[cfg(unix)]
    {
        let expected_uid = oms_platform_user::unix::effective_user_id();
        if meta.uid() != expected_uid {
            return Err(SshError::CapabilityDenied(format!(
                "refused parent directory `{}` for ssh.json `known_hosts_path` `{raw_path}`: belongs to user {}, expected effective user {expected_uid}",
                parent_dir.display(),
                meta.uid()
            )));
        }
        if meta.mode() & 0o077 != 0 {
            return Err(SshError::CapabilityDenied(format!(
                "refused parent directory `{}` for ssh.json `known_hosts_path` `{raw_path}`: has group/other permissions ({:#05o}); must be owner-private (0700)",
                parent_dir.display(),
                meta.mode() & 0o777
            )));
        }
        if meta.mode() & 0o6000 != 0 {
            return Err(SshError::CapabilityDenied(format!(
                "refused parent directory `{}` for ssh.json `known_hosts_path` `{raw_path}`: setuid/setgid bits are forbidden",
                parent_dir.display()
            )));
        }
    }

    private::check_private(parent_dir).map_err(|err| {
        map_private_io_error(
            &err,
            "verify owner-private parent directory of ssh.json `known_hosts_path`",
            raw_path,
        )
    })?;

    #[cfg(target_os = "macos")]
    {
        let expected_uid = oms_platform_user::unix::effective_user_id();
        verify_owner_private_macos_acl(
            parent_dir,
            MacOsEntryKind::Directory,
            expected_uid,
            meta.dev(),
            meta.ino(),
        )
        .map_err(|err| {
            map_macos_acl_error(
                &err,
                "verify macOS extended ACL on parent directory of ssh.json `known_hosts_path`",
                parent_dir,
                raw_path,
            )
        })?;
    }

    Ok(DirIdentity {
        #[cfg(unix)]
        dev: meta.dev(),
        #[cfg(unix)]
        ino: meta.ino(),
        #[cfg(windows)]
        file_attributes: meta.file_attributes(),
        #[cfg(windows)]
        creation_time: meta.creation_time(),
    })
}

fn verify_opened_known_hosts_file(
    file: &File,
    target_path: &Path,
    raw_path: &str,
) -> Result<(), SshError> {
    let meta = file.metadata().map_err(|err| {
        SshError::Transport(format!(
            "cannot inspect opened ssh.json `known_hosts_path` `{raw_path}`: {err}"
        ))
    })?;
    if is_symlink_or_reparse_point(&meta) || !meta.is_file() {
        return Err(SshError::CapabilityDenied(format!(
            "refused ssh.json `known_hosts_path` `{raw_path}` (`{}`): opened descriptor is not a regular non-symlink file",
            target_path.display()
        )));
    }

    #[cfg(unix)]
    {
        let expected_uid = oms_platform_user::unix::effective_user_id();
        if meta.uid() != expected_uid {
            return Err(SshError::CapabilityDenied(format!(
                "refused ssh.json `known_hosts_path` `{raw_path}` (`{}`): belongs to user {}, expected effective user {expected_uid}",
                target_path.display(),
                meta.uid()
            )));
        }
        if meta.mode() & 0o077 != 0 {
            return Err(SshError::CapabilityDenied(format!(
                "refused ssh.json `known_hosts_path` `{raw_path}` (`{}`): has group/other permissions ({:#05o}); must be owner-private (0600)",
                target_path.display(),
                meta.mode() & 0o777
            )));
        }
        if meta.mode() & 0o6000 != 0 {
            return Err(SshError::CapabilityDenied(format!(
                "refused ssh.json `known_hosts_path` `{raw_path}` (`{}`): setuid/setgid mode bits are forbidden",
                target_path.display()
            )));
        }
        if meta.nlink() != 1 {
            return Err(SshError::CapabilityDenied(format!(
                "refused ssh.json `known_hosts_path` `{raw_path}` (`{}`): must have exactly one hard link (found {})",
                target_path.display(),
                meta.nlink()
            )));
        }

        #[cfg(target_os = "macos")]
        {
            verify_owner_private_macos_acl(
                target_path,
                MacOsEntryKind::RegularFile,
                expected_uid,
                meta.dev(),
                meta.ino(),
            )
            .map_err(|err| {
                map_macos_acl_error(
                    &err,
                    "verify macOS extended ACL on ssh.json `known_hosts_path`",
                    target_path,
                    raw_path,
                )
            })?;

            let post_meta = file.metadata().map_err(|err| {
                SshError::Transport(format!(
                    "cannot re-inspect opened ssh.json `known_hosts_path` `{raw_path}`: {err}"
                ))
            })?;
            if is_symlink_or_reparse_point(&post_meta)
                || !post_meta.is_file()
                || post_meta.dev() != meta.dev()
                || post_meta.ino() != meta.ino()
                || post_meta.uid() != expected_uid
                || (post_meta.mode() & 0o6077) != 0
                || post_meta.nlink() != 1
            {
                return Err(SshError::CapabilityDenied(format!(
                    "refused ssh.json `known_hosts_path` `{raw_path}` (`{}`): opened descriptor changed identity or permissions during macOS ACL verification",
                    target_path.display()
                )));
            }
        }
    }

    #[cfg(windows)]
    {
        private::check_private(target_path).map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                SshError::CapabilityDenied(format!(
                    "refused ssh.json `known_hosts_path` `{raw_path}` (`{}`): target vanished during ACL verification",
                    target_path.display()
                ))
            } else {
                map_private_io_error(
                    &err,
                    "verify owner-private ACL on ssh.json `known_hosts_path`",
                    raw_path,
                )
            }
        })?;
        let path_meta = fs::symlink_metadata(target_path).map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                SshError::CapabilityDenied(format!(
                    "refused ssh.json `known_hosts_path` `{raw_path}` (`{}`): target vanished during identity verification",
                    target_path.display()
                ))
            } else {
                map_private_io_error(
                    &err,
                    "re-verify ssh.json `known_hosts_path` entry identity",
                    raw_path,
                )
            }
        })?;
        if is_symlink_or_reparse_point(&path_meta)
            || !path_meta.is_file()
            || path_meta.file_attributes() != meta.file_attributes()
            || path_meta.creation_time() != meta.creation_time()
            || path_meta.last_write_time() != meta.last_write_time()
            || path_meta.file_size() != meta.file_size()
        {
            return Err(SshError::CapabilityDenied(format!(
                "refused ssh.json `known_hosts_path` `{raw_path}` (`{}`): target changed identity during ACL verification",
                target_path.display()
            )));
        }
    }

    Ok(())
}

#[cfg(any(target_os = "macos", test))]
fn map_macos_acl_error(
    error: &MacOsAclError,
    operation: &'static str,
    inspected_path: &Path,
    raw_path: &str,
) -> SshError {
    match error {
        MacOsAclError::IdentityMismatch(_) | MacOsAclError::PermissiveAcl(_) => {
            SshError::CapabilityDenied(format!(
                "refused unsafe ssh.json `known_hosts_path` `{raw_path}` (`{}` during {operation}): {error}",
                inspected_path.display()
            ))
        }
        MacOsAclError::InspectionFailed(_) => SshError::Transport(format!(
            "cannot {operation} `{raw_path}` (`{}`): {error}",
            inspected_path.display()
        )),
    }
}

fn map_known_hosts_fs_error(error: FsSafeError, raw_path: &str) -> SshError {
    match error {
        FsSafeError::SymlinkBlocked { .. }
        | FsSafeError::PathEscape { .. }
        | FsSafeError::PathTraversal { .. }
        | FsSafeError::AbsolutePathNotAllowed { .. }
        | FsSafeError::ReservedMetadataPath { .. }
        | FsSafeError::InvalidPath { .. }
        | FsSafeError::NotARegularFile { .. }
        | FsSafeError::NotADirectory { .. }
        | FsSafeError::PermissionDenied { .. } => SshError::CapabilityDenied(format!(
            "refused unsafe ssh.json `known_hosts_path` `{raw_path}`: {error}"
        )),
        FsSafeError::NotFound { .. } => SshError::Transport(format!(
            "configured ssh.json `known_hosts_path` `{raw_path}` does not exist"
        )),
        other => SshError::Transport(format!(
            "cannot read ssh.json `known_hosts_path` `{raw_path}`: {other}"
        )),
    }
}

fn map_private_io_error(error: &io::Error, operation: &'static str, raw_path: &str) -> SshError {
    if matches!(
        error.kind(),
        io::ErrorKind::PermissionDenied
            | io::ErrorKind::InvalidInput
            | io::ErrorKind::NotADirectory
    ) || error.to_string().contains("symlink")
    {
        SshError::CapabilityDenied(format!(
            "refused unsafe ssh.json `known_hosts_path` `{raw_path}` ({operation}): {error}"
        ))
    } else {
        SshError::Transport(format!("cannot {operation} `{raw_path}`: {error}"))
    }
}
