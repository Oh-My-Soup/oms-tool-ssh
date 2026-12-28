//! Confined, owner-private loader for per-host `ssh.json` `known_hosts_path` trust stores.
//!
//! Verifies ancestor safety, owner-private parent directory ownership/permissions/ACL,
//! handle-relative confined opening through [`ConfinedRoot`], opened-handle non-symlink
//! regular-file checks, trusted ownership, private permissions/ACL, and Unix single-link
//! (`nlink == 1`) invariants before reading or trusting any host key.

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
/// strict parent-directory and opened-file ownership, private permissions/ACL, non-symlink, and
/// Unix single-link (`nlink == 1`) checks.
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

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;
    use crate::known_hosts::PresentedHostKey;

    fn private_dir(temp: &TempDir, name: &str) -> PathBuf {
        let dir = temp.path().join(name);
        private::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn owner_private_known_hosts_loads_valid_pinned_keys() {
        let temp = TempDir::new().unwrap();
        let dir = private_dir(&temp, "ssh-private");
        let kh_path = dir.join("known_hosts");
        let key = PresentedHostKey::ed25519_from_raw_32([0x71; 32]);
        private::replace_file(
            &kh_path,
            format!("{}\n", key.to_known_hosts_line("host.example.com", 22)).as_bytes(),
        )
        .unwrap();

        let store = load_confined_known_hosts(kh_path.to_str().unwrap()).unwrap();
        assert!(store.verify_host_key("host.example.com", 22, &key).is_ok());

        // Owner read-only `0o400` is also strictly owner-private and must load cleanly.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&kh_path, fs::Permissions::from_mode(0o400)).unwrap();
            let ro_store = load_confined_known_hosts(kh_path.to_str().unwrap()).unwrap();
            assert!(
                ro_store
                    .verify_host_key("host.example.com", 22, &key)
                    .is_ok()
            );
            fs::set_permissions(&kh_path, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn unix_hostile_known_hosts_permissions_hardlinks_symlinks_and_foreign_owners_fail_closed() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};

        let temp = TempDir::new().unwrap();
        let dir = private_dir(&temp, "ssh-private");
        let kh_path = dir.join("known_hosts");
        let key = PresentedHostKey::ed25519_from_raw_32([0x72; 32]);
        private::replace_file(
            &kh_path,
            format!("{}\n", key.to_known_hosts_line("host.example.com", 22)).as_bytes(),
        )
        .unwrap();

        // 1. Any group/other mode bits on `known_hosts` fail closed with CapabilityDenied.
        for loose_mode in [0o640, 0o644, 0o660, 0o664, 0o666, 0o604, 0o602, 0o606] {
            fs::set_permissions(&kh_path, fs::Permissions::from_mode(loose_mode)).unwrap();
            let err = load_confined_known_hosts(kh_path.to_str().unwrap()).unwrap_err();
            assert!(
                matches!(err, SshError::CapabilityDenied(_)),
                "mode {loose_mode:#05o} must fail closed with CapabilityDenied, got {err:?}"
            );
        }

        // 2. Setuid/setgid bits on `known_hosts` fail closed whenever preserved by the filesystem.
        for special_mode in [0o4600, 0o2600] {
            if fs::set_permissions(&kh_path, fs::Permissions::from_mode(special_mode)).is_ok()
                && (fs::symlink_metadata(&kh_path).unwrap().mode() & 0o6000) != 0
            {
                let err = load_confined_known_hosts(kh_path.to_str().unwrap()).unwrap_err();
                assert!(
                    matches!(err, SshError::CapabilityDenied(_)),
                    "special mode {special_mode:#05o} must fail closed, got {err:?}"
                );
            }
        }
        fs::set_permissions(&kh_path, fs::Permissions::from_mode(0o600)).unwrap();

        // 3. Hard-linked `known_hosts` (nlink > 1) fails closed.
        let alias = dir.join("known_hosts_alias");
        fs::hard_link(&kh_path, &alias).unwrap();
        let link_err = load_confined_known_hosts(kh_path.to_str().unwrap()).unwrap_err();
        assert!(
            matches!(link_err, SshError::CapabilityDenied(_)),
            "hard-linked known_hosts must fail closed, got {link_err:?}"
        );
        fs::remove_file(&alias).unwrap();

        // 4. Symlink and dangling symlink fail closed.
        let sym_path = dir.join("sym_known_hosts");
        symlink(&kh_path, &sym_path).unwrap();
        assert!(matches!(
            load_confined_known_hosts(sym_path.to_str().unwrap()),
            Err(SshError::CapabilityDenied(_))
        ));
        let dangling_path = dir.join("dangling_known_hosts");
        symlink(dir.join("missing-target"), &dangling_path).unwrap();
        assert!(matches!(
            load_confined_known_hosts(dangling_path.to_str().unwrap()),
            Err(SshError::CapabilityDenied(_))
        ));

        // 5. Directory passed as `known_hosts_path` fails closed.
        let sub_dir = dir.join("not_a_file");
        private::create_dir_all(&sub_dir).unwrap();
        assert!(matches!(
            load_confined_known_hosts(sub_dir.to_str().unwrap()),
            Err(SshError::CapabilityDenied(_))
        ));

        // 6. Foreign-owned opened file and parent directory fail closed when not running as root.
        if oms_platform_user::unix::effective_user_id() != 0 {
            let etc_hosts = Path::new("/etc/hosts");
            if let Ok(opened) = File::open(etc_hosts) {
                let err =
                    verify_opened_known_hosts_file(&opened, etc_hosts, "/etc/hosts").unwrap_err();
                assert!(
                    matches!(err, SshError::CapabilityDenied(_)),
                    "foreign-owned opened descriptor must fail closed, got {err:?}"
                );
            }
            assert!(matches!(
                load_confined_known_hosts("/etc/hosts"),
                Err(SshError::CapabilityDenied(_))
            ));
        }
    }

    #[cfg(unix)]
    #[test]
    fn unix_writable_parents_open_ancestors_and_post_open_swaps_fail_closed() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let temp = TempDir::new().unwrap();
        let dir = private_dir(&temp, "ssh-parent");
        let kh_path = dir.join("known_hosts");
        let key = PresentedHostKey::ed25519_from_raw_32([0x73; 32]);
        private::replace_file(
            &kh_path,
            format!("{}\n", key.to_known_hosts_line("host.example.com", 22)).as_bytes(),
        )
        .unwrap();

        // 1. Any group/other bits on the immediate parent directory fail closed even with 0600 leaf.
        for loose_dir_mode in [0o755, 0o750, 0o770, 0o775, 0o777, 0o707] {
            fs::set_permissions(&dir, fs::Permissions::from_mode(loose_dir_mode)).unwrap();
            let err = load_confined_known_hosts(kh_path.to_str().unwrap()).unwrap_err();
            assert!(
                matches!(err, SshError::CapabilityDenied(_)),
                "parent mode {loose_dir_mode:#05o} must fail closed, got {err:?}"
            );
        }
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();

        // 2. Non-sticky world-writable ancestor fails closed even when child dir is 0700.
        let open_ancestor = temp.path().join("world-open-ancestor");
        fs::create_dir(&open_ancestor).unwrap();
        fs::set_permissions(&open_ancestor, fs::Permissions::from_mode(0o777)).unwrap();
        let child_dir = open_ancestor.join("private-child");
        private::create_dir_all(&child_dir).unwrap();
        let nested_kh = child_dir.join("known_hosts");
        private::replace_file(
            &nested_kh,
            format!("{}\n", key.to_known_hosts_line("host.example.com", 22)).as_bytes(),
        )
        .unwrap();
        assert!(matches!(
            load_confined_known_hosts(nested_kh.to_str().unwrap()),
            Err(SshError::CapabilityDenied(_))
        ));
        fs::set_permissions(&open_ancestor, fs::Permissions::from_mode(0o700)).unwrap();

        // 3. Symlinked parent directory fails closed.
        let linked_parent = temp.path().join("linked-parent");
        symlink(&dir, &linked_parent).unwrap();
        let via_link = linked_parent.join("known_hosts");
        assert!(matches!(
            load_confined_known_hosts(via_link.to_str().unwrap()),
            Err(SshError::CapabilityDenied(_))
        ));

        // 4. Parent directory swapped between initial check and ConfinedRoot::open fails closed.
        let swap_dir = private_dir(&temp, "swap-dir");
        let swap_kh = swap_dir.join("known_hosts");
        private::replace_file(
            &swap_kh,
            format!("{}\n", key.to_known_hosts_line("host.example.com", 22)).as_bytes(),
        )
        .unwrap();
        let moved_dir = temp.path().join("swap-dir-moved");
        let swap_for_hook = swap_dir.clone();
        let swap_err = load_confined_known_hosts_inner(
            swap_kh.to_str().unwrap(),
            move || {
                fs::rename(&swap_for_hook, &moved_dir).unwrap();
                private::create_dir_all(&swap_for_hook).unwrap();
            },
            || {},
        )
        .unwrap_err();
        assert!(
            matches!(swap_err, SshError::CapabilityDenied(_)),
            "swapped parent directory must fail closed, got {swap_err:?}"
        );

        // 5. Unlinking the opened file before verification (nlink == 0) fails closed.
        let unlink_dir = private_dir(&temp, "unlink-dir");
        let unlink_kh = unlink_dir.join("known_hosts");
        private::replace_file(
            &unlink_kh,
            format!("{}\n", key.to_known_hosts_line("host.example.com", 22)).as_bytes(),
        )
        .unwrap();
        let unlink_for_hook = unlink_kh.clone();
        let unlink_err = load_confined_known_hosts_inner(
            unlink_kh.to_str().unwrap(),
            || {},
            move || {
                fs::remove_file(&unlink_for_hook).unwrap();
            },
        )
        .unwrap_err();
        assert!(
            matches!(unlink_err, SshError::CapabilityDenied(_)),
            "unlinked opened known_hosts must fail closed (nlink == 0), got {unlink_err:?}"
        );
    }

    #[cfg(windows)]
    fn is_wine() -> bool {
        Path::new(r"C:\windows\system32\winecfg.exe").exists()
    }

    #[cfg(windows)]
    fn create_windows_junction(target: &Path, link: &Path) {
        let output = std::process::Command::new("cmd")
            .args(["/d", "/c", "mklink", "/j"])
            .args([link, target])
            .output()
            .unwrap();
        assert!(output.status.success(), "mklink /j failed: {output:?}");
    }

    #[cfg(windows)]
    fn grant_windows_everyone_access(path: &Path, permission: &str) {
        let grant_spec = format!("*S-1-1-0:{permission}");
        let output = std::process::Command::new("icacls")
            .arg(path)
            .args(["/grant", &grant_spec])
            .output()
            .unwrap();
        assert!(output.status.success(), "icacls failed: {output:?}");
    }

    #[cfg(windows)]
    #[test]
    fn windows_hostile_known_hosts_acls_writable_parents_and_junctions_fail_closed() {
        if is_wine() {
            return;
        }

        let temp = TempDir::new().unwrap();
        let dir = private_dir(&temp, "win-ssh");
        let kh_path = dir.join("known_hosts");
        let key = PresentedHostKey::ed25519_from_raw_32([0x74; 32]);
        private::replace_file(
            &kh_path,
            format!("{}\n", key.to_known_hosts_line("win.example.com", 22)).as_bytes(),
        )
        .unwrap();

        // Valid owner-only ACL loads cleanly.
        let store = load_confined_known_hosts(kh_path.to_str().unwrap()).unwrap();
        assert!(store.verify_host_key("win.example.com", 22, &key).is_ok());

        // 1. Everyone Read or Full Control on `known_hosts` fails closed.
        for perm in ["R", "F"] {
            grant_windows_everyone_access(&kh_path, perm);
            let err = load_confined_known_hosts(kh_path.to_str().unwrap()).unwrap_err();
            assert!(
                matches!(err, SshError::CapabilityDenied(_)),
                "Everyone:{perm} on known_hosts must fail closed, got {err:?}"
            );
            private::restrict_existing(&kh_path).unwrap();
        }

        // 2. Everyone Read or Full Control on the parent directory fails closed.
        for perm in ["R", "(OI)(CI)F"] {
            grant_windows_everyone_access(&dir, perm);
            let err = load_confined_known_hosts(kh_path.to_str().unwrap()).unwrap_err();
            assert!(
                matches!(err, SshError::CapabilityDenied(_)),
                "Everyone:{perm} on parent directory must fail closed, got {err:?}"
            );
            private::restrict_existing(&dir).unwrap();
        }

        // 3. Direct junction parent directory and ancestor junction fail closed.
        let parent_junction = temp.path().join("parent-junction");
        create_windows_junction(&dir, &parent_junction);
        let via_parent_junction = parent_junction.join("known_hosts");
        assert!(matches!(
            load_confined_known_hosts(via_parent_junction.to_str().unwrap()),
            Err(SshError::CapabilityDenied(_))
        ));

        let nested_sub = dir.join("nested");
        private::create_dir_all(&nested_sub).unwrap();
        let nested_kh = nested_sub.join("known_hosts");
        private::replace_file(
            &nested_kh,
            format!("{}\n", key.to_known_hosts_line("win.example.com", 22)).as_bytes(),
        )
        .unwrap();
        let via_ancestor_junction = parent_junction.join("nested").join("known_hosts");
        assert!(matches!(
            load_confined_known_hosts(via_ancestor_junction.to_str().unwrap()),
            Err(SshError::CapabilityDenied(_))
        ));

        // 4. Weakening the file ACL after ConfinedRoot::open_file_readonly fails closed before read.
        let kh_for_acl_hook = kh_path.clone();
        let acl_race_err = load_confined_known_hosts_inner(
            kh_path.to_str().unwrap(),
            || {},
            move || {
                grant_windows_everyone_access(&kh_for_acl_hook, "R");
            },
        )
        .unwrap_err();
        assert!(
            matches!(acl_race_err, SshError::CapabilityDenied(_)),
            "post-open ACL weakening on known_hosts must fail closed, got {acl_race_err:?}"
        );
        private::restrict_existing(&kh_path).unwrap();
    }
}
