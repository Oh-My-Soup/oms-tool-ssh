//! Explicit macOS extended-ACL verification without `unsafe` code.
//!
//! `oms_platform_user::private::check_private` does not inspect macOS extended ACLs
//! (`ACL_TYPE_EXTENDED`), which XNU stores in the protected `com.apple.system.Security`
//! extended attribute (hidden from user-space `xattr`). A `0700` directory or `0600`
//! regular file can therefore still grant another user read or write access via an
//! extended ACL entry.
//!
//! On macOS, this module runs `/bin/ls -ldnePiq -- <path>` in a sanitized environment
//! (fixed absolute binary path, no symlink following, numeric UID/GID and UUIDs, inode
//! number, single-line non-printable escaping, and full ACL printing even when `@`
//! extended attributes hide `+`), cross-checks inode, file kind, link count, UID, and
//! mode against verified filesystem metadata, and fails closed on any permissive
//! (`allow`), non-`deny`, opaque (`+` with no ACE lines), or malformed ACL output.

use std::{error::Error, fmt};
#[cfg(target_os = "macos")]
use std::{
    fs, io,
    os::unix::{ffi::OsStrExt as _, fs::MetadataExt as _},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

/// Expected filesystem entry kind for macOS extended-ACL inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MacOsEntryKind {
    Directory,
    RegularFile,
}

/// Failure reason returned by macOS extended-ACL verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MacOsAclError {
    /// Entry vanished or changed inode, file type, or link count across verification.
    IdentityMismatch(String),
    /// Entry carries a permissive, unrecognized, or unverifiable extended ACL or non-private mode.
    PermissiveAcl(String),
    /// Could not invoke `/bin/ls` or parse a valid listing response.
    InspectionFailed(String),
}

impl fmt::Display for MacOsAclError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IdentityMismatch(message)
            | Self::PermissiveAcl(message)
            | Self::InspectionFailed(message) => formatter.write_str(message),
        }
    }
}

impl Error for MacOsAclError {}

/// Verify on macOS that `path` refers to the expected owner-private inode (`expected_dev`,
/// `expected_ino`) and carries no permissive (`allow`) or unverifiable extended ACL entries.
///
/// Only strictly parsed `deny`-only ACEs (such as macOS's built-in `group:everyone deny delete`
/// protection rule) are accepted, because `KAUTH_ACE_DENY` entries can never grant read or write
/// access beyond the verified owner-only POSIX mode bits (`0700`/`0600`).
#[cfg(target_os = "macos")]
pub(crate) fn verify_owner_private_macos_acl(
    path: &Path,
    expected_kind: MacOsEntryKind,
    expected_uid: u32,
    expected_dev: u64,
    expected_ino: u64,
) -> Result<(), MacOsAclError> {
    let inspect_path: PathBuf = path.components().collect();
    if inspect_path.as_os_str().is_empty() {
        return Err(MacOsAclError::IdentityMismatch(
            "cannot verify macOS extended ACL on empty path".to_owned(),
        ));
    }
    if inspect_path
        .as_os_str()
        .as_bytes()
        .iter()
        .any(u8::is_ascii_control)
    {
        return Err(MacOsAclError::PermissiveAcl(
            "refused control characters in path during macOS extended-ACL verification".to_owned(),
        ));
    }

    let output = Command::new("/bin/ls")
        .env_clear()
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .env("TZ", "UTC")
        .stdin(Stdio::null())
        .args(["-ldnePiq", "--"])
        .arg(&inspect_path)
        .output()
        .map_err(|err| {
            MacOsAclError::InspectionFailed(format!(
                "failed to execute `/bin/ls` for macOS extended-ACL verification: {err}"
            ))
        })?;

    if !output.status.success()
        && fs::symlink_metadata(&inspect_path)
            .is_err_and(|meta_err| meta_err.kind() == io::ErrorKind::NotFound)
    {
        return Err(MacOsAclError::IdentityMismatch(
            "target vanished during macOS extended-ACL verification".to_owned(),
        ));
    }

    verify_ls_command_output(
        output.status.success(),
        &output.stdout,
        &output.stderr,
        expected_kind,
        expected_uid,
        expected_ino,
    )?;

    let after = fs::symlink_metadata(&inspect_path).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            MacOsAclError::IdentityMismatch(
                "target vanished after macOS extended-ACL verification".to_owned(),
            )
        } else {
            MacOsAclError::InspectionFailed(format!(
                "failed to re-stat path after macOS extended-ACL verification: {err}"
            ))
        }
    })?;

    if after.file_type().is_symlink() {
        return Err(MacOsAclError::IdentityMismatch(
            "target became a symlink during macOS extended-ACL verification".to_owned(),
        ));
    }
    let kind_matches = match expected_kind {
        MacOsEntryKind::Directory => after.is_dir(),
        MacOsEntryKind::RegularFile => after.is_file(),
    };
    if !kind_matches || after.dev() != expected_dev || after.ino() != expected_ino {
        return Err(MacOsAclError::IdentityMismatch(
            "target changed identity during macOS extended-ACL verification".to_owned(),
        ));
    }
    if expected_kind == MacOsEntryKind::RegularFile && after.nlink() != 1 {
        return Err(MacOsAclError::IdentityMismatch(format!(
            "target hard-link count changed during macOS extended-ACL verification (found {})",
            after.nlink()
        )));
    }
    if after.uid() != expected_uid {
        return Err(MacOsAclError::PermissiveAcl(format!(
            "target owner changed during macOS extended-ACL verification (uid {}, expected {expected_uid})",
            after.uid()
        )));
    }
    if (after.mode() & 0o6077) != 0 {
        return Err(MacOsAclError::PermissiveAcl(format!(
            "target permissions weakened during macOS extended-ACL verification ({:#05o})",
            after.mode() & 0o7777
        )));
    }

    Ok(())
}

/// Parse and validate raw output from `/bin/ls -ldnePiq -- <path>` against the verified inode,
/// entry kind, and owner UID, rejecting any permissive (`allow`), non-`deny`, opaque, or
/// malformed extended ACL entry fail-closed.
pub(crate) fn verify_ls_command_output(
    exit_success: bool,
    stdout: &[u8],
    stderr: &[u8],
    expected_kind: MacOsEntryKind,
    expected_uid: u32,
    expected_ino: u64,
) -> Result<(), MacOsAclError> {
    if !exit_success {
        let stderr_text = String::from_utf8_lossy(stderr);
        let detail = stderr_text.trim();
        let message = if detail.is_empty() {
            "macOS `/bin/ls -ldnePiq` exited with non-zero status".to_owned()
        } else {
            format!("macOS `/bin/ls -ldnePiq` failed: {detail}")
        };
        return Err(MacOsAclError::InspectionFailed(message));
    }
    if !stderr.is_empty() {
        let stderr_text = String::from_utf8_lossy(stderr);
        return Err(MacOsAclError::InspectionFailed(format!(
            "macOS `/bin/ls -ldnePiq` emitted unexpected stderr: {}",
            stderr_text.trim()
        )));
    }
    let Some(trimmed_stdout) = stdout.strip_suffix(b"\n") else {
        return Err(MacOsAclError::InspectionFailed(
            "macOS `/bin/ls -ldnePiq` returned empty or truncated output".to_owned(),
        ));
    };

    let mut lines = trimmed_stdout.split(|byte| *byte == b'\n');
    let Some(primary_line) = lines.next() else {
        return Err(MacOsAclError::InspectionFailed(
            "macOS `/bin/ls -ldnePiq` returned no entry line".to_owned(),
        ));
    };

    let has_plus_marker =
        parse_primary_line(primary_line, expected_kind, expected_uid, expected_ino)?;

    let mut parsed_acl_count: usize = 0;
    for acl_line_bytes in lines {
        let acl_line = std::str::from_utf8(acl_line_bytes).map_err(|_| {
            MacOsAclError::PermissiveAcl(
                "macOS extended ACL output contained non-UTF-8 bytes".to_owned(),
            )
        })?;
        verify_strict_deny_ace(acl_line, parsed_acl_count)?;
        parsed_acl_count = parsed_acl_count.saturating_add(1);
    }

    if has_plus_marker && parsed_acl_count == 0 {
        return Err(MacOsAclError::PermissiveAcl(
            "macOS extended ACL marker `+` was reported without verifiable ACL entries".to_owned(),
        ));
    }

    Ok(())
}

fn parse_primary_line(
    line_bytes: &[u8],
    expected_kind: MacOsEntryKind,
    expected_uid: u32,
    expected_ino: u64,
) -> Result<bool, MacOsAclError> {
    if line_bytes.contains(&b'\r') {
        return Err(MacOsAclError::InspectionFailed(
            "macOS `/bin/ls` primary line contained unexpected carriage return".to_owned(),
        ));
    }

    let mut fields = line_bytes
        .split(u8::is_ascii_whitespace)
        .filter(|slice| !slice.is_empty());

    let ino_bytes = fields.next().ok_or_else(|| {
        MacOsAclError::InspectionFailed("macOS `/bin/ls` output missing inode column".to_owned())
    })?;
    let mode_bytes = fields.next().ok_or_else(|| {
        MacOsAclError::InspectionFailed("macOS `/bin/ls` output missing mode column".to_owned())
    })?;
    let nlink_bytes = fields.next().ok_or_else(|| {
        MacOsAclError::InspectionFailed(
            "macOS `/bin/ls` output missing link-count column".to_owned(),
        )
    })?;
    let uid_bytes = fields.next().ok_or_else(|| {
        MacOsAclError::InspectionFailed("macOS `/bin/ls` output missing uid column".to_owned())
    })?;

    // `/bin/ls -ldnePiq` under `LC_ALL=C` always prints at least 6 further columns after uid:
    // gid, size, month, day, time/year, and path.
    if fields.take(6).count() < 6 {
        return Err(MacOsAclError::InspectionFailed(
            "macOS `/bin/ls` output was truncated before path column".to_owned(),
        ));
    }

    let ino = parse_ascii_u64(ino_bytes, "inode")?;
    if ino != expected_ino {
        return Err(MacOsAclError::IdentityMismatch(format!(
            "macOS `/bin/ls` inspected inode {ino}, expected {expected_ino}"
        )));
    }

    let expected_kind_byte = match expected_kind {
        MacOsEntryKind::Directory => b'd',
        MacOsEntryKind::RegularFile => b'-',
    };
    if mode_bytes.first() != Some(&expected_kind_byte) {
        let observed = String::from_utf8_lossy(mode_bytes);
        return Err(MacOsAclError::IdentityMismatch(format!(
            "macOS `/bin/ls` reported unexpected entry type `{observed}`"
        )));
    }

    let has_plus_marker = parse_owner_private_mode_token(mode_bytes)?;

    let nlink = parse_ascii_u64(nlink_bytes, "link count")?;
    if expected_kind == MacOsEntryKind::RegularFile && nlink != 1 {
        return Err(MacOsAclError::IdentityMismatch(format!(
            "macOS `/bin/ls` reported hard-link count {nlink}, expected 1"
        )));
    }
    if expected_kind == MacOsEntryKind::Directory && nlink == 0 {
        return Err(MacOsAclError::IdentityMismatch(
            "macOS `/bin/ls` reported unlinked directory (nlink == 0)".to_owned(),
        ));
    }

    let uid = parse_ascii_u32(uid_bytes, "uid")?;
    if uid != expected_uid {
        return Err(MacOsAclError::PermissiveAcl(format!(
            "macOS `/bin/ls` reported owner uid {uid}, expected {expected_uid}"
        )));
    }

    Ok(has_plus_marker)
}

fn parse_owner_private_mode_token(mode_bytes: &[u8]) -> Result<bool, MacOsAclError> {
    let mode_text = std::str::from_utf8(mode_bytes).map_err(|_| {
        MacOsAclError::PermissiveAcl("macOS `/bin/ls` mode field was not valid ASCII".to_owned())
    })?;

    let (owner_r, owner_w, owner_x, other_bytes, ext_byte) = match mode_bytes {
        [
            b'd' | b'-',
            owner_r,
            owner_w,
            owner_x,
            b'-',
            b'-',
            b'-',
            other_r,
            other_w,
            other_x,
        ] => (
            *owner_r,
            *owner_w,
            *owner_x,
            [*other_r, *other_w, *other_x],
            None,
        ),
        [
            b'd' | b'-',
            owner_r,
            owner_w,
            owner_x,
            b'-',
            b'-',
            b'-',
            other_r,
            other_w,
            other_x,
            ext,
        ] => (
            *owner_r,
            *owner_w,
            *owner_x,
            [*other_r, *other_w, *other_x],
            Some(*ext),
        ),
        _ => {
            return Err(MacOsAclError::PermissiveAcl(format!(
                "macOS `/bin/ls` reported non-private or unrecognized mode `{mode_text}`"
            )));
        }
    };

    let owner_ok = matches!(owner_r, b'r' | b'-')
        && matches!(owner_w, b'w' | b'-')
        && matches!(owner_x, b'x' | b'-');
    let other_ok = matches!(other_bytes, [b'-', b'-', b'-' | b'T']);
    if !owner_ok || !other_ok {
        return Err(MacOsAclError::PermissiveAcl(format!(
            "macOS `/bin/ls` reported non-private mode `{mode_text}`"
        )));
    }

    match ext_byte {
        None | Some(b'@') => Ok(false),
        Some(b'+') => Ok(true),
        Some(_) => Err(MacOsAclError::PermissiveAcl(format!(
            "macOS `/bin/ls` reported unrecognized extended mode marker in `{mode_text}`"
        ))),
    }
}

fn verify_strict_deny_ace(line: &str, expected_index: usize) -> Result<(), MacOsAclError> {
    if line.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(MacOsAclError::PermissiveAcl(
            "macOS extended ACL line contained control characters".to_owned(),
        ));
    }

    let trimmed = line.trim();
    let mut parts = line.split_ascii_whitespace();
    let Some(index_token) = parts.next() else {
        return Err(MacOsAclError::PermissiveAcl(
            "macOS extended ACL output contained an unexpected blank line".to_owned(),
        ));
    };
    let expected_prefix = format!("{expected_index}:");
    if index_token != expected_prefix {
        return Err(MacOsAclError::PermissiveAcl(format!(
            "macOS extended ACL line `{trimmed}` had unexpected index token `{index_token}` (expected `{expected_prefix}`)"
        )));
    }

    let Some(principal) = parts.next() else {
        return Err(MacOsAclError::PermissiveAcl(format!(
            "macOS extended ACL line `{trimmed}` is missing principal"
        )));
    };
    if !is_valid_acl_principal(principal) {
        return Err(MacOsAclError::PermissiveAcl(format!(
            "macOS extended ACL line `{trimmed}` has unrecognized principal `{principal}`"
        )));
    }

    let Some(action_or_inherited) = parts.next() else {
        return Err(MacOsAclError::PermissiveAcl(format!(
            "macOS extended ACL line `{trimmed}` is missing action"
        )));
    };
    let action = if action_or_inherited == "inherited" {
        parts.next().ok_or_else(|| {
            MacOsAclError::PermissiveAcl(format!(
                "macOS extended ACL line `{trimmed}` is missing action after `inherited`"
            ))
        })?
    } else {
        action_or_inherited
    };

    if action != "deny" {
        return Err(MacOsAclError::PermissiveAcl(format!(
            "refused permissive or non-deny macOS extended ACL entry `{trimmed}`"
        )));
    }

    let Some(rights) = parts.next() else {
        return Err(MacOsAclError::PermissiveAcl(format!(
            "macOS extended ACL line `{trimmed}` is missing permission list"
        )));
    };
    if !is_valid_acl_rights_list(rights) {
        return Err(MacOsAclError::PermissiveAcl(format!(
            "macOS extended ACL line `{trimmed}` has invalid permission list `{rights}`"
        )));
    }
    if parts.next().is_some() {
        return Err(MacOsAclError::PermissiveAcl(format!(
            "macOS extended ACL line `{trimmed}` contained unexpected trailing tokens"
        )));
    }

    Ok(())
}

fn is_valid_acl_principal(principal: &str) -> bool {
    if is_ascii_uuid(principal) {
        return true;
    }
    principal
        .strip_prefix("user:")
        .or_else(|| principal.strip_prefix("group:"))
        .is_some_and(|name| !name.is_empty() && name.bytes().all(|byte| byte.is_ascii_graphic()))
}

fn is_ascii_uuid(token: &str) -> bool {
    let bytes = token.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    bytes.iter().enumerate().all(|(position, byte)| {
        if matches!(position, 8 | 13 | 18 | 23) {
            *byte == b'-'
        } else {
            byte.is_ascii_hexdigit()
        }
    })
}

fn is_valid_acl_rights_list(rights: &str) -> bool {
    !rights.is_empty()
        && rights.split(',').all(|segment| {
            !segment.is_empty()
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
        })
}

fn parse_ascii_u64(bytes: &[u8], label: &'static str) -> Result<u64, MacOsAclError> {
    let text = std::str::from_utf8(bytes).map_err(|_| {
        MacOsAclError::InspectionFailed(format!("macOS `/bin/ls` {label} field was not UTF-8"))
    })?;
    text.parse::<u64>().map_err(|_| {
        MacOsAclError::InspectionFailed(format!(
            "macOS `/bin/ls` {label} field `{text}` was not an unsigned integer"
        ))
    })
}

fn parse_ascii_u32(bytes: &[u8], label: &'static str) -> Result<u32, MacOsAclError> {
    let text = std::str::from_utf8(bytes).map_err(|_| {
        MacOsAclError::InspectionFailed(format!("macOS `/bin/ls` {label} field was not UTF-8"))
    })?;
    text.parse::<u32>().map_err(|_| {
        MacOsAclError::InspectionFailed(format!(
            "macOS `/bin/ls` {label} field `{text}` was not a u32"
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_private_file_and_dir_ls_outputs_pass_without_acls() {
        let valid_cases = [
            (
                b" 123456 -rw-------  1 501  20  128 Dec 28 16:00 /var/folders/x/known_hosts\n"
                    .as_slice(),
                MacOsEntryKind::RegularFile,
                501,
                123_456,
            ),
            (
                b"123456 -r--------@ 1 501  20  128 Dec 28 16:00 /Users/John Doe/known_hosts\n"
                    .as_slice(),
                MacOsEntryKind::RegularFile,
                501,
                123_456,
            ),
            (
                b"987654 drwx------  3 501  20   96 Dec 28  2025 /Users/alice/.ssh\n".as_slice(),
                MacOsEntryKind::Directory,
                501,
                987_654,
            ),
            (
                b"987654 dr-x-----T@ 2 501  20   64 Dec 28 16:00 /Users/alice/private?dir\n"
                    .as_slice(),
                MacOsEntryKind::Directory,
                501,
                987_654,
            ),
        ];

        for (stdout, kind, uid, ino) in valid_cases {
            verify_ls_command_output(true, stdout, b"", kind, uid, ino).unwrap();
        }
    }

    #[test]
    fn strict_deny_only_macos_acls_pass_for_uuid_and_symbolic_principals() {
        let uuid_deny = concat!(
            " 987654 drwx------+ 3 501  20   96 Dec 28 16:00 /Users/alice/Documents\n",
            " 0: ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C deny delete\n",
        );
        verify_ls_command_output(
            true,
            uuid_deny.as_bytes(),
            b"",
            MacOsEntryKind::Directory,
            501,
            987_654,
        )
        .unwrap();

        let symbolic_multi_deny = concat!(
            " 123456 -rw-------+ 1 501  20  128 Dec 28 16:00 /Users/alice/Documents/known_hosts\n",
            " 0: group:everyone deny delete\n",
            " 1: user:nobody inherited deny read,write,append\n",
        );
        verify_ls_command_output(
            true,
            symbolic_multi_deny.as_bytes(),
            b"",
            MacOsEntryKind::RegularFile,
            501,
            123_456,
        )
        .unwrap();
    }

    #[test]
    fn permissive_allow_acls_fail_closed_including_when_xattr_masks_plus_marker() {
        let hostile_outputs = [
            // Direct `allow write` on 0600 file (UUID form from `-n`).
            concat!(
                " 123456 -rw-------+ 1 501  20  128 Dec 28 16:00 /tmp/known_hosts\n",
                " 0: ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C allow write\n",
            ),
            // Direct `allow read` on 0600 file.
            concat!(
                " 123456 -rw-------+ 1 501  20  128 Dec 28 16:00 /tmp/known_hosts\n",
                " 0: group:everyone allow read\n",
            ),
            // Inherited `allow` on 0600 file.
            concat!(
                " 123456 -rw-------+ 1 501  20  128 Dec 28 16:00 /tmp/known_hosts\n",
                " 0: ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C inherited allow read,write\n",
            ),
            // `@` xattr masks `+` in mode column, but `-e` still prints the hostile ACL!
            concat!(
                " 123456 -rw-------@ 1 501  20  128 Dec 28 16:00 /tmp/known_hosts\n",
                " 0: user:nobody allow write,append\n",
            ),
            // Benign `deny` followed by hostile `allow` must still fail closed.
            concat!(
                " 123456 -rw-------+ 1 501  20  128 Dec 28 16:00 /tmp/known_hosts\n",
                " 0: ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C deny delete\n",
                " 1: FFFFEEEE-DDDD-CCCC-BBBB-AAAA00000014 allow write\n",
            ),
        ];

        for output in hostile_outputs {
            let err = verify_ls_command_output(
                true,
                output.as_bytes(),
                b"",
                MacOsEntryKind::RegularFile,
                501,
                123_456,
            )
            .unwrap_err();
            assert!(
                matches!(err, MacOsAclError::PermissiveAcl(_)),
                "expected PermissiveAcl for `{output}`, got {err:?}"
            );
        }

        // Hostile directory ACL granting `add_file` / `delete_child` / `list` on 0700 parent.
        let hostile_dir = concat!(
            " 987654 drwx------+ 2 501  20   64 Dec 28 16:00 /tmp/ssh-private\n",
            " 0: group:staff allow list,add_file,delete_child,file_inherit,directory_inherit\n",
        );
        let dir_err = verify_ls_command_output(
            true,
            hostile_dir.as_bytes(),
            b"",
            MacOsEntryKind::Directory,
            501,
            987_654,
        )
        .unwrap_err();
        assert!(matches!(dir_err, MacOsAclError::PermissiveAcl(_)));
    }

    #[test]
    fn malformed_opaque_and_mismatched_ls_outputs_fail_closed() {
        // 1. Opaque `+` marker with zero ACL lines fails closed.
        let opaque_plus = b" 123456 -rw-------+ 1 501  20  128 Dec 28 16:00 /tmp/known_hosts\n";
        assert!(matches!(
            verify_ls_command_output(
                true,
                opaque_plus,
                b"",
                MacOsEntryKind::RegularFile,
                501,
                123_456
            ),
            Err(MacOsAclError::PermissiveAcl(_))
        ));

        // 2. Unknown actions, malformed syntax, trailing tokens, bad indices, and loose modes.
        let bad_acl_cases = [
            concat!(
                " 123456 -rw-------+ 1 501  20  128 Dec 28 16:00 /tmp/known_hosts\n",
                " 0: ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C <unknown> read\n",
            ),
            concat!(
                " 123456 -rw-------+ 1 501  20  128 Dec 28 16:00 /tmp/known_hosts\n",
                " 0: ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C audit read\n",
            ),
            concat!(
                " 123456 -rw-------+ 1 501  20  128 Dec 28 16:00 /tmp/known_hosts\n",
                " 0: group:everyone deny\n",
            ),
            concat!(
                " 123456 -rw-------+ 1 501  20  128 Dec 28 16:00 /tmp/known_hosts\n",
                " 0: group:everyone deny delete allow write\n",
            ),
            concat!(
                " 123456 -rw-------+ 1 501  20  128 Dec 28 16:00 /tmp/known_hosts\n",
                " 1: group:everyone deny delete\n",
            ),
            concat!(
                " 123456 -rw-------+ 1 501  20  128 Dec 28 16:00 /tmp/known_hosts\n",
                " 00: group:everyone deny delete\n",
            ),
            concat!(
                " 123456 -rw-------+ 1 501  20  128 Dec 28 16:00 /tmp/known_hosts\n",
                " 0: invalid-principal deny delete\n",
            ),
            concat!(
                " 123456 -rw-------+ 1 501  20  128 Dec 28 16:00 /tmp/known_hosts\n",
                " 0: group:everyone deny DELETE\n",
            ),
            concat!(
                " 123456 -rw-------+ 1 501  20  128 Dec 28 16:00 /tmp/known_hosts\n",
                " 0: group:everyone deny delete\n\n",
            ),
            " 123456 -rw-r-----  1 501  20  128 Dec 28 16:00 /tmp/known_hosts\n",
            " 123456 -rws------  1 501  20  128 Dec 28 16:00 /tmp/known_hosts\n",
            " 123456 -rw------t  1 501  20  128 Dec 28 16:00 /tmp/known_hosts\n",
            " 123456 -rw-------? 1 501  20  128 Dec 28 16:00 /tmp/known_hosts\n",
            " 123456 -rw-------  1 502  20  128 Dec 28 16:00 /tmp/known_hosts\n",
        ];

        for output in bad_acl_cases {
            let err = verify_ls_command_output(
                true,
                output.as_bytes(),
                b"",
                MacOsEntryKind::RegularFile,
                501,
                123_456,
            )
            .unwrap_err();
            assert!(
                matches!(err, MacOsAclError::PermissiveAcl(_)),
                "expected PermissiveAcl for `{output}`, got {err:?}"
            );
        }

        // 3. Identity mismatches: wrong inode, symlink, wrong entry kind, hard link (nlink == 2).
        let identity_cases = [
            " 999999 -rw-------  1 501  20  128 Dec 28 16:00 /tmp/known_hosts\n",
            " 123456 lrwx------  1 501  20   12 Dec 28 16:00 /tmp/known_hosts -> /etc/hosts\n",
            " 123456 drwx------  2 501  20   64 Dec 28 16:00 /tmp/known_hosts\n",
            " 123456 -rw-------  2 501  20  128 Dec 28 16:00 /tmp/known_hosts\n",
        ];
        for output in identity_cases {
            let err = verify_ls_command_output(
                true,
                output.as_bytes(),
                b"",
                MacOsEntryKind::RegularFile,
                501,
                123_456,
            )
            .unwrap_err();
            assert!(
                matches!(err, MacOsAclError::IdentityMismatch(_)),
                "expected IdentityMismatch for `{output}`, got {err:?}"
            );
        }

        // 4. Inspection failures: non-zero exit, non-empty stderr, empty/truncated stdout.
        let fail_exit = verify_ls_command_output(
            false,
            b"",
            b"ls: /tmp/known_hosts: Permission denied\n",
            MacOsEntryKind::RegularFile,
            501,
            123_456,
        )
        .unwrap_err();
        assert!(matches!(fail_exit, MacOsAclError::InspectionFailed(_)));
        assert!(fail_exit.to_string().contains("Permission denied"));

        let fail_stderr = verify_ls_command_output(
            true,
            b" 123456 -rw-------  1 501  20  128 Dec 28 16:00 /tmp/known_hosts\n",
            b"unexpected warning\n",
            MacOsEntryKind::RegularFile,
            501,
            123_456,
        )
        .unwrap_err();
        assert!(matches!(fail_stderr, MacOsAclError::InspectionFailed(_)));

        let fail_truncated = verify_ls_command_output(
            true,
            b" 123456 -rw-------  1 501  20  128 Dec 28 16:00 /tmp/known_hosts",
            b"",
            MacOsEntryKind::RegularFile,
            501,
            123_456,
        )
        .unwrap_err();
        assert!(matches!(fail_truncated, MacOsAclError::InspectionFailed(_)));
    }
}
