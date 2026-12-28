//! Confinement, hostile-permission, ancestor-swap, lock-replacement, and Windows junction
//! regression tests for [`SshHostConfigWriter`](super::SshHostConfigWriter).

#[cfg(any(windows, target_os = "macos"))]
use std::path::Path;
use std::{fs, path::PathBuf};

use oms_platform_user::private;
use tempfile::TempDir;

use super::*;

fn private_root(temp: &TempDir, name: &str) -> PathBuf {
    let dir = temp.path().join(name);
    private::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn symlink_and_traversal_paths_are_rejected_for_file_parent_and_lock() {
    // Reject lexical `..` traversal and reserved metadata leaf filenames on constructors.
    assert!(matches!(
        SshHostConfigWriter::new(PathBuf::from("/tmp/sandbox/../escape/ssh.json")),
        Err(SshConfigWriterError::SymlinkOrEscapeBlocked { .. })
    ));
    let temp = TempDir::new().unwrap();
    let root = private_root(&temp, "cfg");
    assert!(matches!(
        SshHostConfigWriter::confined(&root, "../escape/ssh.json"),
        Err(SshConfigWriterError::SymlinkOrEscapeBlocked { .. })
    ));
    assert!(matches!(
        SshHostConfigWriter::confined(&root, ".oms"),
        Err(SshConfigWriterError::SymlinkOrEscapeBlocked { .. })
    ));

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let outside_dir = private_root(&temp, "outside");
        let outside_target = outside_dir.join("outside.json");
        let outside_original = r#"{"hosts":{"victim":{"host":"victim.example.com"}}}"#;
        private::replace_file(&outside_target, outside_original.as_bytes()).unwrap();

        // 1. Direct symlink ssh.json pointing outside must fail closed on load and write.
        let symlink_file = root.join("ssh.json");
        symlink(&outside_target, &symlink_file).unwrap();

        let writer = SshHostConfigWriter::in_dir(&root).unwrap();
        assert!(matches!(
            writer.load(),
            Err(SshConfigWriterError::SymlinkOrEscapeBlocked { .. })
        ));
        assert!(matches!(
            writer.add(SshHostEntry::new("prod", "prod.example.com")),
            Err(SshConfigWriterError::SymlinkOrEscapeBlocked { .. })
        ));
        assert_eq!(
            fs::read_to_string(&outside_target).unwrap(),
            outside_original,
            "symlink target must never be modified"
        );

        // 2. Dangling symlink at ssh.json must fail closed (never treated as missing).
        let dangling_dir = private_root(&temp, "dangling");
        let dangling_target = outside_dir.join("does-not-exist.json");
        symlink(&dangling_target, dangling_dir.join("ssh.json")).unwrap();
        let dangling_writer = SshHostConfigWriter::in_dir(&dangling_dir).unwrap();
        assert!(matches!(
            dangling_writer.load(),
            Err(SshConfigWriterError::SymlinkOrEscapeBlocked { .. })
        ));
        assert!(matches!(
            dangling_writer.add(SshHostEntry::new("prod", "prod.example.com")),
            Err(SshConfigWriterError::SymlinkOrEscapeBlocked { .. })
        ));
        assert!(!dangling_target.exists());

        // 3. Symlink parent directory fails closed for both `new` and `confined`.
        let link_parent = root.join("linked-dir");
        symlink(&outside_dir, &link_parent).unwrap();

        let parent_writer = SshHostConfigWriter::new(link_parent.join("ssh.json")).unwrap();
        assert!(matches!(
            parent_writer.load(),
            Err(SshConfigWriterError::SymlinkOrEscapeBlocked { .. })
        ));
        assert!(matches!(
            parent_writer.add(SshHostEntry::new("prod", "prod.example.com")),
            Err(SshConfigWriterError::SymlinkOrEscapeBlocked { .. })
        ));

        let confined_writer = SshHostConfigWriter::confined(&root, "linked-dir/ssh.json").unwrap();
        assert!(matches!(
            confined_writer.load(),
            Err(SshConfigWriterError::SymlinkOrEscapeBlocked { .. })
        ));
        assert!(matches!(
            confined_writer.add(SshHostEntry::new("prod", "prod.example.com")),
            Err(SshConfigWriterError::SymlinkOrEscapeBlocked { .. })
        ));

        // 4. Intermediate symlink ancestor with an existing subdirectory fails closed.
        let nested_outside = outside_dir.join("existing-sub");
        private::create_dir_all(&nested_outside).unwrap();
        let nested_via_link =
            SshHostConfigWriter::new(link_parent.join("existing-sub").join("ssh.json")).unwrap();
        assert!(matches!(
            nested_via_link.load(),
            Err(SshConfigWriterError::SymlinkOrEscapeBlocked { .. })
        ));
        assert!(matches!(
            nested_via_link.add(SshHostEntry::new("prod", "prod.example.com")),
            Err(SshConfigWriterError::SymlinkOrEscapeBlocked { .. })
        ));

        // 5. Symlinked sibling lockfile fails closed on both load and write.
        let lock_dir = private_root(&temp, "lock-link");
        let outside_lock = outside_dir.join("target.lock");
        private::replace_file(&outside_lock, b"untouched").unwrap();
        symlink(&outside_lock, lock_dir.join(".ssh.json.lock")).unwrap();
        let lock_writer = SshHostConfigWriter::in_dir(&lock_dir).unwrap();
        assert!(matches!(
            lock_writer.load(),
            Err(SshConfigWriterError::SymlinkOrEscapeBlocked { .. })
        ));
        assert!(matches!(
            lock_writer.add(SshHostEntry::new("prod", "prod.example.com")),
            Err(SshConfigWriterError::SymlinkOrEscapeBlocked { .. })
        ));
        assert_eq!(fs::read_to_string(&outside_lock).unwrap(), "untouched");
    }
}

#[cfg(unix)]
#[test]
fn hostile_permissions_unsafe_legacy_roots_and_hardlinks_fail_closed_without_modifying_files() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let temp = TempDir::new().unwrap();
    let root = private_root(&temp, "root");
    let writer = SshHostConfigWriter::in_dir(&root).unwrap();
    writer
        .add(SshHostEntry::new("prod", "prod.example.com"))
        .unwrap();
    let original_bytes = fs::read(writer.config_path()).unwrap();

    // 1. Unsafe group/world-readable or writable root directory must fail closed without silent
    //    `chmod` repair, leaving ssh.json byte-identical.
    for loose_dir_mode in [0o755, 0o750, 0o770, 0o775, 0o777] {
        fs::set_permissions(&root, fs::Permissions::from_mode(loose_dir_mode)).unwrap();
        assert!(
            matches!(
                writer.load(),
                Err(SshConfigWriterError::InsecurePermissions { .. })
            ),
            "load must reject root mode {loose_dir_mode:#05o}"
        );
        assert!(
            matches!(
                writer.add(SshHostEntry::new("extra", "extra.example.com")),
                Err(SshConfigWriterError::InsecurePermissions { .. })
            ),
            "add must reject root mode {loose_dir_mode:#05o}"
        );
        assert!(
            matches!(
                writer.update(SshHostEntry::new("prod", "changed.example.com")),
                Err(SshConfigWriterError::InsecurePermissions { .. })
            ),
            "update must reject root mode {loose_dir_mode:#05o}"
        );
        assert!(
            matches!(
                writer.remove("prod"),
                Err(SshConfigWriterError::InsecurePermissions { .. })
            ),
            "remove must reject root mode {loose_dir_mode:#05o}"
        );
        assert_eq!(
            fs::symlink_metadata(&root).unwrap().mode() & 0o777,
            loose_dir_mode,
            "unsafe legacy root permissions must not be silently mutated"
        );
        assert_eq!(fs::read(writer.config_path()).unwrap(), original_bytes);
    }
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();

    // 2. Existing nested parent directory (`.oms`) with loose mode fails closed.
    let nested_root = private_root(&temp, "nested");
    let nested_writer = SshHostConfigWriter::confined(&nested_root, ".oms/ssh.json").unwrap();
    nested_writer
        .add(SshHostEntry::new("bastion", "bastion.example.com"))
        .unwrap();
    fs::set_permissions(nested_root.join(".oms"), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(
        nested_writer.load(),
        Err(SshConfigWriterError::InsecurePermissions { .. })
    ));
    assert!(matches!(
        nested_writer.add(SshHostEntry::new("db", "db.example.com")),
        Err(SshConfigWriterError::InsecurePermissions { .. })
    ));

    // 3. Existing ssh.json with loose permissions (0640/0644/0660/0666) fails closed.
    let cfg_path = writer.config_path();
    for loose_file_mode in [0o640, 0o644, 0o660, 0o666] {
        fs::set_permissions(&cfg_path, fs::Permissions::from_mode(loose_file_mode)).unwrap();
        assert!(
            matches!(
                writer.load(),
                Err(SshConfigWriterError::InsecurePermissions { .. })
            ),
            "load must reject ssh.json mode {loose_file_mode:#05o}"
        );
        assert!(
            matches!(
                writer.add(SshHostEntry::new("extra", "extra.example.com")),
                Err(SshConfigWriterError::InsecurePermissions { .. })
            ),
            "add must reject ssh.json mode {loose_file_mode:#05o}"
        );
        assert_eq!(fs::read(&cfg_path).unwrap(), original_bytes);
    }
    fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600)).unwrap();

    // 4. Existing sibling lockfile with loose permissions fails closed.
    let lock_path = root.join(".ssh.json.lock");
    for loose_lock_mode in [0o640, 0o644, 0o660, 0o666] {
        fs::set_permissions(&lock_path, fs::Permissions::from_mode(loose_lock_mode)).unwrap();
        assert!(
            matches!(
                writer.load(),
                Err(SshConfigWriterError::InsecurePermissions { .. })
            ),
            "load must reject lockfile mode {loose_lock_mode:#05o}"
        );
        assert!(
            matches!(
                writer.add(SshHostEntry::new("extra", "extra.example.com")),
                Err(SshConfigWriterError::InsecurePermissions { .. })
            ),
            "add must reject lockfile mode {loose_lock_mode:#05o}"
        );
    }
    fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600)).unwrap();

    // 5. Hard-linked ssh.json or lockfile fails closed.
    let alias_cfg = root.join("hardlink-cfg");
    fs::hard_link(&cfg_path, &alias_cfg).unwrap();
    assert!(matches!(
        writer.load(),
        Err(SshConfigWriterError::SymlinkOrEscapeBlocked { .. })
    ));
    fs::remove_file(&alias_cfg).unwrap();

    let alias_lock = root.join("hardlink-lock");
    fs::hard_link(&lock_path, &alias_lock).unwrap();
    assert!(matches!(
        writer.add(SshHostEntry::new("extra", "extra.example.com")),
        Err(SshConfigWriterError::SymlinkOrEscapeBlocked { .. })
    ));
    fs::remove_file(&alias_lock).unwrap();

    // 6. Non-sticky world-writable ancestor directory fails closed even when child root is 0700.
    let open_ancestor = temp.path().join("world-open-ancestor");
    fs::create_dir(&open_ancestor).unwrap();
    fs::set_permissions(&open_ancestor, fs::Permissions::from_mode(0o777)).unwrap();
    let child_root = open_ancestor.join("private-child");
    private::create_dir_all(&child_root).unwrap();
    let ancestor_writer = SshHostConfigWriter::in_dir(&child_root).unwrap();
    assert!(matches!(
        ancestor_writer.add(SshHostEntry::new("prod", "prod.example.com")),
        Err(SshConfigWriterError::InsecurePermissions { .. })
    ));
    fs::set_permissions(&open_ancestor, fs::Permissions::from_mode(0o700)).unwrap();

    // 7. Foreign-owned directory fails closed when not running as root.
    if oms_platform_user::unix::effective_user_id() != 0 {
        let foreign_writer = SshHostConfigWriter::in_dir("/").unwrap();
        assert!(matches!(
            foreign_writer.load(),
            Err(SshConfigWriterError::InsecurePermissions { .. })
        ));
    }
}

#[cfg(unix)]
#[test]
fn post_open_ancestor_swap_keeps_lock_and_atomic_write_confined_to_original_directory() {
    use std::os::unix::fs::{MetadataExt as _, symlink};

    let temp = TempDir::new().unwrap();
    let ancestor = private_root(&temp, "ancestor");
    let config_dir = ancestor.join("cfg");
    private::create_dir_all(&config_dir).unwrap();
    let moved_ancestor = temp.path().join("ancestor-moved");
    let outside_victim = private_root(&temp, "outside-victim");
    let outside_cfg = outside_victim.join("cfg");
    private::create_dir_all(&outside_cfg).unwrap();

    let writer = SshHostConfigWriter::in_dir(&config_dir).unwrap();
    let moved_ancestor_for_hook = moved_ancestor.clone();
    let ancestor_for_hook = ancestor.clone();
    let outside_for_hook = outside_victim.clone();

    // Immediately after the writer opens `ConfinedConfigDir`, swap the ancestor directory to a
    // symlink pointing at `outside_victim`. Handle-relative lock, temp staging, sync, and atomic
    // rename must stay strictly inside the originally opened directory (`ancestor-moved/cfg`).
    writer
        .add_with_post_open_hook(
            SshHostEntry::new("confined", "confined.example.com").with_user("ops"),
            move || {
                fs::rename(&ancestor_for_hook, &moved_ancestor_for_hook).unwrap();
                symlink(&outside_for_hook, &ancestor_for_hook).unwrap();
            },
        )
        .unwrap();

    // Outside victim directory must remain completely untouched (no ssh.json, no lock, no temp).
    assert!(
        fs::read_dir(&outside_cfg).unwrap().next().is_none(),
        "swapped outside victim directory must never receive config, lock, or temp files"
    );

    // Original moved directory received both private 0o600 ssh.json and private 0o600 lockfile.
    let moved_cfg = moved_ancestor.join("cfg");
    let moved_json = moved_cfg.join("ssh.json");
    let moved_lock = moved_cfg.join(".ssh.json.lock");
    assert_eq!(
        fs::symlink_metadata(&moved_json).unwrap().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::symlink_metadata(&moved_lock).unwrap().mode() & 0o777,
        0o600
    );
    let verified_entries = SshHostConfigWriter::in_dir(&moved_cfg)
        .unwrap()
        .list()
        .unwrap();
    assert_eq!(verified_entries.len(), 1);
    assert_eq!(verified_entries[0].alias, "confined");

    // Any subsequent call through the now-symlinked ancestor path fails closed.
    assert!(matches!(
        writer.load(),
        Err(SshConfigWriterError::SymlinkOrEscapeBlocked { .. })
    ));
    assert!(matches!(
        writer.add(SshHostEntry::new("second", "second.example.com")),
        Err(SshConfigWriterError::SymlinkOrEscapeBlocked { .. })
    ));
}

#[cfg(unix)]
#[test]
fn lockfile_replacement_during_acquisition_fails_closed_without_writing_config() {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    let temp = TempDir::new().unwrap();
    let root = private_root(&temp, "cfg");
    let writer = SshHostConfigWriter::in_dir(&root).unwrap();
    writer
        .add(SshHostEntry::new("initial", "initial.example.com"))
        .unwrap();
    let original_bytes = fs::read(writer.config_path()).unwrap();
    let lock_path = root.join(".ssh.json.lock");

    // 1. Replacing the lockfile with a fresh regular inode between open and lock fails closed.
    let lock_for_swap = lock_path.clone();
    let swap_err = writer
        .add_with_pre_lock_hook(
            SshHostEntry::new("swapped", "swapped.example.com"),
            move || {
                fs::remove_file(&lock_for_swap).unwrap();
                private::replace_file(&lock_for_swap, b"").unwrap();
            },
        )
        .unwrap_err();
    assert!(
        matches!(
            swap_err,
            SshConfigWriterError::SymlinkOrEscapeBlocked { .. }
        ),
        "lockfile inode swap must fail closed, got {swap_err:?}"
    );
    assert_eq!(fs::read(writer.config_path()).unwrap(), original_bytes);

    // 2. Replacing the lockfile with a symlink between open and lock fails closed.
    let outside_target = temp.path().join("outside-lock-target");
    private::replace_file(&outside_target, b"victim").unwrap();
    let lock_for_link = lock_path.clone();
    let target_for_link = outside_target.clone();
    let link_err = writer
        .add_with_pre_lock_hook(
            SshHostEntry::new("linked", "linked.example.com"),
            move || {
                fs::remove_file(&lock_for_link).unwrap();
                symlink(&target_for_link, &lock_for_link).unwrap();
            },
        )
        .unwrap_err();
    assert!(
        matches!(
            link_err,
            SshConfigWriterError::SymlinkOrEscapeBlocked { .. }
        ),
        "symlink lock replacement must fail closed, got {link_err:?}"
    );
    assert_eq!(fs::read_to_string(&outside_target).unwrap(), "victim");
    assert_eq!(fs::read(writer.config_path()).unwrap(), original_bytes);

    // 3. Replacing the lockfile with a loose-permission file between open and lock fails closed.
    fs::remove_file(&lock_path).unwrap();
    private::replace_file(&lock_path, b"").unwrap();
    let lock_for_loose = lock_path.clone();
    let loose_err = writer
        .add_with_pre_lock_hook(SshHostEntry::new("loose", "loose.example.com"), move || {
            fs::remove_file(&lock_for_loose).unwrap();
            fs::write(&lock_for_loose, b"").unwrap();
            fs::set_permissions(&lock_for_loose, fs::Permissions::from_mode(0o644)).unwrap();
        })
        .unwrap_err();
    assert!(
        matches!(loose_err, SshConfigWriterError::InsecurePermissions { .. }),
        "loose lockfile replacement must fail closed, got {loose_err:?}"
    );
    assert_eq!(fs::read(writer.config_path()).unwrap(), original_bytes);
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
fn windows_junctions_ancestor_swap_lock_replacement_and_hostile_acls_fail_closed() {
    if is_wine() {
        return;
    }

    let temp = TempDir::new().unwrap();
    let outside = private_root(&temp, "outside");
    let outside_cfg = outside.join("cfg");
    private::create_dir_all(&outside_cfg).unwrap();

    // 1. Direct junction as config root fails closed.
    let root_junction = temp.path().join("root-junction");
    create_windows_junction(&outside, &root_junction);
    let junction_writer = SshHostConfigWriter::in_dir(&root_junction).unwrap();
    assert!(matches!(
        junction_writer.load(),
        Err(SshConfigWriterError::SymlinkOrEscapeBlocked { .. })
    ));
    assert!(matches!(
        junction_writer.add(SshHostEntry::new("prod", "prod.example.com")),
        Err(SshConfigWriterError::SymlinkOrEscapeBlocked { .. })
    ));

    // 2. Intermediate junction beneath confined root fails closed.
    let confined_root = private_root(&temp, "confined-root");
    let sub_junction = confined_root.join("sub-junction");
    create_windows_junction(&outside, &sub_junction);
    let nested_writer =
        SshHostConfigWriter::confined(&confined_root, "sub-junction/ssh.json").unwrap();
    assert!(matches!(
        nested_writer.add(SshHostEntry::new("prod", "prod.example.com")),
        Err(SshConfigWriterError::SymlinkOrEscapeBlocked { .. })
    ));

    // 3. Ancestor junction above root fails closed.
    let ancestor_writer =
        SshHostConfigWriter::new(root_junction.join("cfg").join("ssh.json")).unwrap();
    assert!(matches!(
        ancestor_writer.add(SshHostEntry::new("prod", "prod.example.com")),
        Err(SshConfigWriterError::SymlinkOrEscapeBlocked { .. })
    ));
    assert!(fs::read_dir(&outside_cfg).unwrap().next().is_none());

    // 4. Target directory swapped to a Windows junction after opening ConfinedConfigDir keeps the
    //    lock and atomic write confined inside the original moved directory (`FILE_SHARE_DELETE`).
    let swap_cfg = private_root(&temp, "swap-cfg");
    let moved_cfg = temp.path().join("swap-cfg-moved");
    let swap_writer = SshHostConfigWriter::in_dir(&swap_cfg).unwrap();
    let swap_for_hook = swap_cfg.clone();
    let moved_for_hook = moved_cfg.clone();
    let outside_for_hook = outside_cfg.clone();
    swap_writer
        .add_with_post_open_hook(
            SshHostEntry::new("win-confined", "win.example.com"),
            move || {
                fs::rename(&swap_for_hook, &moved_for_hook).unwrap();
                create_windows_junction(&outside_for_hook, &swap_for_hook);
            },
        )
        .unwrap();
    assert!(fs::read_dir(&outside_cfg).unwrap().next().is_none());
    let moved_entries = SshHostConfigWriter::in_dir(&moved_cfg)
        .unwrap()
        .list()
        .unwrap();
    assert_eq!(moved_entries.len(), 1);
    assert_eq!(moved_entries[0].alias, "win-confined");
    assert!(matches!(
        swap_writer.load(),
        Err(SshConfigWriterError::SymlinkOrEscapeBlocked { .. })
    ));

    // 5. Lockfile replacement between open and lock fails closed on Windows.
    let lock_root = private_root(&temp, "win-lock");
    let lock_writer = SshHostConfigWriter::in_dir(&lock_root).unwrap();
    lock_writer
        .add(SshHostEntry::new("base", "base.example.com"))
        .unwrap();
    let lock_path = lock_root.join(".ssh.json.lock");
    let replaced_backup = lock_root.join(".ssh.json.lock.old");
    let lock_for_hook = lock_path.clone();
    let backup_for_hook = replaced_backup.clone();
    let lock_err = lock_writer
        .add_with_pre_lock_hook(SshHostEntry::new("raced", "raced.example.com"), move || {
            fs::rename(&lock_for_hook, &backup_for_hook).unwrap();
            private::replace_file(&lock_for_hook, b"").unwrap();
        })
        .unwrap_err();
    assert!(matches!(
        lock_err,
        SshConfigWriterError::SymlinkOrEscapeBlocked { .. }
    ));

    // 6. Hostile Windows ACLs granting Everyone access on root, ssh.json, or lockfile fail closed.
    let acl_root = private_root(&temp, "win-acl");
    let acl_writer = SshHostConfigWriter::in_dir(&acl_root).unwrap();
    acl_writer
        .add(SshHostEntry::new("sec", "sec.example.com"))
        .unwrap();

    grant_windows_everyone_access(&acl_writer.config_path(), "R");
    assert!(matches!(
        acl_writer.load(),
        Err(SshConfigWriterError::InsecurePermissions { .. })
    ));
    private::restrict_existing(&acl_writer.config_path()).unwrap();

    grant_windows_everyone_access(&acl_root.join(".ssh.json.lock"), "F");
    assert!(matches!(
        acl_writer.add(SshHostEntry::new("sec2", "sec2.example.com")),
        Err(SshConfigWriterError::InsecurePermissions { .. })
    ));
    private::restrict_existing(&acl_root.join(".ssh.json.lock")).unwrap();

    grant_windows_everyone_access(&acl_root, "(OI)(CI)F");
    assert!(matches!(
        acl_writer.load(),
        Err(SshConfigWriterError::InsecurePermissions { .. })
    ));
    assert!(matches!(
        acl_writer.add(SshHostEntry::new("sec3", "sec3.example.com")),
        Err(SshConfigWriterError::InsecurePermissions { .. })
    ));
}

#[cfg(target_os = "macos")]
struct MacOsAclGuard {
    paths: Vec<PathBuf>,
}

#[cfg(target_os = "macos")]
impl Drop for MacOsAclGuard {
    fn drop(&mut self) {
        for path in &self.paths {
            drop(
                std::process::Command::new("/bin/chmod")
                    .arg("-N")
                    .arg(path)
                    .output(),
            );
        }
    }
}

#[cfg(target_os = "macos")]
fn add_macos_acl(path: &Path, rule: &str) {
    let output = std::process::Command::new("/bin/chmod")
        .args(["+a", rule])
        .arg(path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "chmod +a `{rule}` on `{}` failed: {output:?}",
        path.display()
    );
}

#[cfg(target_os = "macos")]
fn clear_macos_acls(path: &Path) {
    let output = std::process::Command::new("/bin/chmod")
        .arg("-N")
        .arg(path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "chmod -N on `{}` failed: {output:?}",
        path.display()
    );
}

#[cfg(target_os = "macos")]
#[test]
fn macos_hostile_acls_on_root_config_and_lockfile_fail_closed() {
    let temp = TempDir::new().unwrap();
    let acl_root = private_root(&temp, "macos-acl");
    let acl_writer = SshHostConfigWriter::in_dir(&acl_root).unwrap();
    acl_writer
        .add(SshHostEntry::new("sec", "sec.example.com"))
        .unwrap();
    let cfg_path = acl_writer.config_path();
    let lock_path = acl_root.join(".ssh.json.lock");
    let original_bytes = fs::read(&cfg_path).unwrap();
    let _guard = MacOsAclGuard {
        paths: vec![cfg_path.clone(), lock_path.clone(), acl_root.clone()],
    };

    // 1. Hostile ACL on 0600 ssh.json fails closed on load and write without mutation.
    add_macos_acl(&cfg_path, "group:everyone allow write");
    assert!(matches!(
        acl_writer.load(),
        Err(SshConfigWriterError::InsecurePermissions { .. })
    ));
    assert!(matches!(
        acl_writer.add(SshHostEntry::new("sec2", "sec2.example.com")),
        Err(SshConfigWriterError::InsecurePermissions { .. })
    ));
    assert_eq!(fs::read(&cfg_path).unwrap(), original_bytes);
    clear_macos_acls(&cfg_path);

    // 2. Hostile ACL on 0600 lockfile fails closed.
    add_macos_acl(&lock_path, "user:nobody allow write");
    assert!(matches!(
        acl_writer.add(SshHostEntry::new("sec2", "sec2.example.com")),
        Err(SshConfigWriterError::InsecurePermissions { .. })
    ));
    assert_eq!(fs::read(&cfg_path).unwrap(), original_bytes);
    clear_macos_acls(&lock_path);

    // 3. Hostile ACL on 0700 root directory fails closed.
    add_macos_acl(&acl_root, "group:everyone allow add_file");
    assert!(matches!(
        acl_writer.load(),
        Err(SshConfigWriterError::InsecurePermissions { .. })
    ));
    assert!(matches!(
        acl_writer.add(SshHostEntry::new("sec3", "sec3.example.com")),
        Err(SshConfigWriterError::InsecurePermissions { .. })
    ));
    assert_eq!(fs::read(&cfg_path).unwrap(), original_bytes);
    clear_macos_acls(&acl_root);

    // 4. After stripping hostile ACLs, load and write succeed again.
    acl_writer
        .add(SshHostEntry::new("restored", "restored.example.com"))
        .unwrap();
    assert_eq!(acl_writer.list().unwrap().len(), 2);
}
