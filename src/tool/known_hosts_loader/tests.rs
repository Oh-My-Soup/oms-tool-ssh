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

#[test]
fn macos_acl_error_mapping_fails_closed_with_expected_error_variants() {
    let inspected = Path::new("/Users/alice/.ssh/known_hosts");

    let perm_err = map_macos_acl_error(
        &MacOsAclError::PermissiveAcl("0: group:everyone allow write".to_owned()),
        "verify macOS extended ACL",
        inspected,
        "~/.ssh/known_hosts",
    );
    assert!(matches!(perm_err, SshError::CapabilityDenied(_)));

    let identity_err = map_macos_acl_error(
        &MacOsAclError::IdentityMismatch("target vanished".to_owned()),
        "verify macOS extended ACL",
        inspected,
        "~/.ssh/known_hosts",
    );
    assert!(matches!(identity_err, SshError::CapabilityDenied(_)));

    let inspection_err = map_macos_acl_error(
        &MacOsAclError::InspectionFailed("ls failed".to_owned()),
        "verify macOS extended ACL",
        inspected,
        "~/.ssh/known_hosts",
    );
    assert!(matches!(inspection_err, SshError::Transport(_)));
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
            let err = verify_opened_known_hosts_file(&opened, etc_hosts, "/etc/hosts").unwrap_err();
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

#[cfg(target_os = "macos")]
struct MacOsAclCleanupGuard {
    paths: Vec<PathBuf>,
}

#[cfg(target_os = "macos")]
impl Drop for MacOsAclCleanupGuard {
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
fn set_macos_xattr(path: &Path, attr_name: &str, attr_value: &str) {
    let output = std::process::Command::new("/usr/bin/xattr")
        .args(["-w", attr_name, attr_value])
        .arg(path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "xattr -w `{attr_name}` on `{}` failed: {output:?}",
        path.display()
    );
}

#[cfg(target_os = "macos")]
#[test]
fn macos_hostile_known_hosts_acls_xattr_masking_inherited_acls_and_post_open_race_fail_closed() {
    let temp = TempDir::new().unwrap();
    let dir = private_dir(&temp, "macos-ssh");
    let kh_path = dir.join("known_hosts");
    let inherit_dir = private_dir(&temp, "macos-inherit");
    let inherited_kh = inherit_dir.join("known_hosts");
    let _cleanup = MacOsAclCleanupGuard {
        paths: vec![
            kh_path.clone(),
            dir.clone(),
            inherited_kh.clone(),
            inherit_dir.clone(),
        ],
    };

    let key = PresentedHostKey::ed25519_from_raw_32([0x75; 32]);
    private::replace_file(
        &kh_path,
        format!("{}\n", key.to_known_hosts_line("mac.example.com", 22)).as_bytes(),
    )
    .unwrap();

    // Baseline 0700 parent + 0600 file loads cleanly.
    let baseline = load_confined_known_hosts(kh_path.to_str().unwrap()).unwrap();
    assert!(
        baseline
            .verify_host_key("mac.example.com", 22, &key)
            .is_ok()
    );

    // Benign strictly-restrictive `deny delete` ACL (like macOS's default folder protection)
    // still loads cleanly on both parent directory and file.
    add_macos_acl(&dir, "group:everyone deny delete");
    add_macos_acl(&kh_path, "group:everyone deny delete");
    let deny_only = load_confined_known_hosts(kh_path.to_str().unwrap()).unwrap();
    assert!(
        deny_only
            .verify_host_key("mac.example.com", 22, &key)
            .is_ok()
    );
    clear_macos_acls(&kh_path);
    clear_macos_acls(&dir);

    // 1. Hostile extended ACLs on the 0600 `known_hosts` file fail closed with CapabilityDenied.
    for hostile_rule in [
        "group:everyone allow read",
        "group:everyone allow write",
        "user:nobody allow write",
        "group:staff allow read,write",
    ] {
        add_macos_acl(&kh_path, hostile_rule);
        let err = load_confined_known_hosts(kh_path.to_str().unwrap()).unwrap_err();
        assert!(
            matches!(err, SshError::CapabilityDenied(_)),
            "file ACL `{hostile_rule}` must fail closed, got {err:?}"
        );
        clear_macos_acls(&kh_path);
    }

    // 2. Mixed benign `deny` + hostile `allow` ACL on 0600 file still fails closed.
    add_macos_acl(&kh_path, "group:everyone deny delete");
    add_macos_acl(&kh_path, "user:nobody allow write");
    let mixed_err = load_confined_known_hosts(kh_path.to_str().unwrap()).unwrap_err();
    assert!(
        matches!(mixed_err, SshError::CapabilityDenied(_)),
        "mixed deny+allow file ACL must fail closed, got {mixed_err:?}"
    );
    clear_macos_acls(&kh_path);

    // 3. Extended attribute (`@` masking `+` in `ls -l`) MUST NOT bypass extended-ACL checks!
    set_macos_xattr(&kh_path, "com.oms.test.mask", "1");
    add_macos_acl(&kh_path, "group:everyone allow write");
    let masked_err = load_confined_known_hosts(kh_path.to_str().unwrap()).unwrap_err();
    assert!(
        matches!(masked_err, SshError::CapabilityDenied(_)),
        "xattr `@` masking `+` must not bypass hostile file ACL detection, got {masked_err:?}"
    );
    clear_macos_acls(&kh_path);
    // Keeping only the harmless xattr (zero ACLs) loads cleanly.
    let xattr_only = load_confined_known_hosts(kh_path.to_str().unwrap()).unwrap();
    assert!(
        xattr_only
            .verify_host_key("mac.example.com", 22, &key)
            .is_ok()
    );

    // 4. Hostile extended ACLs on the 0700 parent directory fail closed even while file is 0600.
    for hostile_dir_rule in [
        "group:everyone allow list",
        "group:everyone allow add_file",
        "user:nobody allow add_file,delete_child",
    ] {
        add_macos_acl(&dir, hostile_dir_rule);
        let err = load_confined_known_hosts(kh_path.to_str().unwrap()).unwrap_err();
        assert!(
            matches!(err, SshError::CapabilityDenied(_)),
            "parent dir ACL `{hostile_dir_rule}` must fail closed, got {err:?}"
        );
        clear_macos_acls(&dir);
    }

    // 5. Inherited `allow` ACL on a newly created 0600 file fails closed even after clearing the
    //    parent directory's ACL.
    add_macos_acl(
        &inherit_dir,
        "group:everyone allow list,add_file,file_inherit,directory_inherit",
    );
    private::replace_file(
        &inherited_kh,
        format!("{}\n", key.to_known_hosts_line("mac.example.com", 22)).as_bytes(),
    )
    .unwrap();
    clear_macos_acls(&inherit_dir);
    let inherited_err = load_confined_known_hosts(inherited_kh.to_str().unwrap()).unwrap_err();
    assert!(
        matches!(inherited_err, SshError::CapabilityDenied(_)),
        "inherited permissive ACL on 0600 known_hosts must fail closed, got {inherited_err:?}"
    );
    clear_macos_acls(&inherited_kh);
    let cleaned_inherited = load_confined_known_hosts(inherited_kh.to_str().unwrap()).unwrap();
    assert!(
        cleaned_inherited
            .verify_host_key("mac.example.com", 22, &key)
            .is_ok()
    );

    // 6. Post-open ACL weakening on `known_hosts` fails closed before reading a single byte.
    let kh_for_hook = kh_path.clone();
    let race_err = load_confined_known_hosts_inner(
        kh_path.to_str().unwrap(),
        || {},
        move || {
            add_macos_acl(&kh_for_hook, "group:everyone allow write");
        },
    )
    .unwrap_err();
    assert!(
        matches!(race_err, SshError::CapabilityDenied(_)),
        "post-open macOS ACL weakening must fail closed, got {race_err:?}"
    );
    clear_macos_acls(&kh_path);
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
