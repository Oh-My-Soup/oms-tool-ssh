//! Unit tests for `ControlMaster` socket path budgets, config clamping, and socket directory
//! ownership enforcement.

use super::*;

#[test]
fn ephemeral_base_dir_falls_back_to_short_tmp_when_macos_temp_dir_exceeds_sun_path() {
    let macos_temp = Path::new("/var/folders/ab/0123456789abcdefghijklmnopqrst/T/");
    assert_eq!(
        select_ephemeral_base_dir(macos_temp, true),
        PathBuf::from("/tmp")
    );
    let chosen_probe = select_ephemeral_base_dir(macos_temp, true)
        .join(format!("{EPHEMERAL_DIR_PREFIX}123456"))
        .join(format!("m-{}.sock", "0".repeat(16)));
    assert!(
        control_path_fits_sun_path(&chosen_probe, true),
        "chosen fallback `{}` must fit macOS 104-byte sun_path budget",
        chosen_probe.display()
    );

    // Short temp directories keep using the configured temp_dir; deep Linux TMPDIR falls back.
    let short_temp = Path::new("/tmp");
    assert_eq!(select_ephemeral_base_dir(short_temp, true), short_temp);
    assert_eq!(select_ephemeral_base_dir(short_temp, false), short_temp);
    let private_tmp = Path::new("/private/tmp");
    assert_eq!(select_ephemeral_base_dir(private_tmp, true), private_tmp);
    let deep_linux_tmp = PathBuf::from(format!("/{}", "x".repeat(65)));
    assert_eq!(
        select_ephemeral_base_dir(&deep_linux_tmp, false),
        PathBuf::from("/tmp")
    );
}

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
fn private_socket_dir_verification_rejects_foreign_owner_even_when_chmod_succeeds() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().join("cm-sock");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();

    // Real path hardens an owner-owned 0755 directory to 0700 and passes check_private.
    ensure_private_socket_dir(&dir).expect("owner-owned directory must pass");
    assert_eq!(fs::symlink_metadata(&dir).unwrap().mode() & 0o777, 0o700);

    // Simulate running as root where chmod(0o700) succeeds on a foreign-owned directory,
    // while `check_private` detects the foreign owner and rejects it fail-closed.
    let err = ensure_private_socket_dir_with(
        &dir,
        |path| fs::set_permissions(path, fs::Permissions::from_mode(0o700)),
        |_path| {
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "it belongs to user 1000, not to user 0",
            ))
        },
    )
    .expect_err("foreign-owned socket dir must fail closed after chmod");
    assert!(matches!(err, SshError::CapabilityDenied(_)), "{err:?}");
    assert!(
        err.to_string().contains("owner-private check"),
        "unexpected error: {err}"
    );
}
