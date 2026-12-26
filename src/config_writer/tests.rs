//! Behavior-oriented tests for `ssh.json` host config validation, confinement, and persistence.

use std::{fs, path::PathBuf};

use tempfile::TempDir;

use super::*;
use crate::known_hosts::PresentedHostKey;

fn sample_fingerprint() -> String {
    PresentedHostKey::ed25519_from_raw_32([0x42; 32]).sha256_fingerprint
}

#[test]
fn list_add_update_remove_roundtrip_persists_valid_private_json() {
    let temp = TempDir::new().unwrap();
    let writer = SshHostConfigWriter::in_dir(temp.path()).unwrap();

    assert_eq!(writer.list().unwrap(), Vec::new());
    assert!(writer.load().unwrap().is_empty());

    let fingerprint = sample_fingerprint();
    let prod = SshHostEntry::new("prod", "prod.example.com")
        .with_user("deploy")
        .with_port(2222)
        .with_identity_file("~/.ssh/id_ed25519")
        .with_known_hosts_path("/home/deploy/.ssh/known_hosts")
        .with_strict_host_key_mode(StrictHostKeyMode::PinnedFingerprint)
        .with_host_key_fingerprint(fingerprint.clone())
        .with_description("Production API cluster (us-east-1)")
        .with_tags(vec!["prod".to_owned(), "tier:api".to_owned()])
        .with_compat(true);

    let staging = SshHostEntry::new("alpha-staging", "[2001:db8::10]").with_user("ops");

    writer.add(prod.clone()).unwrap();
    writer.add(staging.clone()).unwrap();

    // Duplicate alias must fail closed without clobbering.
    let dup = writer.add(SshHostEntry::new("prod", "other.example.com"));
    assert!(matches!(dup, Err(SshConfigWriterError::DuplicateHostAlias(alias)) if alias == "prod"));

    // List returns entries in deterministic sorted alias order.
    let listed = writer.list().unwrap();
    assert_eq!(listed, vec![staging.clone(), prod.clone()]);

    // Update modifies an existing entry and rejects missing aliases.
    let updated_prod = prod
        .clone()
        .with_port(2200)
        .with_description("Production API cluster (rotated)");
    writer.update(updated_prod.clone()).unwrap();
    assert!(matches!(
        writer.update(SshHostEntry::new("missing", "missing.example.com")),
        Err(SshConfigWriterError::HostNotFound(alias)) if alias == "missing"
    ));

    let reloaded = writer.load().unwrap();
    assert_eq!(reloaded.len(), 2);
    assert_eq!(reloaded.get("prod"), Some(&updated_prod));
    assert_eq!(reloaded.get("alpha-staging"), Some(&staging));

    // Endpoint conversion succeeds for validated entries.
    let endpoint = updated_prod.to_endpoint().unwrap();
    assert_eq!(endpoint.host, "prod.example.com");
    assert_eq!(endpoint.username.as_deref(), Some("deploy"));
    assert_eq!(endpoint.port, 2200);
    assert!(endpoint.explicit_port);

    // Persisted file is valid pretty JSON with 0o600 private permissions on Unix.
    let path = writer.config_path();
    let raw = fs::read_to_string(&path).unwrap();
    assert!(raw.ends_with('\n'));
    let parsed: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(parsed["hosts"]["prod"]["port"], 2200);
    assert_eq!(
        parsed["hosts"]["prod"]["host_key_fingerprint"],
        serde_json::Value::String(fingerprint)
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let mode = fs::symlink_metadata(&path).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o600, "ssh.json must be written privately with 0o600");
        private::check_private(&path).unwrap();
    }

    // Remove deletes the target entry and rejects missing aliases.
    let removed = writer.remove("prod").unwrap();
    assert_eq!(removed, updated_prod);
    assert_eq!(writer.list().unwrap(), vec![staging]);
    assert!(matches!(
        writer.remove("prod"),
        Err(SshConfigWriterError::HostNotFound(alias)) if alias == "prod"
    ));
}

#[test]
fn leading_dash_empty_and_invalid_port_values_fail_closed() {
    let temp = TempDir::new().unwrap();
    let writer = SshHostConfigWriter::in_dir(temp.path()).unwrap();

    for bad_alias in [
        "",
        "-prod",
        "-oProxyCommand=sh",
        ".hidden",
        "..",
        "a b",
        "a/b",
    ] {
        let res = writer.add(SshHostEntry::new(bad_alias, "prod.example.com"));
        assert!(res.is_err(), "alias `{bad_alias}` must be rejected");
    }

    for bad_host in [
        "",
        "-oProxyCommand=sh",
        "-F/tmp/cfg",
        "bad host",
        "host;id",
        ".",
        "..",
        "a..b",
        ":::",
        "[:::]",
    ] {
        let res = writer.add(SshHostEntry::new("prod", bad_host));
        assert!(res.is_err(), "host `{bad_host}` must be rejected");
    }

    for bad_user in ["", "-root", "-oProxyCommand=id", "bad user", "root;id"] {
        let entry = SshHostEntry::new("prod", "prod.example.com").with_user(bad_user);
        assert!(
            writer.add(entry).is_err(),
            "user `{bad_user}` must be rejected"
        );
    }

    for bad_key_path in [
        "",
        "-/home/user/.ssh/id_ed25519",
        "-oProxyCommand=sh",
        "/tmp/key with space",
        "/tmp/../../../etc/shadow",
        "~root/.ssh/id_rsa",
        "~/",
        ".",
        "/tmp/.",
        "~/.ssh/.",
        "./.",
        "/tmp/key;id",
        "/tmp/key$(id)",
    ] {
        let entry = SshHostEntry::new("prod", "prod.example.com").with_identity_file(bad_key_path);
        assert!(
            writer.add(entry).is_err(),
            "identity_file `{bad_key_path}` must be rejected"
        );
        let kh_entry =
            SshHostEntry::new("prod", "prod.example.com").with_known_hosts_path(bad_key_path);
        assert!(
            writer.add(kh_entry).is_err(),
            "known_hosts_path `{bad_key_path}` must be rejected"
        );
    }

    // Port 0 must be rejected.
    let zero_port = SshHostEntry::new("prod", "prod.example.com").with_port(0);
    assert!(matches!(
        writer.add(zero_port),
        Err(SshConfigWriterError::InvalidPort(0))
    ));

    // PinnedFingerprint mode without a fingerprint, or malformed fingerprint, must fail closed.
    let missing_fp = SshHostEntry::new("prod", "prod.example.com")
        .with_strict_host_key_mode(StrictHostKeyMode::PinnedFingerprint);
    assert!(matches!(
        writer.add(missing_fp),
        Err(SshConfigWriterError::InvalidFingerprint(_))
    ));

    let bad_fp =
        SshHostEntry::new("prod", "prod.example.com").with_host_key_fingerprint("MD5:aa:bb:cc");
    assert!(matches!(
        writer.add(bad_fp),
        Err(SshConfigWriterError::InvalidFingerprint(_))
    ));

    // Remove also rejects option-injected aliases.
    assert!(matches!(
        writer.remove("-oProxyCommand=id"),
        Err(SshConfigWriterError::OptionInjectionBlocked(_))
    ));

    // No file should have been created by any rejected operation.
    assert!(!writer.config_path().exists());
}

#[test]
fn dangerous_directives_percent_tokens_and_control_chars_are_rejected() {
    let temp = TempDir::new().unwrap();
    let writer = SshHostConfigWriter::in_dir(temp.path()).unwrap();

    for directive in [
        "ProxyCommand",
        "proxy_command",
        "LocalCommand",
        "PermitLocalCommand",
        "RemoteCommand",
        "KnownHostsCommand",
        "Match exec",
        "match  exec",
        "MatchExec",
    ] {
        assert!(matches!(
            writer.add(SshHostEntry::new(directive, "prod.example.com")),
            Err(SshConfigWriterError::DangerousDirectiveRejected(_))
        ));
        assert!(matches!(
            writer.add(
                SshHostEntry::new("prod", "prod.example.com")
                    .with_description(format!("uses {directive} nc host 22"))
            ),
            Err(SshConfigWriterError::DangerousDirectiveRejected(_))
        ));
        assert!(matches!(
            writer.add(
                SshHostEntry::new("prod", "prod.example.com")
                    .with_identity_file(format!("/tmp/{directive}_key"))
            ),
            Err(SshConfigWriterError::DangerousDirectiveRejected(_))
        ));
    }

    // OpenSSH `%`-token injection across fields.
    assert!(matches!(
        writer.add(SshHostEntry::new("prod%h", "prod.example.com")),
        Err(SshConfigWriterError::OptionInjectionBlocked(_))
    ));
    assert!(matches!(
        writer.add(SshHostEntry::new("prod", "%h.example.com")),
        Err(SshConfigWriterError::OptionInjectionBlocked(_))
    ));
    assert!(matches!(
        writer.add(SshHostEntry::new("prod", "prod.example.com").with_user("ops%r")),
        Err(SshConfigWriterError::OptionInjectionBlocked(_))
    ));
    assert!(matches!(
        writer.add(
            SshHostEntry::new("prod", "prod.example.com")
                .with_identity_file("~/.ssh/%r_id_ed25519")
        ),
        Err(SshConfigWriterError::OptionInjectionBlocked(_))
    ));
    assert!(matches!(
        writer.add(
            SshHostEntry::new("prod", "prod.example.com")
                .with_description("connect via %h:%p token")
        ),
        Err(SshConfigWriterError::OptionInjectionBlocked(_))
    ));
    assert!(matches!(
        writer
            .add(SshHostEntry::new("prod", "prod.example.com").with_tags(vec!["env%n".to_owned()])),
        Err(SshConfigWriterError::OptionInjectionBlocked(_))
    ));

    // Control characters, NUL, ESC, tab-separated Match Exec, and Unicode bidirectional overrides.
    for evil in [
        "prod\0x",
        "prod\nline",
        "prod\x1b[31m",
        "prod\u{202E}txt",
        "Match\tExec id",
    ] {
        assert!(matches!(
            writer.add(SshHostEntry::new("prod", "prod.example.com").with_description(evil)),
            Err(SshConfigWriterError::OptionInjectionBlocked(_))
        ));
    }

    // On-disk ssh.json with dangerous directive keys or TOFU host-key mode fails closed.
    let path = writer.config_path();
    for bad_json in [
        r#"{"hosts":{"prod":{"host":"prod.example.com","ProxyCommand":"nc %h %p"}}}"#,
        r#"{"hosts":{"prod":{"host":"prod.example.com","LocalCommand":"id"}}}"#,
        r#"{"hosts":{"prod":{"host":"prod.example.com","PermitLocalCommand":true}}}"#,
        r#"{"hosts":{"prod":{"host":"prod.example.com","RemoteCommand":"/bin/sh"}}}"#,
        r#"{"hosts":{"prod":{"host":"prod.example.com","strict_host_key_mode":"no"}}}"#,
        r#"{"hosts":{"prod":{"host":"prod.example.com","strict_host_key_mode":"accept-new"}}}"#,
    ] {
        fs::write(&path, bad_json).unwrap();
        let err = writer.load().unwrap_err();
        assert!(
            matches!(
                err,
                SshConfigWriterError::DangerousDirectiveRejected(_)
                    | SshConfigWriterError::OptionInjectionBlocked(_)
            ),
            "unexpected error for `{bad_json}`: {err:?}"
        );
    }
}

#[test]
fn plaintext_passwords_passphrases_and_private_keys_are_rejected_without_echoing() {
    let temp = TempDir::new().unwrap();
    let writer = SshHostConfigWriter::in_dir(temp.path()).unwrap();

    // Reject PEM private key pasted into identity_file or description without echoing content.
    let secret_pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nSUPER_SECRET_KEY_BODY\n-----END OPENSSH PRIVATE KEY-----";
    let key_err = writer
        .add(SshHostEntry::new("prod", "prod.example.com").with_identity_file(secret_pem))
        .unwrap_err();
    assert!(matches!(
        key_err,
        SshConfigWriterError::RawCredentialRejected(_)
    ));
    assert!(!key_err.to_string().contains("SUPER_SECRET_KEY_BODY"));

    // Reject plaintext password embedded in description or host authority without echoing it.
    let pw_err = writer
        .add(
            SshHostEntry::new("prod", "prod.example.com")
                .with_description("password=ULTRA_SECRET_PW_123"),
        )
        .unwrap_err();
    assert!(matches!(
        pw_err,
        SshConfigWriterError::RawCredentialRejected(_)
    ));
    assert!(!pw_err.to_string().contains("ULTRA_SECRET_PW_123"));

    let uri_pw_err = writer
        .add(SshHostEntry::new(
            "prod",
            "admin:ULTRA_SECRET_PW_456@prod.example.com",
        ))
        .unwrap_err();
    assert!(matches!(
        uri_pw_err,
        SshConfigWriterError::RawCredentialRejected(_)
    ));
    assert!(!uri_pw_err.to_string().contains("ULTRA_SECRET_PW_456"));

    // Reject legacy ssh.json containing a `password` or `passphrase` field without echoing or clobbering.
    let raw_secret_json =
        r#"{"hosts":{"prod":{"host":"prod.example.com","password":"TOP_SECRET_VALUE"}}}"#;
    fs::write(writer.config_path(), raw_secret_json).unwrap();

    let load_err = writer.load().unwrap_err();
    assert!(matches!(
        load_err,
        SshConfigWriterError::RawCredentialRejected(_)
    ));
    assert!(!load_err.to_string().contains("TOP_SECRET_VALUE"));

    let add_err = writer
        .add(SshHostEntry::new("other", "other.example.com"))
        .unwrap_err();
    assert!(matches!(
        add_err,
        SshConfigWriterError::RawCredentialRejected(_)
    ));
    assert_eq!(
        fs::read_to_string(writer.config_path()).unwrap(),
        raw_secret_json
    );
}

#[test]
fn symlink_and_traversal_paths_are_rejected_for_file_and_parent() {
    // Reject lexical `..` traversal on constructors.
    assert!(matches!(
        SshHostConfigWriter::new(PathBuf::from("/tmp/sandbox/../escape/ssh.json")),
        Err(SshConfigWriterError::SymlinkOrEscapeBlocked { .. })
    ));
    let temp = TempDir::new().unwrap();
    assert!(matches!(
        SshHostConfigWriter::confined(temp.path(), "../escape/ssh.json"),
        Err(SshConfigWriterError::SymlinkOrEscapeBlocked { .. })
    ));

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        // 1. Direct symlink ssh.json pointing to an outside target must be refused on load and write.
        let outside_dir = TempDir::new().unwrap();
        let outside_target = outside_dir.path().join("outside.json");
        let outside_original = r#"{"hosts":{"victim":{"host":"victim.example.com"}}}"#;
        fs::write(&outside_target, outside_original).unwrap();

        let symlink_file = temp.path().join("ssh.json");
        symlink(&outside_target, &symlink_file).unwrap();

        let writer = SshHostConfigWriter::in_dir(temp.path()).unwrap();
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
        let dangling_dir = TempDir::new().unwrap();
        let dangling_target = outside_dir.path().join("does-not-exist.json");
        symlink(&dangling_target, dangling_dir.path().join("ssh.json")).unwrap();
        let dangling_writer = SshHostConfigWriter::in_dir(dangling_dir.path()).unwrap();
        assert!(matches!(
            dangling_writer.load(),
            Err(SshConfigWriterError::SymlinkOrEscapeBlocked { .. })
        ));
        assert!(matches!(
            dangling_writer.add(SshHostEntry::new("prod", "prod.example.com")),
            Err(SshConfigWriterError::SymlinkOrEscapeBlocked { .. })
        ));
        assert!(!dangling_target.exists());

        // 3. Symlink parent directory must fail closed for both `new` and `confined`.
        let link_parent = temp.path().join("linked-dir");
        symlink(outside_dir.path(), &link_parent).unwrap();

        let parent_writer = SshHostConfigWriter::new(link_parent.join("ssh.json")).unwrap();
        assert!(matches!(
            parent_writer.load(),
            Err(SshConfigWriterError::SymlinkOrEscapeBlocked { .. })
        ));
        assert!(matches!(
            parent_writer.add(SshHostEntry::new("prod", "prod.example.com")),
            Err(SshConfigWriterError::SymlinkOrEscapeBlocked { .. })
        ));

        let confined_writer =
            SshHostConfigWriter::confined(temp.path(), "linked-dir/ssh.json").unwrap();
        assert!(matches!(
            confined_writer.load(),
            Err(SshConfigWriterError::SymlinkOrEscapeBlocked { .. })
        ));
        assert!(matches!(
            confined_writer.add(SshHostEntry::new("prod", "prod.example.com")),
            Err(SshConfigWriterError::SymlinkOrEscapeBlocked { .. })
        ));
        // 4. Intermediate symlink ancestor with an existing subdirectory must fail closed too.
        let nested_outside = outside_dir.path().join("existing-sub");
        fs::create_dir(&nested_outside).unwrap();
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
    }
}

#[test]
fn oversized_corrupt_duplicate_key_and_host_limit_files_fail_closed_without_clobbering() {
    let temp = TempDir::new().unwrap();
    let writer = SshHostConfigWriter::in_dir(temp.path())
        .unwrap()
        .with_max_file_bytes(128)
        .unwrap()
        .with_max_hosts(2)
        .unwrap();

    // 1. Oversized ssh.json fails closed via bounded read truncation check and is not clobbered.
    let oversized = format!(
        r#"{{"hosts":{{"big":{{"host":"big.example.com","description":"{}"}}}}}}"#,
        "a".repeat(200)
    );
    fs::write(writer.config_path(), &oversized).unwrap();
    assert!(matches!(
        writer.load(),
        Err(SshConfigWriterError::FileTooLarge { limit_bytes: 128 })
    ));
    assert!(matches!(
        writer.add(SshHostEntry::new("prod", "prod.example.com")),
        Err(SshConfigWriterError::FileTooLarge { limit_bytes: 128 })
    ));
    assert_eq!(fs::read_to_string(writer.config_path()).unwrap(), oversized);

    // 2. Corrupt JSON fails closed and is never silently overwritten.
    let corrupt = "{ not valid json";
    fs::write(writer.config_path(), corrupt).unwrap();
    assert!(matches!(
        writer.load(),
        Err(SshConfigWriterError::CorruptConfig { .. })
    ));
    assert!(matches!(
        writer.add(SshHostEntry::new("prod", "prod.example.com")),
        Err(SshConfigWriterError::CorruptConfig { .. })
    ));
    assert!(matches!(
        writer.remove("prod"),
        Err(SshConfigWriterError::CorruptConfig { .. })
    ));
    assert_eq!(fs::read_to_string(writer.config_path()).unwrap(), corrupt);

    // 3. Duplicate JSON keys inside `hosts` fail closed without clobbering.
    let duplicate_keys =
        r#"{"hosts":{"prod":{"host":"a.example.com"},"prod":{"host":"b.example.com"}}}"#;
    fs::write(writer.config_path(), duplicate_keys).unwrap();
    assert!(matches!(
        writer.load(),
        Err(SshConfigWriterError::CorruptConfig { .. })
    ));
    assert_eq!(
        fs::read_to_string(writer.config_path()).unwrap(),
        duplicate_keys
    );

    // 4. Bounded host count limit enforced cleanly on `add` and `load`.
    fs::remove_file(writer.config_path()).unwrap();
    let bounded_writer = SshHostConfigWriter::in_dir(temp.path())
        .unwrap()
        .with_max_hosts(2)
        .unwrap();
    bounded_writer
        .add(SshHostEntry::new("h1", "h1.example.com"))
        .unwrap();
    bounded_writer
        .add(SshHostEntry::new("h2", "h2.example.com"))
        .unwrap();
    assert!(matches!(
        bounded_writer.add(SshHostEntry::new("h3", "h3.example.com")),
        Err(SshConfigWriterError::HostLimitExceeded { limit: 2 })
    ));
    assert_eq!(bounded_writer.list().unwrap().len(), 2);
}

#[test]
fn nested_confined_config_creates_private_parent_directories_and_loads_legacy_keys() {
    let temp = TempDir::new().unwrap();
    let writer = SshHostConfigWriter::confined(temp.path(), ".oms/ssh.json").unwrap();

    // Missing nested directory loads as empty without creating files.
    assert_eq!(writer.list().unwrap(), Vec::new());
    assert!(!temp.path().join(".oms").exists());

    // First `add` creates private `.oms` directory and private `0o600` `ssh.json`.
    let added = writer
        .add(SshHostEntry::new("bastion", "bastion.example.com").with_user("jump"))
        .unwrap();
    assert_eq!(added.alias, "bastion");
    assert_eq!(writer.list().unwrap(), vec![added]);

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let dir_mode = fs::symlink_metadata(temp.path().join(".oms"))
            .unwrap()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        let file_mode = fs::symlink_metadata(writer.config_path()).unwrap().mode() & 0o777;
        assert_eq!(file_mode, 0o600);
    }

    // Legacy `username` and `keyPath` fields load cleanly and canonicalize on update.
    let legacy = r#"{"hosts":{"legacy":{"host":"legacy.example.com","username":"ops","keyPath":"~/.ssh/id_ed25519","compat":true}}}"#;
    fs::write(writer.config_path(), legacy).unwrap();
    let loaded = writer.list().unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].user.as_deref(), Some("ops"));
    assert_eq!(
        loaded[0].identity_file.as_deref(),
        Some("~/.ssh/id_ed25519")
    );
    assert_eq!(loaded[0].compat, Some(true));
}

#[test]
fn exact_byte_limit_boundary_and_error_conversions_behave_deterministically() {
    let temp = TempDir::new().unwrap();
    let base_writer = SshHostConfigWriter::in_dir(temp.path()).unwrap();
    let entry = SshHostEntry::new("app", "app.example.com").with_user("deploy");
    base_writer.add(entry.clone()).unwrap();

    let exact_bytes = fs::read(base_writer.config_path()).unwrap();
    let exact_len = exact_bytes.len();

    // Reading with limit == exact file length succeeds.
    let exact_writer = SshHostConfigWriter::in_dir(temp.path())
        .unwrap()
        .with_max_file_bytes(exact_len)
        .unwrap();
    assert_eq!(exact_writer.list().unwrap(), vec![entry.clone()]);

    // Reading with limit == exact_len - 1 fails closed via bounded truncation check.
    let tight_writer = SshHostConfigWriter::in_dir(temp.path())
        .unwrap()
        .with_max_file_bytes(exact_len.saturating_sub(1))
        .unwrap();
    assert!(matches!(
        tight_writer.load(),
        Err(SshConfigWriterError::FileTooLarge { .. })
    ));

    // Adding a second host that would exceed `exact_len` fails without modifying existing ssh.json.
    assert!(matches!(
        exact_writer.add(SshHostEntry::new("db", "db.example.com")),
        Err(SshConfigWriterError::FileTooLarge { .. })
    ));
    assert_eq!(fs::read(base_writer.config_path()).unwrap(), exact_bytes);

    // Invalid limit configurations fail closed.
    assert!(
        SshHostConfigWriter::in_dir(temp.path())
            .unwrap()
            .with_max_file_bytes(0)
            .is_err()
    );
    assert!(
        SshHostConfigWriter::in_dir(temp.path())
            .unwrap()
            .with_max_file_bytes(MAX_SSH_HOSTS_FILE_BYTES_CAP + 1)
            .is_err()
    );
    assert!(
        SshHostConfigWriter::in_dir(temp.path())
            .unwrap()
            .with_max_hosts(0)
            .is_err()
    );
    assert!(
        SshHostConfigWriter::in_dir(temp.path())
            .unwrap()
            .with_max_hosts(MAX_SSH_HOST_ENTRIES_CAP + 1)
            .is_err()
    );

    // Typed errors map cleanly into crate-level SshError categories.
    assert!(matches!(
        SshError::from(SshConfigWriterError::OptionInjectionBlocked("x".to_owned())),
        SshError::OptionInjectionBlocked(_)
    ));
    assert!(matches!(
        SshError::from(SshConfigWriterError::DangerousDirectiveRejected(
            "x".to_owned()
        )),
        SshError::DangerousConfigDirective(_)
    ));
    assert!(matches!(
        SshError::from(SshConfigWriterError::RawCredentialRejected("x".to_owned())),
        SshError::RawSecretRejected(_)
    ));
    assert!(matches!(
        SshError::from(SshConfigWriterError::HostNotFound("x".to_owned())),
        SshError::NotFound(_)
    ));
    assert!(matches!(
        SshError::from(SshConfigWriterError::SymlinkOrEscapeBlocked {
            path: "p".to_owned(),
            reason: "r".to_owned(),
        }),
        SshError::CapabilityDenied(_)
    ));
}

#[test]
fn concurrent_adds_serialize_via_private_lockfile_with_zero_lost_updates() {
    use std::sync::{Arc, Barrier};

    let temp = TempDir::new().unwrap();
    let writer = Arc::new(SshHostConfigWriter::in_dir(temp.path()).unwrap());
    let worker_count = 8usize;
    let barrier = Arc::new(Barrier::new(worker_count));

    let mut handles = Vec::with_capacity(worker_count);
    for idx in 0..worker_count {
        let writer_clone = Arc::clone(&writer);
        let barrier_clone = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            barrier_clone.wait();
            let alias = format!("node-{idx:02}");
            let host = format!("node-{idx:02}.example.com");
            writer_clone
                .add(SshHostEntry::new(alias, host).with_user("deploy"))
                .unwrap();
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }

    let entries = writer.list().unwrap();
    assert_eq!(entries.len(), worker_count);
    for (idx, entry) in entries.iter().enumerate() {
        assert_eq!(entry.alias, format!("node-{idx:02}"));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let lock_path = temp.path().join(".ssh.json.lock");
        let lock_mode = fs::symlink_metadata(&lock_path).unwrap().mode() & 0o777;
        assert_eq!(lock_mode, 0o600, "lockfile must be owner-private 0o600");
        private::check_private(&lock_path).unwrap();
    }
}

#[test]
fn symlinked_lockfile_padded_fingerprints_and_hostile_nested_json_fail_closed() {
    let temp = TempDir::new().unwrap();
    let writer = SshHostConfigWriter::in_dir(temp.path())
        .unwrap()
        .with_max_hosts(2)
        .unwrap();

    // Canonical 43-char unpadded and 44-char single-padded SHA256 fingerprints succeed,
    // while over-padded / arbitrary `=` stuffing fails closed.
    let canonical_fp = sample_fingerprint();
    let single_padded_fp = format!("{canonical_fp}=");
    assert!(
        SshHostEntry::new("ok1", "ok1.example.com")
            .with_host_key_fingerprint(canonical_fp.clone())
            .validate()
            .is_ok()
    );
    assert!(
        SshHostEntry::new("ok2", "ok2.example.com")
            .with_host_key_fingerprint(single_padded_fp)
            .validate()
            .is_ok()
    );
    for bad_fp in [
        format!("{canonical_fp}=="),
        format!("{canonical_fp}{}", "=".repeat(128)),
        "SHA256:short".to_owned(),
    ] {
        assert!(
            matches!(
                SshHostEntry::new("badfp", "badfp.example.com")
                    .with_host_key_fingerprint(bad_fp.clone())
                    .validate(),
                Err(SshConfigWriterError::InvalidFingerprint(_))
            ),
            "malformed fingerprint `{bad_fp}` must be rejected"
        );
    }

    // Streaming parser rejects deeply nested hostile JSON and excessive tag/host counts immediately.
    let nested_arrays = format!("{{\"hosts\":{}{}}}", "[".repeat(512), "]".repeat(512));
    fs::write(writer.config_path(), &nested_arrays).unwrap();
    assert!(matches!(
        writer.load(),
        Err(SshConfigWriterError::CorruptConfig { .. })
    ));

    let nested_unknown = format!(
        "{{\"hosts\":{{\"prod\":{{\"host\":\"a.example.com\",\"evil\":{}{}}}}}}}",
        "[".repeat(512),
        "]".repeat(512)
    );
    fs::write(writer.config_path(), &nested_unknown).unwrap();
    assert!(matches!(
        writer.load(),
        Err(SshConfigWriterError::CorruptConfig { .. })
    ));

    let too_many_tags = format!(
        "{{\"hosts\":{{\"prod\":{{\"host\":\"a.example.com\",\"tags\":[{}]}}}}}}",
        (0..=MAX_TAGS_PER_HOST)
            .map(|idx| format!("\"t{idx}\""))
            .collect::<Vec<_>>()
            .join(",")
    );
    fs::write(writer.config_path(), &too_many_tags).unwrap();
    assert!(matches!(
        writer.load(),
        Err(SshConfigWriterError::InvalidMetadata { field: "tags", .. })
    ));

    let too_many_hosts = r#"{"hosts":{"a":{"host":"a.example.com"},"b":{"host":"b.example.com"},"c":{"host":"c.example.com"}}}"#;
    fs::write(writer.config_path(), too_many_hosts).unwrap();
    assert!(matches!(
        writer.load(),
        Err(SshConfigWriterError::HostLimitExceeded { limit: 2 })
    ));

    // Symlinked sibling lockfile must fail closed on both load and mutation.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let link_dir = TempDir::new().unwrap();
        let outside = TempDir::new().unwrap();
        let outside_file = outside.path().join("target.lock");
        fs::write(&outside_file, "untouched").unwrap();
        symlink(&outside_file, link_dir.path().join(".ssh.json.lock")).unwrap();

        let locked_writer = SshHostConfigWriter::in_dir(link_dir.path()).unwrap();
        assert!(matches!(
            locked_writer.load(),
            Err(SshConfigWriterError::SymlinkOrEscapeBlocked { .. })
        ));
        assert!(matches!(
            locked_writer.add(SshHostEntry::new("prod", "prod.example.com")),
            Err(SshConfigWriterError::SymlinkOrEscapeBlocked { .. })
        ));
        assert_eq!(fs::read_to_string(&outside_file).unwrap(), "untouched");
    }
}
