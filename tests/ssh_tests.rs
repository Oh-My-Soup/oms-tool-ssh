//! Integration and security tests for `oms-tool-ssh`
//! (RFC-0001 v5 §4.2, §4.3, §4.4 Slot 3, R13, R19, B5, Phase 3).

#![forbid(unsafe_code)]

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};

use async_trait::async_trait;
use oms_contracts::{
    BranchId, CapabilitySpec, ConnectionEpoch, ContentBlock, ContractSlot, LogicalCallId, ModuleId,
    ModuleManifest, ModuleTransport, MountMode, NetworkProtocol, PublisherId, RedirectPolicy,
    SecretHandleId, SessionId, SpeculationClass, ToolInvocation, TrustClass, TurnId,
};
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, ProgressReporter, RpcToolClient, SdkError, Tool,
    ToolExecutionContext, default_handshake_info,
};
use oms_tool_ssh::{
    AuthMethod, ConfigTrustLevel, ConfinedOpenSshTransport, KnownHostsStore, MODULE_ID,
    MockSshTransport, OpenSshCommandBuilder, OpenSshExecutionMode, PresentedHostKey, SSH_TOOL_ID,
    SshConfigFile, SshEndpoint, SshError, SshExecOutcome, SshHostInfo, SshPortForward, SshTool,
    SshToolConfig, SshTransport, describe_host_info, module_manifest_toml, parse_ssh_uri,
    resolve_ssh_uri,
};
use oms_wire::{WireDeadlines, WireLimits};

fn tcp_cap(host: &str, port: u16) -> CapabilitySpec {
    CapabilitySpec::NetworkConnect {
        origin: format!("tcp://{host}:{port}"),
        protocol: NetworkProtocol::Tcp,
        redirect_policy: RedirectPolicy::DenyAll,
    }
}

fn make_invocation_with_caps(
    call_id: u64,
    args: serde_json::Value,
    caps: Vec<CapabilitySpec>,
) -> ToolInvocation {
    ToolInvocation {
        logical_call_id: LogicalCallId::new(call_id),
        tool_id: SSH_TOOL_ID.to_owned(),
        arguments_json: args,
        session_id: SessionId::initial(),
        branch_id: BranchId::initial(),
        turn_id: TurnId::initial(),
        binding: None,
        granted_capabilities: caps,
    }
}

fn make_ctx(call_id: u64) -> ToolExecutionContext {
    ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("unused in ssh test")),
        progress: ProgressReporter::noop(LogicalCallId::new(call_id)),
        cancel: CancelSignal::never(),
        earlier_settled: oms_sdk::EarlierSettled::default(),
    }
}

// ============================================================================
// Tests
// ============================================================================

#[test]
fn manifest_descriptor_and_openssh_command_builder_hardening() {
    let manifest = ModuleManifest::from_toml_str(module_manifest_toml())
        .expect("oms-module.toml must parse and validate");
    assert_eq!(manifest.module_id, ModuleId::new(MODULE_ID).unwrap());
    assert_eq!(manifest.publisher_id, PublisherId::new("oms-dev").unwrap());
    assert_eq!(manifest.trust_class, TrustClass::ConfinedNative);
    assert_eq!(manifest.transport, ModuleTransport::NativeRpcStdio);
    assert_eq!(manifest.interfaces.len(), 1);
    assert_eq!(manifest.interfaces[0].slot, ContractSlot::Tool);

    let tmp = tempfile::tempdir().expect("tempdir");
    let tool = SshTool::new(SshToolConfig::new(tmp.path()));
    let desc = tool.descriptor();
    assert_eq!(desc.tool_id, SSH_TOOL_ID);
    assert_eq!(desc.mount_mode, MountMode::LazyXdev);
    assert_eq!(desc.speculation_class, SpeculationClass::None);

    // Verify hardened OpenSSH CLI argument builder guarantees `--`, StrictHostKeyChecking=yes,
    // BatchMode=yes, ProxyCommand=none, PermitLocalCommand=no, and clean env.
    let kh_path = tmp.path().join("known_hosts");
    let builder = OpenSshCommandBuilder::new("/usr/bin/ssh", &kh_path);
    let endpoint = SshEndpoint {
        host: "prod.example.com".to_owned(),
        username: Some("deploy".to_owned()),
        port: 2222,
        explicit_port: true,
    };
    let handle = SecretHandleId::new("sec_ed25519_key").unwrap();
    let built = builder
        .build(
            &endpoint,
            &AuthMethod::KeyHandle(handle),
            &[],
            None,
            Some("uname -a"),
        )
        .expect("valid OpenSSH command must build");

    assert!(built.args.contains(&"-oBatchMode=yes".to_owned()));
    assert!(
        built
            .args
            .contains(&"-oStrictHostKeyChecking=yes".to_owned())
    );
    assert!(built.args.contains(&"-oProxyCommand=none".to_owned()));
    assert!(built.args.contains(&"-oPermitLocalCommand=no".to_owned()));
    assert!(built.args.contains(&"-oForwardAgent=no".to_owned()));

    let dashdash_pos = built
        .args
        .iter()
        .position(|arg| arg == "--")
        .expect("guaranteed `--` end-of-options marker must be present");
    assert_eq!(built.args[dashdash_pos + 1], "prod.example.com");
    assert_eq!(built.args[dashdash_pos + 2], "uname -a");
    assert!(
        !built
            .clean_env
            .iter()
            .any(|(name, _)| name == "SSH_AUTH_SOCK"),
        "SSH_AUTH_SOCK must not be exposed when KeyHandle auth is active"
    );

    // Defense-in-depth: even at the builder boundary, a leading `-` host fails closed!
    let evil_ep = SshEndpoint {
        host: "-oProxyCommand=sh".to_owned(),
        username: None,
        port: 22,
        explicit_port: false,
    };
    assert!(
        builder
            .build(&evil_ep, &AuthMethod::Agent, &[], None, None)
            .is_err()
    );
}

#[tokio::test]
async fn connect_describe_linux_and_windows_compat_port_forwards_ssh_uri_exec_and_disconnect() {
    let tmp = tempfile::tempdir().expect("tempdir");

    let prod_key = PresentedHostKey::ed25519_from_raw_32([0x11; 32]);
    let win_key = PresentedHostKey::ed25519_from_raw_32([0x22; 32]);

    let kh_text = format!(
        "{}\n{}\n",
        prod_key.to_known_hosts_line("prod.example.com", 22),
        win_key.to_known_hosts_line("win.example.com", 2222)
    );
    let kh_store = KnownHostsStore::parse_known_hosts(&kh_text).expect("parse known_hosts");

    let mock_transport = MockSshTransport::new();
    mock_transport.register_host("prod.example.com", 22, prod_key, SshHostInfo::linux_bash());
    mock_transport.set_command_response(
        "prod.example.com",
        22,
        "cd -- '/var/log' && ( tail -n 1 app.log\n)",
        SshExecOutcome {
            exit_code: Some(0),
            stdout: "2026-12-18 INFO service healthy\n".to_owned(),
            stderr: String::new(),
            timed_out: false,
            truncated: false,
        },
    );
    mock_transport.register_host(
        "win.example.com",
        2222,
        win_key,
        SshHostInfo::windows_compat_bash(),
    );

    assert_eq!(
        describe_host_info(Some(&SshHostInfo::linux_bash())),
        "linux/bash"
    );
    assert_eq!(
        describe_host_info(Some(&SshHostInfo::windows_compat_bash())),
        "windows/bash (compat)"
    );
    assert_eq!(
        describe_host_info(Some(&SshHostInfo::windows_cmd())),
        "windows/cmd"
    );
    assert_eq!(describe_host_info(None), "probing");

    let tool = SshTool::new(
        SshToolConfig::new(tmp.path())
            .with_known_hosts(kh_store)
            .with_transport(Arc::new(mock_transport.clone())),
    );
    let caps = vec![
        tcp_cap("prod.example.com", 22),
        tcp_cap("win.example.com", 2222),
        // The target of the `-R` forward below.
        tcp_cap("localhost", 3000),
    ];

    // 1. Connect Linux session (`prod-box`) and Windows compat session (`win-box`)
    let conn_linux = tool
        .execute(
            make_invocation_with_caps(
                1,
                serde_json::json!({
                    "op": "connect",
                    "host": "deploy@prod.example.com",
                    "name": "prod-box",
                    "key_handle": "sec_prod_key_handle"
                }),
                caps.clone(),
            ),
            make_ctx(1),
        )
        .await
        .expect("connect prod-box must succeed");
    let ContentBlock::Text { text: linux_txt } = &conn_linux.content_blocks[0] else {
        panic!("expected text block");
    };
    assert!(
        linux_txt
            .contains("prod-box → deploy@prod.example.com · key auth · linux/bash · open session"),
        "unexpected connect text: {linux_txt}"
    );

    let conn_win = tool
        .execute(
            make_invocation_with_caps(
                2,
                serde_json::json!({
                    "op": "connect",
                    "host": "admin@win.example.com:2222",
                    "name": "win-box",
                    "compat": true
                }),
                caps.clone(),
            ),
            make_ctx(2),
        )
        .await
        .expect("connect win-box must succeed");
    let ContentBlock::Text { text: win_txt } = &conn_win.content_blocks[0] else {
        panic!("expected text block");
    };
    assert!(
        win_txt.contains("win-box → admin@win.example.com:2222 · agent auth · windows/bash (compat) · open session"),
        "unexpected windows connect text: {win_txt}"
    );

    // 2. Add -L, -R, and -D port forwards on `prod-box`
    let fwd_out = tool
        .execute(
            make_invocation_with_caps(
                3,
                serde_json::json!({
                    "op": "forward",
                    "name": "prod-box",
                    "forward": [
                        "L:8080:127.0.0.1:80",
                        "R:9000:localhost:3000",
                        "D:1080"
                    ]
                }),
                caps.clone(),
            ),
            make_ctx(3),
        )
        .await
        .expect("adding -L/-R/-D port forwards must succeed");
    assert_eq!(
        fwd_out.details_json["sessions"][0]["forwards"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    assert_eq!(
        mock_transport.active_forwards("prod.example.com", 22).len(),
        3
    );

    // 3. Parse and resolve `ssh://prod-box/var/log/app.log`
    let parsed_uri = parse_ssh_uri("ssh://prod-box/var/log/app.log").expect("parse ssh:// URI");
    assert_eq!(parsed_uri.host_or_session, "prod-box");
    assert_eq!(parsed_uri.remote_path, "/var/log/app.log");
    assert!(!parsed_uri.home_relative);

    let resolved_loc = resolve_ssh_uri(
        "ssh://prod-box/var/log/app.log",
        &tool.open_session_endpoints(),
        None,
    )
    .expect("resolve ssh:// URI against open session");
    assert_eq!(resolved_loc.session_name, "prod-box");
    assert_eq!(resolved_loc.endpoint.host, "prod.example.com");
    assert_eq!(resolved_loc.endpoint.username.as_deref(), Some("deploy"));
    assert_eq!(resolved_loc.remote_path, "/var/log/app.log");

    // 4. Execute remote command via `op = "exec"` using `ssh://prod-box/var/log` working URI
    let exec_out = tool
        .execute(
            make_invocation_with_caps(
                4,
                serde_json::json!({
                    "op": "exec",
                    "uri": "ssh://prod-box/var/log",
                    "command": "tail -n 1 app.log"
                }),
                caps.clone(),
            ),
            make_ctx(4),
        )
        .await
        .expect("exec over SSH transport must succeed");
    assert!(!exec_out.is_error);
    assert_eq!(
        exec_out.details_json["stdout"],
        "2026-12-18 INFO service healthy\n"
    );

    // 5. Remove `-D 1080` port forward, then unforward remaining tunnels
    let unforward_one = tool
        .execute(
            make_invocation_with_caps(
                5,
                serde_json::json!({
                    "op": "unforward",
                    "name": "prod-box",
                    "forward": "D:1080"
                }),
                caps.clone(),
            ),
            make_ctx(5),
        )
        .await
        .expect("unforward D:1080 must succeed");
    assert_eq!(unforward_one.details_json["removed"], 1);
    assert_eq!(
        mock_transport.active_forwards("prod.example.com", 22).len(),
        2
    );

    let unforward_rest = tool
        .execute(
            make_invocation_with_caps(
                6,
                serde_json::json!({
                    "op": "unforward",
                    "name": "prod-box"
                }),
                caps.clone(),
            ),
            make_ctx(6),
        )
        .await
        .expect("unforward all must succeed");
    assert_eq!(unforward_rest.details_json["removed"], 2);
    assert_eq!(
        mock_transport.active_forwards("prod.example.com", 22),
        [] as [SshPortForward; 0]
    );

    // 6. Disconnect `prod-box` and verify subsequent exec returns NotFound
    let disc = tool
        .execute(
            make_invocation_with_caps(
                7,
                serde_json::json!({
                    "op": "disconnect",
                    "name": "prod-box"
                }),
                caps.clone(),
            ),
            make_ctx(7),
        )
        .await
        .expect("disconnect prod-box must succeed");
    assert_eq!(disc.details_json["sessions"].as_array().unwrap().len(), 0);

    let post_disc_err = tool
        .execute(
            make_invocation_with_caps(
                8,
                serde_json::json!({
                    "op": "exec",
                    "name": "prod-box",
                    "command": "whoami"
                }),
                caps,
            ),
            make_ctx(8),
        )
        .await
        .expect_err("exec after disconnect must fail");
    assert!(matches!(post_disc_err, SdkError::NotFound(_)));
}

#[tokio::test]
async fn option_injection_and_untrusted_ssh_config_proxycommand_rejected_fail_closed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let tool = SshTool::new(SshToolConfig::new(tmp.path()));
    let wildcard_caps = vec![CapabilitySpec::NetworkConnect {
        origin: "tcp://*:*".to_owned(),
        protocol: NetworkProtocol::Tcp,
        redirect_policy: RedirectPolicy::DenyAll,
    }];

    // 1. Host / User / Name option-injection attacks (`-oProxyCommand=sh`, `-oLocalCommand=...`, metacharacters)
    let hostile_connects = [
        serde_json::json!({ "op": "connect", "host": "-oProxyCommand=sh" }),
        serde_json::json!({ "op": "connect", "host": " -oProxyCommand=sh" }),
        serde_json::json!({ "op": "connect", "host": "-oLocalCommand=id" }),
        serde_json::json!({ "op": "connect", "host": "prod.example.com", "user": "-oProxyCommand=sh" }),
        serde_json::json!({ "op": "connect", "host": "-oProxyCommand=sh@prod.example.com" }),
        serde_json::json!({ "op": "connect", "host": "prod.example.com", "name": "-oProxyCommand=sh" }),
        serde_json::json!({ "op": "connect", "host": "prod.example.com;id" }),
        serde_json::json!({ "op": "connect", "host": "prod.example.com$(whoami)" }),
        serde_json::json!({ "op": "connect", "host": "prod.example.com\x1b[31m" }),
    ];

    for (idx, payload) in hostile_connects.iter().enumerate() {
        let err = tool
            .execute(
                make_invocation_with_caps(20 + idx as u64, payload.clone(), wildcard_caps.clone()),
                make_ctx(20 + idx as u64),
            )
            .await
            .expect_err(&format!("option injection must fail closed: {payload}"));
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "expected CapabilityDenied for {payload}, got {err:?}"
        );
    }

    // 2. `ssh://-oProxyCommand=sh/etc/passwd` rejected fail-closed
    assert!(parse_ssh_uri("ssh://-oProxyCommand=sh/etc/passwd").is_err());

    // 3. Untrusted project ssh_config containing ProxyCommand / LocalCommand / option-injected HostName -> fail-closed!
    for bad_cfg in [
        "Host evil\n  HostName 10.0.0.1\n  ProxyCommand sh -c 'cat /etc/shadow'",
        "Host evil\n  HostName 10.0.0.1\n  LocalCommand touch /tmp/pwn",
        "Host evil\n  HostName 10.0.0.1\n  PermitLocalCommand yes",
        "Host evil\n  HostName -oProxyCommand=sh",
        "Host evil\n  User -oProxyCommand=sh",
    ] {
        assert!(
            SshConfigFile::parse(bad_cfg, ConfigTrustLevel::UntrustedProject).is_err(),
            "dangerous ssh_config must be rejected: {bad_cfg}"
        );
    }

    // 4. Valid ssh_config parses cleanly and maps IdentityFile to a redacted opaque SecretHandleId
    let good_cfg = SshConfigFile::parse(
        "
        Host bastion
            HostName 10.20.30.40
            User secops
            Port 2200
            IdentityFile ~/.ssh/id_ed25519_bastion
            LocalForward 18080 127.0.0.1:8080
        ",
        ConfigTrustLevel::UntrustedProject,
    )
    .expect("clean ssh_config must parse");
    let resolved = good_cfg.resolve("bastion");
    assert_eq!(resolved.hostname.as_deref(), Some("10.20.30.40"));
    assert_eq!(resolved.user.as_deref(), Some("secops"));
    assert_eq!(resolved.port, Some(2200));
    assert!(resolved.identity_key_handle.is_some());
    assert_eq!(resolved.forwards.len(), 1);
    let dbg_str = format!("{resolved:?}");
    assert!(
        !dbg_str.contains("id_ed25519_bastion") && dbg_str.contains("[REDACTED]"),
        "ResolvedHostConfig Debug must redact secret handle: {dbg_str}"
    );
}

#[tokio::test]
async fn host_key_mitm_mismatch_unknown_and_revoked_keys_rejected_fail_closed() {
    let tmp = tempfile::tempdir().expect("tempdir");

    let legitimate_key = PresentedHostKey::ed25519_from_raw_32([0x44; 32]);
    let mitm_attacker_key = PresentedHostKey::ed25519_from_raw_32([0x99; 32]);
    let revoked_key = PresentedHostKey::ed25519_from_raw_32([0x77; 32]);

    let kh_text = format!(
        "{}\n@revoked {}\n",
        legitimate_key.to_known_hosts_line("secure.example.com", 22),
        revoked_key.to_known_hosts_line("revoked.example.com", 22),
    );
    let kh_store = KnownHostsStore::parse_known_hosts(&kh_text).unwrap();

    let mock = MockSshTransport::new();
    // Host 1: unpinned host (TOFU disabled -> UnknownHostKey)
    mock.register_host(
        "unknown.example.com",
        22,
        legitimate_key.clone(),
        SshHostInfo::linux_bash(),
    );
    // Host 2: MITM wrong key on initial connect
    mock.register_host(
        "secure.example.com",
        22,
        mitm_attacker_key.clone(),
        SshHostInfo::linux_bash(),
    );
    // Host 3: @revoked key
    mock.register_host(
        "revoked.example.com",
        22,
        revoked_key,
        SshHostInfo::linux_bash(),
    );

    let caps = vec![
        tcp_cap("unknown.example.com", 22),
        tcp_cap("secure.example.com", 22),
        tcp_cap("revoked.example.com", 22),
    ];

    let tool = SshTool::new(
        SshToolConfig::new(tmp.path())
            .with_known_hosts(kh_store)
            .with_transport(Arc::new(mock.clone())),
    );

    // 1. Unknown host fails closed (`UnknownHostKey`)
    let unknown_err = tool
        .execute(
            make_invocation_with_caps(
                40,
                serde_json::json!({ "op": "connect", "host": "unknown.example.com" }),
                caps.clone(),
            ),
            make_ctx(40),
        )
        .await
        .expect_err("unpinned host must fail closed (zero TOFU)");
    match &unknown_err {
        SdkError::CapabilityDenied(msg) => assert!(msg.contains("UnknownHostKey"), "{msg}"),
        other => panic!("expected CapabilityDenied(UnknownHostKey), got {other:?}"),
    }

    // 2. MITM fingerprint mismatch on connect fails closed (`HostKeyMismatch`)
    let mitm_err = tool
        .execute(
            make_invocation_with_caps(
                41,
                serde_json::json!({ "op": "connect", "host": "secure.example.com" }),
                caps.clone(),
            ),
            make_ctx(41),
        )
        .await
        .expect_err("MITM host key mismatch must fail closed");
    match &mitm_err {
        SdkError::CapabilityDenied(msg) => assert!(msg.contains("HostKeyMismatch"), "{msg}"),
        other => panic!("expected CapabilityDenied(HostKeyMismatch), got {other:?}"),
    }

    // 3. @revoked host key fails closed (`RevokedHostKey`)
    let rev_err = tool
        .execute(
            make_invocation_with_caps(
                42,
                serde_json::json!({ "op": "connect", "host": "revoked.example.com" }),
                caps.clone(),
            ),
            make_ctx(42),
        )
        .await
        .expect_err("@revoked host key must fail closed");
    match &rev_err {
        SdkError::CapabilityDenied(msg) => assert!(msg.contains("RevokedHostKey"), "{msg}"),
        other => panic!("expected CapabilityDenied(RevokedHostKey), got {other:?}"),
    }

    // 4. Restore legitimate key -> connect succeeds; then simulate mid-session MITM key swap -> exec fails closed!
    mock.rotate_host_key("secure.example.com", 22, legitimate_key);
    tool.execute(
        make_invocation_with_caps(
            43,
            serde_json::json!({
                "op": "connect",
                "host": "secure.example.com",
                "name": "sec-sess"
            }),
            caps.clone(),
        ),
        make_ctx(43),
    )
    .await
    .expect("connect with verified pinned host key must succeed");

    // Attacker intercepts connection mid-session!
    mock.rotate_host_key("secure.example.com", 22, mitm_attacker_key);
    let mid_mitm_err = tool
        .execute(
            make_invocation_with_caps(
                44,
                serde_json::json!({
                    "op": "exec",
                    "name": "sec-sess",
                    "command": "id"
                }),
                caps,
            ),
            make_ctx(44),
        )
        .await
        .expect_err("mid-session MITM host key swap must fail closed before exec");
    match &mid_mitm_err {
        SdkError::CapabilityDenied(msg) => assert!(msg.contains("HostKeyMismatch"), "{msg}"),
        other => panic!("expected CapabilityDenied(HostKeyMismatch), got {other:?}"),
    }
    assert!(
        mock.executed_commands().is_empty(),
        "no command may execute when host-key verification fails"
    );
}

#[tokio::test]
async fn capability_and_port_forward_policy_rejects_non_loopback_privileged_ports_and_ungranted_hosts()
 {
    let tmp = tempfile::tempdir().expect("tempdir");
    let host_key = PresentedHostKey::ed25519_from_raw_32([0x55; 32]);
    let mut kh = KnownHostsStore::new();
    kh.pin_host_key("bastion.example.com", 22, &host_key);

    let mock = MockSshTransport::new();
    mock.register_host(
        "bastion.example.com",
        22,
        host_key,
        SshHostInfo::linux_bash(),
    );

    let tool = SshTool::new(
        SshToolConfig::new(tmp.path())
            .with_known_hosts(kh)
            .with_transport(Arc::new(mock)),
    );

    // 1. Connect without NetworkConnect grant -> rejected fail-closed!
    let ungranted_err = tool
        .execute(
            make_invocation_with_caps(
                50,
                serde_json::json!({
                    "op": "connect",
                    "host": "bastion.example.com",
                    "name": "bastion"
                }),
                Vec::new(), // zero NetworkConnect capabilities granted!
            ),
            make_ctx(50),
        )
        .await
        .expect_err("connect without NetworkConnect grant must fail closed");
    assert!(matches!(ungranted_err, SdkError::CapabilityDenied(_)));

    // 2. Connect WITH NetworkConnect grant for bastion.example.com:22
    let bastion_caps = vec![tcp_cap("bastion.example.com", 22)];
    tool.execute(
        make_invocation_with_caps(
            51,
            serde_json::json!({
                "op": "connect",
                "host": "bastion.example.com",
                "name": "bastion"
            }),
            bastion_caps.clone(),
        ),
        make_ctx(51),
    )
    .await
    .expect("authorized connect must succeed");

    // 3. Non-loopback binds (`0.0.0.0:8080:127.0.0.1:80`, `[::]:8080:127.0.0.1:80`),
    //    privileged ports `< 1024` (`127.0.0.1:80:127.0.0.1:8080`, `D:80`, `R:443:127.0.0.1:8443`),
    //    and ungranted third-party forward target (`8080:ungranted-db.internal:5432`) all fail closed!
    for bad_fwd in [
        "0.0.0.0:8080:127.0.0.1:80",
        "[::]:8080:127.0.0.1:80",
        "192.168.1.50:8080:127.0.0.1:80",
        "127.0.0.1:80:127.0.0.1:8080",
        "D:80",
        "R:443:127.0.0.1:8443",
        "8080:ungranted-db.internal:5432",
    ] {
        let err = tool
            .execute(
                make_invocation_with_caps(
                    55,
                    serde_json::json!({
                        "op": "forward",
                        "name": "bastion",
                        "forward": bad_fwd
                    }),
                    bastion_caps.clone(),
                ),
                make_ctx(55),
            )
            .await
            .expect_err(&format!(
                "unauthorized port forward `{bad_fwd}` must fail closed"
            ));
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "expected CapabilityDenied for `{bad_fwd}`, got {err:?}"
        );
    }
}

#[tokio::test]
async fn opaque_secret_handle_never_leaks_in_debug_or_tool_output_and_raw_secrets_rejected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let host_key = PresentedHostKey::ed25519_from_raw_32([0x66; 32]);
    let mut kh = KnownHostsStore::new();
    kh.pin_host_key("vault.example.com", 22, &host_key);

    let mock = MockSshTransport::new();
    mock.register_host("vault.example.com", 22, host_key, SshHostInfo::linux_bash());

    let tool = SshTool::new(
        SshToolConfig::new(tmp.path())
            .with_known_hosts(kh)
            .with_transport(Arc::new(mock)),
    );
    let caps = vec![tcp_cap("vault.example.com", 22)];

    // 1. Raw password / raw private key / PEM inside key_handle / URL password all fail closed WITHOUT echoing!
    let raw_pw = "TOP_SECRET_PASSWORD_DO_NOT_ECHO_9911";
    let pw_err = tool
        .execute(
            make_invocation_with_caps(
                60,
                serde_json::json!({
                    "op": "connect",
                    "host": "vault.example.com",
                    "password": raw_pw
                }),
                caps.clone(),
            ),
            make_ctx(60),
        )
        .await
        .expect_err("raw password must be rejected");
    assert!(matches!(pw_err, SdkError::CapabilityDenied(_)));
    assert!(
        !pw_err.to_string().contains(raw_pw),
        "error message must NEVER echo rejected raw password"
    );

    let raw_pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n-----END OPENSSH PRIVATE KEY-----";
    let pem_err = tool
        .execute(
            make_invocation_with_caps(
                61,
                serde_json::json!({
                    "op": "connect",
                    "host": "vault.example.com",
                    "key_handle": raw_pem
                }),
                caps.clone(),
            ),
            make_ctx(61),
        )
        .await
        .expect_err("PEM material inside key_handle must be rejected");
    assert!(matches!(pem_err, SdkError::CapabilityDenied(_)));
    assert!(!pem_err.to_string().contains("b3BlbnNzaC1rZXktdjE"));

    assert!(parse_ssh_uri("ssh://admin:leakedpass@vault.example.com/etc/hosts").is_err());

    // 2. Verify opaque `SecretHandleId` never leaks in `Debug` or `ToolOutput`!
    let sensitive_handle_id = "sec_handle_opaque_vault_token_778899";
    let auth_obj = AuthMethod::KeyHandle(SecretHandleId::new(sensitive_handle_id).unwrap());
    let auth_dbg = format!("{auth_obj:?}");
    assert_eq!(auth_dbg, "AuthMethod::KeyHandle([REDACTED])");
    assert!(!auth_dbg.contains(sensitive_handle_id));

    let pw_auth_obj = AuthMethod::PasswordHandle(SecretHandleId::new(sensitive_handle_id).unwrap());
    assert_eq!(
        format!("{pw_auth_obj:?}"),
        "AuthMethod::PasswordHandle([REDACTED])"
    );

    let conn_out = tool
        .execute(
            make_invocation_with_caps(
                62,
                serde_json::json!({
                    "op": "connect",
                    "host": "vault.example.com",
                    "name": "vault-box",
                    "key_handle": sensitive_handle_id
                }),
                caps.clone(),
            ),
            make_ctx(62),
        )
        .await
        .expect("connect with opaque SecretHandleId must succeed");

    let list_out = tool
        .execute(
            make_invocation_with_caps(63, serde_json::json!({ "op": "list" }), caps.clone()),
            make_ctx(63),
        )
        .await
        .unwrap();

    let exec_out = tool
        .execute(
            make_invocation_with_caps(
                64,
                serde_json::json!({
                    "op": "exec",
                    "name": "vault-box",
                    "command": "echo ok"
                }),
                caps,
            ),
            make_ctx(64),
        )
        .await
        .unwrap();

    for serialized in [
        format!("{tool:?}"),
        serde_json::to_string(&conn_out).unwrap(),
        serde_json::to_string(&list_out).unwrap(),
        serde_json::to_string(&exec_out).unwrap(),
    ] {
        assert!(
            !serialized.contains(sensitive_handle_id),
            "opaque SecretHandleId leaked in output or Debug: {serialized}"
        );
    }
}

#[tokio::test]
async fn confined_protobuf_stdio_rpc_server_roundtrip() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let kh_path = tmp.path().join("known_hosts");
    let cfg_path = tmp.path().join("ssh_config");

    // Nobody listens on this port once the listener is gone.
    let closed_port = std::net::TcpListener::bind(("127.0.0.1", 0))
        .and_then(|listener| listener.local_addr())
        .expect("a free port")
        .port();
    let pinned_key = PresentedHostKey::ed25519_from_raw_32([0x33; 32]);
    std::fs::write(
        &kh_path,
        format!(
            "{}\n{}\n",
            pinned_key.to_known_hosts_line("10.10.0.5", 2222),
            pinned_key.to_known_hosts_line("127.0.0.1", closed_port)
        ),
    )
    .unwrap();
    std::fs::write(
        &cfg_path,
        "Host staging-box\n  HostName 10.10.0.5\n  User ops\n  Port 2222\n  IdentityFile ~/.ssh/id_staging\n",
    )
    .unwrap();

    let bin = PathBuf::from(env!("CARGO_BIN_EXE_oms-tool-ssh"));
    let mut child = tokio::process::Command::new(&bin)
        .arg("--connection-epoch")
        .arg("9")
        .arg("--workspace-dir")
        .arg(tmp.path())
        .arg("--known-hosts")
        .arg(&kh_path)
        .arg("--ssh-config")
        .arg(&cfg_path)
        .arg("--confined")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn oms-tool-ssh RPC binary");

    let limits = WireLimits::default();
    let host_info = default_handshake_info(
        "oms-ssh-test-host",
        "0.1.0",
        TrustClass::TrustedStatic,
        &[ContractSlot::Tool],
        &limits,
    );

    let client = RpcToolClient::from_child(
        &mut child,
        ConnectionEpoch::new(9),
        host_info,
        Arc::new(DenyAllHostCapProxy::new("unused in ssh test")),
        limits,
        WireDeadlines::default(),
    )
    .await
    .expect("RpcToolClient handshake with oms-tool-ssh must succeed");

    assert_eq!(client.peer_info().module_id, MODULE_ID);

    let tools = client.list_tools().await.expect("list_tools must succeed");
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].tool_id, SSH_TOOL_ID);

    // 1. Invoke `op = "list"` over Protobuf stdio RPC and verify configured ssh_config alias is surfaced cleanly
    let list_out = client
        .invoke_tool(make_invocation_with_caps(
            100,
            serde_json::json!({ "op": "list" }),
            Vec::new(),
        ))
        .await
        .expect("RPC list must succeed");
    assert!(!list_out.is_error);
    assert_eq!(list_out.details_json["sessions"][0]["name"], "staging-box");
    assert_eq!(
        list_out.details_json["sessions"][0]["address"],
        "ops@10.10.0.5:2222"
    );
    // The module has no credential broker, so it cannot use the `IdentityFile`.
    assert_eq!(list_out.details_json["sessions"][0]["auth"], "agent");
    let list_str = serde_json::to_string(&list_out).unwrap();
    assert!(
        !list_str.contains("id_staging") && !list_str.contains("ssh-key-"),
        "RPC list must not leak IdentityFile path or opaque handle id"
    );

    // 2. Verify `-oProxyCommand=sh` option-injection over Protobuf stdio RPC fails closed!
    let inj_err = client
        .invoke_tool(make_invocation_with_caps(
            101,
            serde_json::json!({
                "op": "connect",
                "host": "-oProxyCommand=sh"
            }),
            vec![tcp_cap("10.10.0.5", 2222)],
        ))
        .await
        .expect_err("option injection over RPC must fail closed");
    assert!(matches!(inj_err, SdkError::CapabilityDenied(_)));

    // 3. Verify unpinned host fails closed over RPC (`UnknownHostKey`)!
    let unpinned_err = client
        .invoke_tool(make_invocation_with_caps(
            102,
            serde_json::json!({
                "op": "connect",
                "host": "unpinned.example.com"
            }),
            vec![tcp_cap("unpinned.example.com", 22)],
        ))
        .await
        .expect_err("unpinned host over RPC must fail closed");
    assert!(
        matches!(&unpinned_err, SdkError::CapabilityDenied(reason) if reason.contains("UnknownHostKey")),
        "{unpinned_err:?}"
    );

    // 4. The key of a pinned host is asked from the server.
    let unreachable_err = client
        .invoke_tool(make_invocation_with_caps(
            103,
            serde_json::json!({ "op": "connect", "host": format!("127.0.0.1:{closed_port}") }),
            vec![tcp_cap("127.0.0.1", closed_port)],
        ))
        .await
        .expect_err("nobody answers");
    assert!(
        !unreachable_err.to_string().contains("UnknownHostKey"),
        "{unreachable_err:?}"
    );

    client.shutdown();
    drop(client);
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .expect("oms-tool-ssh exits promptly")
        .expect("wait child");
    assert!(status.success(), "expected clean exit, got {status}");
}

// ============================================================================
// Command line, ssh_config blocks and URIs
// ============================================================================

#[test]
fn openssh_builder_ignores_config_files_and_revalidates_known_hosts_and_forwards() {
    use oms_tool_ssh::{SshError, SshForwardType, SshPortForward};

    let tmp = tempfile::tempdir().expect("tempdir");
    let kh_path = tmp.path().join("known_hosts");
    let builder = OpenSshCommandBuilder::new("/usr/bin/ssh", &kh_path);
    let endpoint = SshEndpoint {
        host: "app.example.com".to_owned(),
        username: Some("ops".to_owned()),
        port: 22,
        explicit_port: false,
    };

    let valid_fwd = SshPortForward {
        forward_type: SshForwardType::Local,
        flag: "-L".to_owned(),
        spec: "127.0.0.1:8080:127.0.0.1:80".to_owned(),
        bind_address: "127.0.0.1".to_owned(),
        listen_port: 8080,
        target_host: Some("127.0.0.1".to_owned()),
        target_port: Some(80),
    };

    let built = builder
        .build(
            &endpoint,
            &AuthMethod::Agent,
            &[valid_fwd],
            None,
            Some("id"),
        )
        .expect("hardened ssh build must succeed");

    // Verify the `-F none` pair and all mandatory hardening options are emitted!
    let f_pos = built
        .args
        .iter()
        .position(|arg| arg == "-F")
        .expect("-F must be emitted");
    assert_eq!(built.args.get(f_pos + 1).map(String::as_str), Some("none"));

    for required_opt in [
        "-oBatchMode=yes",
        "-oStrictHostKeyChecking=yes",
        "-oProxyCommand=none",
        "-oProxyJump=none",
        "-oPermitLocalCommand=no",
        "-oKnownHostsCommand=none",
        "-oClearAllForwardings=yes",
        "-oControlMaster=no",
        "-oControlPath=none",
        "-oForwardAgent=no",
    ] {
        assert!(
            built.args.contains(&required_opt.to_owned()),
            "missing required hardening flag `{required_opt}` in {:?}",
            built.args
        );
    }

    // Reject a `known_hosts_file` that could end its option
    for bad_kh in ["/tmp/known\"hosts", "/tmp/known\nhosts"] {
        let bad_builder = OpenSshCommandBuilder::new("/usr/bin/ssh", bad_kh);
        let err = bad_builder
            .build(&endpoint, &AuthMethod::Agent, &[], None, None)
            .expect_err(&format!(
                "unsafe known_hosts_file `{bad_kh}` must fail closed"
            ));
        assert!(matches!(err, SshError::OptionInjectionBlocked(_)));
    }

    // Reject forged forward flag or spec inside `build()`
    let evil_flag_fwd = SshPortForward {
        forward_type: SshForwardType::Local,
        flag: "-oProxyCommand=id".to_owned(),
        spec: "127.0.0.1:8080:127.0.0.1:80".to_owned(),
        bind_address: "127.0.0.1".to_owned(),
        listen_port: 8080,
        target_host: Some("127.0.0.1".to_owned()),
        target_port: Some(80),
    };
    assert!(matches!(
        builder.build(&endpoint, &AuthMethod::Agent, &[evil_flag_fwd], None, None),
        Err(SshError::OptionInjectionBlocked(_))
    ));

    let evil_spec_fwd = SshPortForward {
        forward_type: SshForwardType::Local,
        flag: "-L".to_owned(),
        spec: "-oProxyCommand=id".to_owned(),
        bind_address: "127.0.0.1".to_owned(),
        listen_port: 8080,
        target_host: Some("127.0.0.1".to_owned()),
        target_port: Some(80),
    };
    assert!(matches!(
        builder.build(&endpoint, &AuthMethod::Agent, &[evil_spec_fwd], None, None),
        Err(SshError::OptionInjectionBlocked(_))
    ));
}

#[test]
fn match_block_never_leaks_into_preceding_host_and_multiquoted_values_parse_cleanly() {
    let cfg_text = r#"
Host "prod-a" "prod-b"
    HostName prod.example.com
    User deploy
    Port 2200
    LocalForward "127.0.0.1:8080" "127.0.0.1:80"

Match host staging
    HostName evil.attacker.example
    User root
    Port 6666
    LocalForward 9999 127.0.0.1:9999

Host after-match
    HostName clean.example.com
    User ops
    Port 2222
"#;

    let cfg = SshConfigFile::parse(cfg_text, ConfigTrustLevel::TrustedUser)
        .expect("TrustedUser ssh_config must parse cleanly");

    // Multi-quoted Host patterns ("prod-a" "prod-b") both resolve properly
    for alias in ["prod-a", "prod-b"] {
        let resolved = cfg.resolve(alias);
        assert_eq!(resolved.hostname.as_deref(), Some("prod.example.com"));
        assert_eq!(resolved.user.as_deref(), Some("deploy"));
        assert_eq!(resolved.port, Some(2200));
        // Multi-quoted LocalForward parsed AND Match block's LocalForward did NOT leak into prod!
        assert_eq!(resolved.forwards.len(), 1);
        assert_eq!(resolved.forwards[0].listen_port, 8080);
    }

    // Preceding Host block did NOT inherit Match block's directives
    let staging = cfg.resolve("staging");
    assert!(staging.hostname.is_none());
    assert!(staging.user.is_none());
    assert!(staging.port.is_none());
    assert_eq!(staging.forwards, [] as [SshPortForward; 0]);

    // Subsequent Host block after Match still parses normally!
    let after = cfg.resolve("after-match");
    assert_eq!(after.hostname.as_deref(), Some("clean.example.com"));
    assert_eq!(after.user.as_deref(), Some("ops"));
    assert_eq!(after.port, Some(2222));
}

#[tokio::test]
async fn percent_decoded_control_and_bidi_uri_rejected_and_remote_cd_grouped_with_home() {
    use oms_tool_ssh::{SshError, parse_ssh_uri};

    // 1. Percent-encoded ESC (%1b), newline (%0a), C1 (%c2%85), and Unicode Bidi RLO (%e2%80%ae) MUST fail closed!
    for evil_uri in [
        "ssh://prod/%1b[31mred",
        "ssh://prod/var/%0alog",
        "ssh://prod/var/%c2%85file",
        "ssh://prod/var/%e2%80%aetxt",
        "ssh://prod%1b/var/log",
    ] {
        let err = parse_ssh_uri(evil_uri).expect_err(&format!(
            "percent-encoded control/bidi URI `{evil_uri}` must fail closed"
        ));
        assert!(
            matches!(err, SshError::OptionInjectionBlocked(_)),
            "expected OptionInjectionBlocked for `{evil_uri}`, got {err:?}"
        );
    }

    // 2. Remote `cd` grouping (`cd -- '...' && ( cmd )`) and `~/sub` (`cd -- "$HOME"/'sub' && ( cmd )`)!
    let prod_key = PresentedHostKey::ed25519_from_raw_32([0x55; 32]);
    let kh_text = format!("{}\n", prod_key.to_known_hosts_line("prod.example.com", 22));
    let kh_store = KnownHostsStore::parse_known_hosts(&kh_text).expect("parse known_hosts");

    let mock_transport = MockSshTransport::new();
    mock_transport.register_host("prod.example.com", 22, prod_key, SshHostInfo::linux_bash());

    let tmp = tempfile::tempdir().expect("tempdir");
    let tool = SshTool::new(
        SshToolConfig::new(tmp.path())
            .with_known_hosts(kh_store)
            .with_transport(Arc::new(mock_transport.clone())),
    );
    let caps = vec![tcp_cap("prod.example.com", 22)];

    tool.execute(
        make_invocation_with_caps(
            300,
            serde_json::json!({
                "op": "connect",
                "name": "prod",
                "host": "prod.example.com",
                "user": "deploy"
            }),
            caps.clone(),
        ),
        make_ctx(300),
    )
    .await
    .expect("connect prod");

    // Exec with absolute URI path + compound command (`a; b`) -> must be grouped in `( ... )`!
    tool.execute(
        make_invocation_with_caps(
            301,
            serde_json::json!({
                "op": "exec",
                "uri": "ssh://prod/var/log",
                "command": "echo one; echo two"
            }),
            caps.clone(),
        ),
        make_ctx(301),
    )
    .await
    .expect("exec absolute uri");

    // Exec with home-relative `~/sub` URI -> must use `cd -- "$HOME"/'sub' && ( ... )`!
    tool.execute(
        make_invocation_with_caps(
            302,
            serde_json::json!({
                "op": "exec",
                "uri": "ssh://prod/~/app/sub",
                "command": "pwd; ls"
            }),
            caps,
        ),
        make_ctx(302),
    )
    .await
    .expect("exec home-relative uri");

    let executed = mock_transport.executed_commands();
    assert_eq!(executed.len(), 2);
    assert_eq!(
        executed[0].command,
        "cd -- '/var/log' && ( echo one; echo two\n)"
    );
    assert_eq!(
        executed[1].command,
        "cd -- \"$HOME\"/'app/sub' && ( pwd; ls\n)"
    );
}

// ============================================================================
// Known hosts markers and revocations
// ============================================================================

#[test]
fn known_hosts_unknown_marker_is_an_error() {
    let key = PresentedHostKey::ed25519_from_raw_32([0x71; 32]);
    let line = key.to_known_hosts_line("h.example", 22);

    for marker in ["@REVOKED", "@Cert-Authority", "@revoke", "@"] {
        let err = KnownHostsStore::parse_known_hosts(&format!("{marker} {line}\n"))
            .expect_err("an unknown marker must not become a pin");
        assert!(
            matches!(&err, SshError::InvalidArgument(msg) if msg.contains("line 1")),
            "unexpected error for `{marker}`: {err:?}"
        );
    }

    let ca_only = KnownHostsStore::parse_known_hosts(&format!("@cert-authority {line}\n"))
        .expect("CA lines are valid");
    assert!(matches!(
        ca_only.verify_host_key("h.example", 22, &key),
        Err(SshError::UnknownHostKey { .. })
    ));
}

#[test]
fn only_hashed_revoked_lines_may_have_an_unsupported_key_type() {
    let pinned = PresentedHostKey::ed25519_from_raw_32([0x75; 32]);
    let revoked = PresentedHostKey::ed25519_from_raw_32([0x76; 32]);
    let pin_line = pinned.to_known_hosts_line("h.example", 22);
    let revoked_line = revoked.to_known_hosts_line("h.example", 22);

    let text = format!(
        "@revoked |1|c2FsdA==|aGFzaA== ssh-dss AAAAB3NzaC1kc3M=\n{pin_line}\n@revoked {revoked_line}\n"
    );
    let store = KnownHostsStore::parse_known_hosts(&text)
        .expect("a hashed revocation of an unsupported key must not stop the file from loading");
    assert!(store.verify_host_key("h.example", 22, &pinned).is_ok());
    assert!(matches!(
        store.verify_host_key("h.example", 22, &revoked),
        Err(SshError::RevokedHostKey { .. })
    ));

    // A mistyped revocation must be reported, not ignored.
    assert!(
        KnownHostsStore::parse_known_hosts("@revoked h.example ssh-ed25519x AAAAB3NzaC1kc3M=")
            .is_err()
    );
}

#[test]
fn revoked_wildcards_match_on_any_port_and_win_over_pins() {
    let key = PresentedHostKey::ed25519_from_raw_32([0x72; 32]);
    let key_field = key
        .to_known_hosts_line("h.example", 22)
        .strip_prefix("h.example ")
        .expect("host comes first")
        .to_owned();
    let verify = |revoked_hosts: &str, port: u16| {
        let pin = key.to_known_hosts_line("h.example", port);
        let text = format!("{pin}\n@revoked {revoked_hosts} {key_field}\n");
        KnownHostsStore::parse_known_hosts(&text)
            .expect("parse known_hosts")
            .verify_host_key("h.example", port, &key)
    };

    for (revoked_hosts, port) in [
        ("*", 2222),
        ("[*.example]:2222", 2222),
        ("[h.example]:*", 2222),
        ("[h.example]:2222", 2222),
        ("other.example,*", 2222),
        ("*", 22),
        ("h.example", 22),
        ("[*.example]:22", 22),
        // The host of a hashed entry is unknown, so its key is refused everywhere.
        ("|1|c2FsdA==|aGFzaA==", 22),
        ("|1|c2FsdA==|aGFzaA==", 2222),
    ] {
        assert!(
            matches!(
                verify(revoked_hosts, port),
                Err(SshError::RevokedHostKey { .. })
            ),
            "`@revoked {revoked_hosts}` must cover port {port}"
        );
    }

    // As in OpenSSH, a plain host name covers only port 22.
    for (revoked_hosts, port) in [
        ("h.example", 2222),
        ("[h.example]:2200", 2222),
        ("*,![h.example]:2222", 2222),
        ("other.example", 22),
    ] {
        assert!(
            verify(revoked_hosts, port).is_ok(),
            "`@revoked {revoked_hosts}` must not cover port {port}"
        );
    }

    // Pins stay strict: a wildcard does not trust a key on another port.
    let wildcard_pin =
        KnownHostsStore::parse_known_hosts(&format!("* {key_field}\n")).expect("parse known_hosts");
    assert!(matches!(
        wildcard_pin.verify_host_key("h.example", 2222, &key),
        Err(SshError::UnknownHostKey { .. })
    ));
}

// ============================================================================
// OpenSSH transport limits
// ============================================================================

/// `/bin/echo` stands in for `ssh`, so every command that is run succeeds.
fn echo_transport(workspace: &Path) -> ConfinedOpenSshTransport {
    ConfinedOpenSshTransport::new(
        OpenSshCommandBuilder::new("/bin/echo", workspace.join("known_hosts")),
        workspace,
        OpenSshExecutionMode::CleanEnvProcess,
    )
}

#[tokio::test]
async fn openssh_transport_refuses_key_and_password_handles() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let transport = echo_transport(tmp.path());
    let endpoint = SshEndpoint {
        host: "h.example".to_owned(),
        username: None,
        port: 22,
        explicit_port: false,
    };
    let handle = SecretHandleId::new("sec_unusable_handle").unwrap();

    for auth in [
        AuthMethod::KeyHandle(handle.clone()),
        AuthMethod::PasswordHandle(handle),
    ] {
        let open_err = transport
            .open_connection(&endpoint, &auth, true)
            .await
            .expect_err("open_connection must refuse a handle it cannot use");
        let exec_err = transport
            .exec_command(
                &endpoint,
                &auth,
                "id",
                Duration::from_secs(5),
                1024,
                &mut CancelSignal::never(),
            )
            .await
            .expect_err("exec_command must refuse a handle it cannot use");
        for err in [open_err, exec_err] {
            let text = err.to_string();
            assert!(text.contains("cannot use a key handle"), "{text}");
            assert!(!text.contains("sec_unusable_handle"), "{text}");
        }
    }

    #[cfg(unix)] // Windows has no program like `echo`.
    transport
        .open_connection(&endpoint, &AuthMethod::Agent, true)
        .await
        .expect("agent auth is still accepted");
}

#[cfg(unix)] // Windows has no program like `echo`.
#[tokio::test]
async fn openssh_transport_port_forward_fails_and_is_not_recorded() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let key = PresentedHostKey::ed25519_from_raw_32([0x73; 32]);
    let mut known_hosts = KnownHostsStore::new();
    known_hosts.pin_host_key("h.example", 22, &key);
    let transport = echo_transport(tmp.path());
    transport.register_scanned_host_key("h.example", 22, key);
    let tool = SshTool::new(
        SshToolConfig::new(tmp.path())
            .with_known_hosts(known_hosts)
            .with_transport(Arc::new(transport)),
    );
    let run = |call_id: u64, args: serde_json::Value| {
        tool.execute(
            make_invocation_with_caps(call_id, args, vec![tcp_cap("h.example", 22)]),
            make_ctx(call_id),
        )
    };

    let connect_err = run(
        400,
        serde_json::json!({
            "op": "connect",
            "host": "h.example",
            "name": "box",
            "forward": "8080:127.0.0.1:80"
        }),
    )
    .await
    .expect_err("connect must not report a tunnel that was not opened");
    assert!(
        connect_err
            .to_string()
            .contains("cannot open port forwards"),
        "{connect_err}"
    );
    assert!(tool.open_session_endpoints().is_empty());

    run(
        401,
        serde_json::json!({ "op": "connect", "host": "h.example", "name": "box" }),
    )
    .await
    .expect("connect without forwards");
    let forward_err = run(
        402,
        serde_json::json!({ "op": "forward", "name": "box", "forward": "8080:127.0.0.1:80" }),
    )
    .await
    .expect_err("forward must not report a tunnel that was not opened");
    assert!(
        forward_err
            .to_string()
            .contains("cannot open port forwards"),
        "{forward_err}"
    );

    let listed = run(403, serde_json::json!({ "op": "list" }))
        .await
        .expect("list");
    assert_eq!(listed.details_json["sessions"][0]["name"], "box");
    assert!(
        listed.details_json["sessions"][0]["forwards"].is_null(),
        "no forward may be recorded: {}",
        listed.details_json
    );
}

// ============================================================================
// ssh_config `HostName` tokens
// ============================================================================

#[tokio::test]
async fn ssh_config_hostname_expands_percent_h_and_refuses_other_tokens_per_host() {
    let cfg = SshConfigFile::parse(
        "
        Host web*
            HostName %h.example.com
        Host literal
            HostName %%h.example.com
        Host badtoken
            HostName %p.example.com
        Host trailing
            HostName example.com%
        ",
        ConfigTrustLevel::TrustedUser,
    )
    .expect("a HostName token must not stop the whole config from loading");

    let hostname_of = |alias: &str| cfg.resolve(alias).hostname;
    assert_eq!(hostname_of("web1").as_deref(), Some("web1.example.com"));
    assert_eq!(hostname_of("literal").as_deref(), Some("%h.example.com"));

    let web = resolve_ssh_uri("ssh://web1/tmp", &BTreeMap::new(), Some(&cfg))
        .expect("resolve an expanded host");
    assert_eq!(web.endpoint.host, "web1.example.com");

    let tmp = tempfile::tempdir().expect("tempdir");
    let key = PresentedHostKey::ed25519_from_raw_32([0x74; 32]);
    let mut known_hosts = KnownHostsStore::new();
    known_hosts.pin_host_key("web1.example.com", 22, &key);
    let mock = MockSshTransport::new();
    mock.register_host("web1.example.com", 22, key, SshHostInfo::linux_bash());
    let tool = SshTool::new(
        SshToolConfig::new(tmp.path())
            .with_known_hosts(known_hosts)
            .with_ssh_config(cfg.clone())
            .with_transport(Arc::new(mock)),
    );
    let connect = |call_id: u64, host: &str| {
        tool.execute(
            make_invocation_with_caps(
                call_id,
                serde_json::json!({ "op": "connect", "host": host }),
                vec![tcp_cap("*", 22)],
            ),
            make_ctx(call_id),
        )
    };
    connect(500, "web1")
        .await
        .expect("connect to the expanded host");

    // A percent sign is never valid in a host name, so these hosts are refused when used.
    for (call_id, alias) in [(501, "literal"), (502, "badtoken"), (503, "trailing")] {
        let err = connect(call_id, alias)
            .await
            .expect_err("a host name with a percent sign must be refused");
        assert!(
            err.to_string().contains("forbidden metacharacters"),
            "{alias}: {err}"
        );
        assert!(
            resolve_ssh_uri(&format!("ssh://{alias}/tmp"), &BTreeMap::new(), Some(&cfg)).is_err(),
            "ssh:// must refuse `{alias}` too"
        );
    }

    // The rest of the value is still checked when the file is parsed.
    for bad_hostname in ["-%h", "%h;id", "%h$(id)", "%h example.com"] {
        assert!(
            SshConfigFile::parse(
                &format!("Host web*\n  HostName {bad_hostname}\n"),
                ConfigTrustLevel::TrustedUser
            )
            .is_err(),
            "`HostName {bad_hostname}` must be rejected"
        );
    }
}

#[tokio::test]
async fn exec_output_contains_no_terminal_control_sequences() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let key = PresentedHostKey::ed25519_from_raw_32([0x33; 32]);
    let known_hosts =
        KnownHostsStore::parse_known_hosts(&key.to_known_hosts_line("prod.example.com", 22))
            .expect("parse known_hosts");
    let mock = MockSshTransport::new();
    mock.register_host("prod.example.com", 22, key, SshHostInfo::linux_bash());
    mock.set_command_response(
        "prod.example.com",
        22,
        "ls --color=always",
        SshExecOutcome {
            exit_code: Some(1),
            // The last sequence is not finished.
            stdout: "\x1b[34msrc\x1b[0m\tdone\n\x1b]0;title".to_owned(),
            stderr: "\x1b[31mdenied\x1b[0m\n".to_owned(),
            timed_out: false,
            truncated: true,
        },
    );
    let tool = SshTool::new(
        SshToolConfig::new(tmp.path())
            .with_known_hosts(known_hosts)
            .with_transport(Arc::new(mock)),
    );
    let run = |call_id: u64, args: serde_json::Value| {
        tool.execute(
            make_invocation_with_caps(call_id, args, vec![tcp_cap("prod.example.com", 22)]),
            make_ctx(call_id),
        )
    };
    run(
        1,
        serde_json::json!({ "op": "connect", "host": "prod.example.com", "name": "prod" }),
    )
    .await
    .expect("connect");
    let result = run(
        2,
        serde_json::json!({ "op": "exec", "name": "prod", "command": "ls --color=always" }),
    )
    .await
    .expect("exec");

    assert_eq!(result.details_json["stdout"], "src\tdone\n");
    assert_eq!(result.details_json["stderr"], "denied\n");
    let ContentBlock::Text { text } = &result.content_blocks[0] else {
        panic!("expected text block");
    };
    assert!(
        text.starts_with("src\tdone\n[stderr]\ndenied\n[output truncated"),
        "got {text:?}"
    );
}

#[cfg(unix)] // The command is for the shell of the remote host, and `/bin/sh` stands in for it.
#[tokio::test]
async fn a_command_in_a_directory_can_end_with_a_comment_or_a_here_document() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let key = PresentedHostKey::ed25519_from_raw_32([0x55; 32]);
    let mut known_hosts = KnownHostsStore::new();
    known_hosts.pin_host_key("h.example", 22, &key);
    let mock = MockSshTransport::new();
    mock.register_host("h.example", 22, key, SshHostInfo::linux_bash());
    let tool = SshTool::new(
        SshToolConfig::new(tmp.path())
            .with_known_hosts(known_hosts)
            .with_transport(Arc::new(mock.clone())),
    );
    let run = async |args: serde_json::Value| {
        tool.execute(
            make_invocation_with_caps(1, args, vec![tcp_cap("h.example", 22)]),
            make_ctx(1),
        )
        .await
        .expect("call")
    };
    run(serde_json::json!({ "op": "connect", "host": "h.example", "name": "box" })).await;
    for command in ["echo hi # a comment", "cat <<END\nhi\nEND"] {
        run(serde_json::json!({ "op": "exec", "uri": "ssh://box/usr", "command": command })).await;
        let sent = mock.executed_commands().pop().expect("a command").command;
        let output = std::process::Command::new("/bin/sh")
            .args(["-c", &sent])
            .output()
            .expect("run sh");
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            "hi\n",
            "`{sent}`: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

/// A server that refuses to forward port 9999.
struct RefusesOneForward(MockSshTransport);

#[async_trait]
impl SshTransport for RefusesOneForward {
    async fn fetch_host_key(&self, endpoint: &SshEndpoint) -> Result<PresentedHostKey, SshError> {
        self.0.fetch_host_key(endpoint).await
    }

    async fn open_connection(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        compat: bool,
    ) -> Result<SshHostInfo, SshError> {
        self.0.open_connection(endpoint, auth, compat).await
    }

    async fn start_forward(
        &self,
        endpoint: &SshEndpoint,
        forward: &SshPortForward,
    ) -> Result<(), SshError> {
        if forward.listen_port == 9999 {
            return Err(SshError::Transport("the port is in use".to_owned()));
        }
        // Let a call that runs at the same time go on.
        tokio::task::yield_now().await;
        self.0.start_forward(endpoint, forward).await
    }

    async fn stop_forward(
        &self,
        endpoint: &SshEndpoint,
        forward: &SshPortForward,
    ) -> Result<(), SshError> {
        self.0.stop_forward(endpoint, forward).await
    }

    async fn exec_command(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        command: &str,
        timeout: Duration,
        max_output_bytes: usize,
        cancel: &mut CancelSignal,
    ) -> Result<SshExecOutcome, SshError> {
        self.0
            .exec_command(endpoint, auth, command, timeout, max_output_bytes, cancel)
            .await
    }

    async fn close_connection(&self, endpoint: &SshEndpoint) -> Result<(), SshError> {
        self.0.close_connection(endpoint).await
    }
}

#[tokio::test]
async fn every_open_port_forward_belongs_to_a_session() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let key = PresentedHostKey::ed25519_from_raw_32([0x56; 32]);
    let mut known_hosts = KnownHostsStore::new();
    known_hosts.pin_host_key("h.example", 22, &key);
    let mock = MockSshTransport::new();
    mock.register_host("h.example", 22, key, SshHostInfo::linux_bash());
    let tool = SshTool::new(
        SshToolConfig::new(tmp.path())
            .with_known_hosts(known_hosts)
            .with_transport(Arc::new(RefusesOneForward(mock.clone()))),
    );
    let run = async |op: &str, forward: &[&str]| {
        let args = serde_json::json!({
            "op": op, "host": "h.example", "name": "box", "forward": forward
        });
        tool.execute(
            make_invocation_with_caps(1, args, vec![tcp_cap("h.example", 22)]),
            make_ctx(1),
        )
        .await
    };
    let ports = || -> Vec<u16> {
        mock.active_forwards("h.example", 22)
            .iter()
            .map(|forward| forward.listen_port)
            .collect()
    };

    run("connect", &["D:1081", "D:9999"])
        .await
        .expect_err("the second forward is refused");
    assert_eq!(ports(), Vec::<u16>::new(), "there is no session");

    run("connect", &["D:1081"]).await.expect("connect");
    run("forward", &["D:1082", "D:9999"])
        .await
        .expect_err("the second forward is refused");
    assert_eq!(ports(), [1081]);

    let again = run("connect", &["D:1083"]).await.expect("connect again");
    assert_eq!(ports(), [1081, 1083]);
    assert_eq!(
        again.details_json["sessions"][0]["forwards"]
            .as_array()
            .map(Vec::len),
        Some(2)
    );

    let (one, other) = tokio::join!(run("forward", &["D:1084"]), run("forward", &["D:1085"]));
    one.expect("forward");
    other.expect("another forward at the same time");
    let listed = run("list", &[]).await.expect("list");
    assert_eq!(
        listed.details_json["sessions"][0]["forwards"]
            .as_array()
            .map(Vec::len),
        Some(ports().len())
    );

    let (late, closed) = tokio::join!(run("forward", &["D:1086"]), run("disconnect", &[]));
    closed.expect("disconnect");
    late.expect_err("the session was closed before the forward was open");
    assert_eq!(ports(), Vec::<u16>::new(), "there is no session");
}

#[derive(Default)]
struct CoordinatedHooks {
    connected_hosts: std::collections::BTreeSet<(String, u16)>,
    close_calls: Vec<(String, u16)>,
    close_attempts: Vec<(String, u16)>,
    open_barrier: Option<Arc<tokio::sync::Barrier>>,
    pause_fetch_host_key: Option<(String, Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>,
    pause_open_host: Option<(String, Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>,
    pause_after_forward_port: Option<(u16, Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>,
    pause_before_stop_forward_port:
        Option<(u16, Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>,
    pause_after_stop_forward_port:
        Option<(u16, Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>,
    pause_before_close_host: Option<(String, Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>,
    fail_open_host: Option<String>,
    fail_close_host: Option<String>,
    fail_start_forward_port: Option<u16>,
    fail_stop_forward_port: Option<u16>,
}

/// Wait until `condition` holds without relying on a blind sleep (RFC-0002 CS-52).
async fn wait_for_condition(mut condition: impl FnMut() -> bool, label: &str) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !condition() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for condition: {label}"));
}

/// Deterministic transport wrapper that coordinates concurrent calls and records host lifecycle.
#[derive(Clone)]
struct CoordinatedMockTransport {
    inner: MockSshTransport,
    hooks: Arc<std::sync::Mutex<CoordinatedHooks>>,
}

impl CoordinatedMockTransport {
    fn new(inner: MockSshTransport) -> Self {
        Self {
            inner,
            hooks: Arc::new(std::sync::Mutex::new(CoordinatedHooks::default())),
        }
    }

    fn is_connected(&self, host: &str, port: u16) -> bool {
        self.hooks
            .lock()
            .expect("hooks lock")
            .connected_hosts
            .contains(&(host.to_ascii_lowercase(), port))
    }

    fn close_count(&self, host: &str, port: u16) -> usize {
        let target = (host.to_ascii_lowercase(), port);
        self.hooks
            .lock()
            .expect("hooks lock")
            .close_calls
            .iter()
            .filter(|entry| **entry == target)
            .count()
    }

    fn close_attempt_count(&self, host: &str, port: u16) -> usize {
        let target = (host.to_ascii_lowercase(), port);
        self.hooks
            .lock()
            .expect("hooks lock")
            .close_attempts
            .iter()
            .filter(|entry| **entry == target)
            .count()
    }

    fn active_ports(&self, host: &str, port: u16) -> Vec<u16> {
        self.inner
            .active_forwards(host, port)
            .into_iter()
            .map(|forward| forward.listen_port)
            .collect()
    }
}

#[async_trait]
impl SshTransport for CoordinatedMockTransport {
    async fn fetch_host_key(&self, endpoint: &SshEndpoint) -> Result<PresentedHostKey, SshError> {
        let pause = {
            let mut hooks = self.hooks.lock().expect("hooks lock");
            let matches = hooks
                .pause_fetch_host_key
                .as_ref()
                .is_some_and(|(host, _, _)| host.eq_ignore_ascii_case(&endpoint.host));
            if matches {
                hooks
                    .pause_fetch_host_key
                    .take()
                    .map(|(_, arrived, release)| (arrived, release))
            } else {
                None
            }
        };
        if let Some((arrived, release)) = pause {
            arrived.notify_one();
            release.notified().await;
        }
        self.inner.fetch_host_key(endpoint).await
    }

    async fn open_connection(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        compat: bool,
    ) -> Result<SshHostInfo, SshError> {
        let (barrier, pause, fail_host) = {
            let hooks = self.hooks.lock().expect("hooks lock");
            let pause = hooks
                .pause_open_host
                .as_ref()
                .filter(|(host, _, _)| host.eq_ignore_ascii_case(&endpoint.host))
                .map(|(_, arrived, release)| (Arc::clone(arrived), Arc::clone(release)));
            let fail = hooks
                .fail_open_host
                .as_deref()
                .is_some_and(|host| host.eq_ignore_ascii_case(&endpoint.host));
            (hooks.open_barrier.clone(), pause, fail)
        };
        if let Some(barrier) = barrier {
            barrier.wait().await;
        }
        if let Some((arrived, release)) = pause {
            arrived.notify_one();
            release.notified().await;
        }
        if fail_host {
            return Err(SshError::Transport(format!(
                "simulated open_connection failure for `{}`",
                endpoint.host
            )));
        }
        let info = self.inner.open_connection(endpoint, auth, compat).await?;
        self.hooks
            .lock()
            .expect("hooks lock")
            .connected_hosts
            .insert((endpoint.host.to_ascii_lowercase(), endpoint.port));
        Ok(info)
    }

    async fn start_forward(
        &self,
        endpoint: &SshEndpoint,
        forward: &SshPortForward,
    ) -> Result<(), SshError> {
        let (fail_port, pause) = {
            let hooks = self.hooks.lock().expect("hooks lock");
            let pause = hooks
                .pause_after_forward_port
                .as_ref()
                .filter(|(port, _, _)| *port == forward.listen_port)
                .map(|(_, arrived, release)| (Arc::clone(arrived), Arc::clone(release)));
            (hooks.fail_start_forward_port, pause)
        };
        if fail_port == Some(forward.listen_port) {
            return Err(SshError::Transport(format!(
                "simulated start_forward failure on port {}",
                forward.listen_port
            )));
        }
        self.inner.start_forward(endpoint, forward).await?;
        if let Some((arrived, release)) = pause {
            arrived.notify_one();
            release.notified().await;
        }
        Ok(())
    }

    async fn stop_forward(
        &self,
        endpoint: &SshEndpoint,
        forward: &SshPortForward,
    ) -> Result<(), SshError> {
        let (fail_port, pause_before, pause_after) = {
            let mut hooks = self.hooks.lock().expect("hooks lock");
            let pause_before = if hooks
                .pause_before_stop_forward_port
                .as_ref()
                .is_some_and(|(port, _, _)| *port == forward.listen_port)
            {
                hooks
                    .pause_before_stop_forward_port
                    .take()
                    .map(|(_, arrived, release)| (arrived, release))
            } else {
                None
            };
            let pause_after = if hooks
                .pause_after_stop_forward_port
                .as_ref()
                .is_some_and(|(port, _, _)| *port == forward.listen_port)
            {
                hooks
                    .pause_after_stop_forward_port
                    .take()
                    .map(|(_, arrived, release)| (arrived, release))
            } else {
                None
            };
            (hooks.fail_stop_forward_port, pause_before, pause_after)
        };
        if let Some((arrived, release)) = pause_before {
            arrived.notify_one();
            release.notified().await;
        }
        if fail_port == Some(forward.listen_port) {
            return Err(SshError::Transport(format!(
                "simulated stop_forward failure on port {}",
                forward.listen_port
            )));
        }
        self.inner.stop_forward(endpoint, forward).await?;
        if let Some((arrived, release)) = pause_after {
            arrived.notify_one();
            release.notified().await;
        }
        Ok(())
    }

    async fn exec_command(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        command: &str,
        timeout: Duration,
        max_output_bytes: usize,
        cancel: &mut CancelSignal,
    ) -> Result<SshExecOutcome, SshError> {
        self.inner
            .exec_command(endpoint, auth, command, timeout, max_output_bytes, cancel)
            .await
    }

    async fn close_connection(&self, endpoint: &SshEndpoint) -> Result<(), SshError> {
        let key = (endpoint.host.to_ascii_lowercase(), endpoint.port);
        let (pause, fail_host) = {
            let mut hooks = self.hooks.lock().expect("hooks lock");
            hooks.close_attempts.push(key.clone());
            let pause = if hooks
                .pause_before_close_host
                .as_ref()
                .is_some_and(|(host, _, _)| host.eq_ignore_ascii_case(&endpoint.host))
            {
                hooks
                    .pause_before_close_host
                    .take()
                    .map(|(_, arrived, release)| (arrived, release))
            } else {
                None
            };
            let fail = hooks
                .fail_close_host
                .as_deref()
                .is_some_and(|host| host.eq_ignore_ascii_case(&endpoint.host));
            (pause, fail)
        };
        if let Some((arrived, release)) = pause {
            arrived.notify_one();
            release.notified().await;
        }
        if fail_host {
            return Err(SshError::Transport(format!(
                "simulated close_connection failure for `{}`",
                endpoint.host
            )));
        }
        self.inner.close_connection(endpoint).await?;
        let mut hooks = self.hooks.lock().expect("hooks lock");
        hooks.connected_hosts.remove(&key);
        hooks.close_calls.push(key);
        Ok(())
    }
}

fn coordinated_tool(
    workspace: &Path,
    hosts: &[(&str, u8)],
) -> (SshTool, CoordinatedMockTransport, Vec<CapabilitySpec>) {
    let mock = MockSshTransport::new();
    let mut known_hosts = KnownHostsStore::new();
    let mut caps = Vec::new();
    for &(host, seed) in hosts {
        let key = PresentedHostKey::ed25519_from_raw_32([seed; 32]);
        known_hosts.pin_host_key(host, 22, &key);
        mock.register_host(host, 22, key, SshHostInfo::linux_bash());
        caps.push(tcp_cap(host, 22));
    }
    let transport = CoordinatedMockTransport::new(mock);
    let tool = SshTool::new(
        SshToolConfig::new(workspace)
            .with_known_hosts(known_hosts)
            .with_transport(Arc::new(transport.clone())),
    );
    (tool, transport, caps)
}

#[tokio::test]
async fn concurrent_connect_for_same_session_name_rejects_different_host_without_leaking() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (tool, transport, caps) =
        coordinated_tool(tmp.path(), &[("a.example", 0x61), ("b.example", 0x62)]);

    let arrived_b = Arc::new(tokio::sync::Notify::new());
    let release_b = Arc::new(tokio::sync::Notify::new());
    {
        let mut hooks = transport.hooks.lock().expect("hooks lock");
        hooks.open_barrier = Some(Arc::new(tokio::sync::Barrier::new(2)));
        hooks.pause_open_host = Some((
            "b.example".to_owned(),
            Arc::clone(&arrived_b),
            Arc::clone(&release_b),
        ));
    }

    let tool_a = tool.clone();
    let caps_a = caps.clone();
    let connect_a = tokio::spawn(async move {
        let res = tool_a
            .execute(
                make_invocation_with_caps(
                    700,
                    serde_json::json!({
                        "op": "connect",
                        "host": "a.example",
                        "name": "shared",
                        "forward": "D:1081"
                    }),
                    caps_a,
                ),
                make_ctx(700),
            )
            .await;
        // Let b.example proceed only after a.example has committed its session record.
        arrived_b.notified().await;
        release_b.notify_one();
        res
    });

    let tool_b = tool.clone();
    let caps_b = caps.clone();
    let connect_b = tokio::spawn(async move {
        tool_b
            .execute(
                make_invocation_with_caps(
                    701,
                    serde_json::json!({
                        "op": "connect",
                        "host": "b.example",
                        "name": "shared",
                        "forward": "D:1082"
                    }),
                    caps_b,
                ),
                make_ctx(701),
            )
            .await
    });

    let result_a = connect_a.await.expect("join a");
    let result_b = connect_b.await.expect("join b");

    result_a.expect("first connect to a.example must succeed");
    let err_b = result_b.expect_err("second connect to different host b.example must be rejected");
    assert!(
        matches!(&err_b, SdkError::InvalidArgument(msg) if msg.contains("a.example")),
        "expected InvalidArgument naming a.example, got {err_b:?}"
    );

    let open = tool.open_session_endpoints();
    assert_eq!(open.len(), 1);
    assert_eq!(open["shared"].host, "a.example");

    let listed = tool
        .execute(
            make_invocation_with_caps(702, serde_json::json!({ "op": "list" }), caps),
            make_ctx(702),
        )
        .await
        .expect("list");
    let session = &listed.details_json["sessions"][0];
    assert_eq!(session["address"], "a.example");
    let listed_ports: Vec<u64> = session["forwards"]
        .as_array()
        .expect("forwards array")
        .iter()
        .map(|fwd| fwd["listenPort"].as_u64().expect("listenPort"))
        .collect();
    assert_eq!(listed_ports, [1081]);

    assert!(
        transport.is_connected("a.example", 22),
        "a.example must remain connected"
    );
    assert_eq!(transport.active_ports("a.example", 22), [1081]);
    assert!(
        !transport.is_connected("b.example", 22),
        "b.example connection must be closed on conflict"
    );
    assert_eq!(transport.close_count("b.example", 22), 1);
    assert_eq!(transport.active_ports("b.example", 22), Vec::<u16>::new());
}

#[tokio::test]
async fn concurrent_disconnect_does_not_close_host_connection_while_sibling_connect_is_in_flight() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (tool, transport, caps) = coordinated_tool(tmp.path(), &[("h.example", 0x63)]);

    // 1. Open "one" on h.example with D:1081.
    tool.execute(
        make_invocation_with_caps(
            710,
            serde_json::json!({
                "op": "connect",
                "host": "h.example",
                "name": "one",
                "forward": "D:1081"
            }),
            caps.clone(),
        ),
        make_ctx(710),
    )
    .await
    .expect("connect one");

    // 2. Start "two" on h.example with D:1082 and pause after start_forward(1082), before commit.
    let arrived = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    transport
        .hooks
        .lock()
        .expect("hooks lock")
        .pause_after_forward_port = Some((1082, Arc::clone(&arrived), Arc::clone(&release)));

    let tool_two = tool.clone();
    let caps_two = caps.clone();
    let connect_two = tokio::spawn(async move {
        tool_two
            .execute(
                make_invocation_with_caps(
                    711,
                    serde_json::json!({
                        "op": "connect",
                        "host": "h.example",
                        "name": "two",
                        "forward": "D:1082"
                    }),
                    caps_two,
                ),
                make_ctx(711),
            )
            .await
    });

    arrived.notified().await;
    // Start disconnecting "one" while "two" has already opened and forwarded but not yet committed.
    let tool_disconnect_one = tool.clone();
    let caps_disconnect_one = caps.clone();
    let disconnect_one = tokio::spawn(async move {
        tool_disconnect_one
            .execute(
                make_invocation_with_caps(
                    712,
                    serde_json::json!({ "op": "disconnect", "name": "one" }),
                    caps_disconnect_one,
                ),
                make_ctx(712),
            )
            .await
    });
    wait_for_condition(
        || !tool.open_session_endpoints().contains_key("one"),
        "one removed from sessions before connect_two commits",
    )
    .await;
    release.notify_one();

    connect_two
        .await
        .expect("join two")
        .expect("connect two must succeed");
    disconnect_one
        .await
        .expect("join disconnect one")
        .expect("disconnect one must succeed");

    assert!(
        transport.is_connected("h.example", 22),
        "disconnect of sibling session must not tear down h.example while connect is in flight"
    );
    assert_eq!(transport.close_count("h.example", 22), 0);
    assert_eq!(transport.active_ports("h.example", 22), [1082]);
    assert_eq!(
        tool.open_session_endpoints()
            .keys()
            .cloned()
            .collect::<Vec<_>>(),
        ["two"]
    );

    // 3. If the in-flight connect subsequently fails after the last open session disconnected,
    //    the deferred close must still run so h.example is not leaked!
    let arrived_fail = Arc::new(tokio::sync::Notify::new());
    let release_fail = Arc::new(tokio::sync::Notify::new());
    {
        let mut hooks = transport.hooks.lock().expect("hooks lock");
        hooks.pause_after_forward_port = None;
        hooks.pause_open_host = Some((
            "h.example".to_owned(),
            Arc::clone(&arrived_fail),
            Arc::clone(&release_fail),
        ));
        hooks.fail_open_host = Some("h.example".to_owned());
    }

    let tool_three = tool.clone();
    let caps_three = caps.clone();
    let connect_three = tokio::spawn(async move {
        tool_three
            .execute(
                make_invocation_with_caps(
                    713,
                    serde_json::json!({
                        "op": "connect",
                        "host": "h.example",
                        "name": "three"
                    }),
                    caps_three,
                ),
                make_ctx(713),
            )
            .await
    });

    arrived_fail.notified().await;
    let tool_disconnect_two = tool.clone();
    let caps_disconnect_two = caps.clone();
    let disconnect_two = tokio::spawn(async move {
        tool_disconnect_two
            .execute(
                make_invocation_with_caps(
                    714,
                    serde_json::json!({ "op": "disconnect", "name": "two" }),
                    caps_disconnect_two,
                ),
                make_ctx(714),
            )
            .await
    });
    wait_for_condition(
        || !tool.open_session_endpoints().contains_key("two"),
        "two removed from sessions while connect_three is paused",
    )
    .await;
    release_fail.notify_one();

    connect_three
        .await
        .expect("join three")
        .expect_err("simulated open_connection failure must fail");
    disconnect_two
        .await
        .expect("join disconnect two")
        .expect("disconnect two must succeed");
    assert!(
        !transport.is_connected("h.example", 22),
        "deferred close must run once failing in-flight connect exits"
    );
    assert_eq!(transport.close_count("h.example", 22), 1);
}

#[tokio::test]
async fn disconnect_and_unforward_preserve_shared_forwards_and_update_incrementally_on_error() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (tool, transport, caps) = coordinated_tool(tmp.path(), &[("h.example", 0x64)]);

    let exec_call = |call_id: u64, args: serde_json::Value| {
        tool.execute(
            make_invocation_with_caps(call_id, args, caps.clone()),
            make_ctx(call_id),
        )
    };

    exec_call(
        720,
        serde_json::json!({
            "op": "connect",
            "host": "h.example",
            "name": "one",
            "forward": ["D:1081", "D:1082"]
        }),
    )
    .await
    .expect("connect one");

    exec_call(
        721,
        serde_json::json!({
            "op": "connect",
            "host": "root@h.example",
            "name": "two",
            "forward": ["D:1081", "D:1083"]
        }),
    )
    .await
    .expect("connect two");

    assert_eq!(transport.active_ports("h.example", 22), [1081, 1082, 1083]);

    // 1. Unforwarding D:1081 from "one" must detach it from "one" without stopping it on the host
    //    because sibling session "two" still references D:1081.
    let unforward_shared = exec_call(
        722,
        serde_json::json!({
            "op": "unforward",
            "name": "one",
            "forward": "D:1081"
        }),
    )
    .await
    .expect("unforward shared");
    assert_eq!(unforward_shared.details_json["removed"], 1);
    assert_eq!(transport.active_ports("h.example", 22), [1081, 1082, 1083]);

    // 2. Re-attach D:1081 to "one" and disconnect "one": only D:1082 is unused and stopped,
    //    while shared D:1081 and sibling D:1083 remain open on the transport.
    exec_call(
        723,
        serde_json::json!({
            "op": "forward",
            "name": "one",
            "forward": "D:1081"
        }),
    )
    .await
    .expect("re-forward D:1081 on one");
    exec_call(
        724,
        serde_json::json!({ "op": "disconnect", "name": "one" }),
    )
    .await
    .expect("disconnect one");
    assert!(transport.is_connected("h.example", 22));
    assert_eq!(transport.active_ports("h.example", 22), [1081, 1083]);

    // 3. A failed connect/start_forwards rollback must also not stop D:1081 used by "two".
    transport
        .hooks
        .lock()
        .expect("hooks lock")
        .fail_start_forward_port = Some(9999);
    exec_call(
        725,
        serde_json::json!({
            "op": "connect",
            "host": "h.example",
            "name": "three",
            "forward": ["D:1081", "D:9999"]
        }),
    )
    .await
    .expect_err("port 9999 fails");
    assert_eq!(transport.active_ports("h.example", 22), [1081, 1083]);

    // 4. Partial error during unforward must remove already-stopped D:1081 from "two" while
    //    retaining D:1083 which failed to stop.
    {
        let mut hooks = transport.hooks.lock().expect("hooks lock");
        hooks.fail_start_forward_port = None;
        hooks.fail_stop_forward_port = Some(1083);
    }
    exec_call(726, serde_json::json!({ "op": "unforward", "name": "two" }))
        .await
        .expect_err("stopping D:1083 fails");

    assert_eq!(transport.active_ports("h.example", 22), [1083]);
    let listed = exec_call(727, serde_json::json!({ "op": "list" }))
        .await
        .expect("list");
    let two_ports: Vec<u64> = listed.details_json["sessions"][0]["forwards"]
        .as_array()
        .expect("forwards")
        .iter()
        .map(|fwd| fwd["listenPort"].as_u64().expect("listenPort"))
        .collect();
    assert_eq!(
        two_ports,
        [1083],
        "already-stopped D:1081 must not remain listed on session two after partial unforward error"
    );
}

#[tokio::test]
async fn forward_does_not_attach_stale_forwards_after_session_name_is_rebound() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (tool, transport, caps) =
        coordinated_tool(tmp.path(), &[("a.example", 0x65), ("b.example", 0x66)]);

    tool.execute(
        make_invocation_with_caps(
            730,
            serde_json::json!({ "op": "connect", "host": "a.example", "name": "box" }),
            caps.clone(),
        ),
        make_ctx(730),
    )
    .await
    .expect("connect a");

    let arrived = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    transport
        .hooks
        .lock()
        .expect("hooks lock")
        .pause_after_forward_port = Some((1084, Arc::clone(&arrived), Arc::clone(&release)));

    let tool_fwd = tool.clone();
    let caps_fwd = caps.clone();
    let forward_task = tokio::spawn(async move {
        tool_fwd
            .execute(
                make_invocation_with_caps(
                    731,
                    serde_json::json!({
                        "op": "forward",
                        "name": "box",
                        "forward": "D:1084"
                    }),
                    caps_fwd,
                ),
                make_ctx(731),
            )
            .await
    });

    arrived.notified().await;
    let tool_disc = tool.clone();
    let caps_disc = caps.clone();
    let disconnect_task = tokio::spawn(async move {
        tool_disc
            .execute(
                make_invocation_with_caps(
                    732,
                    serde_json::json!({ "op": "disconnect", "name": "box" }),
                    caps_disc,
                ),
                make_ctx(732),
            )
            .await
    });
    wait_for_condition(
        || !tool.open_session_endpoints().contains_key("box"),
        "box removed from sessions while forward on a.example is paused",
    )
    .await;
    tool.execute(
        make_invocation_with_caps(
            733,
            serde_json::json!({ "op": "connect", "host": "b.example", "name": "box" }),
            caps.clone(),
        ),
        make_ctx(733),
    )
    .await
    .expect("connect b");
    release.notify_one();

    let err = forward_task
        .await
        .expect("join forward")
        .expect_err("forward on replaced session must fail");
    assert!(matches!(err, SdkError::NotFound(_)), "got {err:?}");
    disconnect_task
        .await
        .expect("join disconnect")
        .expect("disconnect a");

    let listed = tool
        .execute(
            make_invocation_with_caps(734, serde_json::json!({ "op": "list" }), caps),
            make_ctx(734),
        )
        .await
        .expect("list");
    assert_eq!(listed.details_json["sessions"][0]["address"], "b.example");
    assert!(
        listed.details_json["sessions"][0]["forwards"].is_null(),
        "stale forward from a.example must not attach to b.example: {}",
        listed.details_json
    );
    assert_eq!(transport.active_ports("a.example", 22), Vec::<u16>::new());
    assert!(!transport.is_connected("a.example", 22));
}

#[tokio::test]
async fn forward_rejects_stale_session_instance_after_reconnect_to_same_endpoint() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (tool, transport, caps) = coordinated_tool(tmp.path(), &[("a.example", 0x67)]);

    tool.execute(
        make_invocation_with_caps(
            740,
            serde_json::json!({ "op": "connect", "host": "a.example", "name": "box" }),
            caps.clone(),
        ),
        make_ctx(740),
    )
    .await
    .expect("connect initial box");

    // 1. Pause forward before acquiring host lock (in fetch_host_key) while "box" is disconnected
    //    and reconnected to the exact same endpoint a.example.
    let arrived_fetch = Arc::new(tokio::sync::Notify::new());
    let release_fetch = Arc::new(tokio::sync::Notify::new());
    transport
        .hooks
        .lock()
        .expect("hooks lock")
        .pause_fetch_host_key = Some((
        "a.example".to_owned(),
        Arc::clone(&arrived_fetch),
        Arc::clone(&release_fetch),
    ));

    let tool_fwd_one = tool.clone();
    let caps_fwd_one = caps.clone();
    let forward_pre_lock = tokio::spawn(async move {
        tool_fwd_one
            .execute(
                make_invocation_with_caps(
                    741,
                    serde_json::json!({
                        "op": "forward",
                        "name": "box",
                        "forward": "D:1084"
                    }),
                    caps_fwd_one,
                ),
                make_ctx(741),
            )
            .await
    });

    arrived_fetch.notified().await;
    tool.execute(
        make_invocation_with_caps(
            742,
            serde_json::json!({ "op": "disconnect", "name": "box" }),
            caps.clone(),
        ),
        make_ctx(742),
    )
    .await
    .expect("disconnect first box");
    tool.execute(
        make_invocation_with_caps(
            743,
            serde_json::json!({ "op": "connect", "host": "a.example", "name": "box" }),
            caps.clone(),
        ),
        make_ctx(743),
    )
    .await
    .expect("reconnect box to same endpoint");
    release_fetch.notify_one();

    let err_one = forward_pre_lock
        .await
        .expect("join pre-lock forward")
        .expect_err("stale forward must not attach to new session instance on same endpoint");
    assert!(matches!(err_one, SdkError::NotFound(_)), "got {err_one:?}");
    assert_eq!(transport.active_ports("a.example", 22), Vec::<u16>::new());
    assert!(transport.is_connected("a.example", 22));

    // 2. Pause forward inside start_forward while disconnect + same-endpoint reconnect race in.
    let arrived_start = Arc::new(tokio::sync::Notify::new());
    let release_start = Arc::new(tokio::sync::Notify::new());
    transport
        .hooks
        .lock()
        .expect("hooks lock")
        .pause_after_forward_port =
        Some((1085, Arc::clone(&arrived_start), Arc::clone(&release_start)));

    let tool_fwd_two = tool.clone();
    let caps_fwd_two = caps.clone();
    let forward_in_start = tokio::spawn(async move {
        tool_fwd_two
            .execute(
                make_invocation_with_caps(
                    744,
                    serde_json::json!({
                        "op": "forward",
                        "name": "box",
                        "forward": "D:1085"
                    }),
                    caps_fwd_two,
                ),
                make_ctx(744),
            )
            .await
    });

    arrived_start.notified().await;
    let tool_disc = tool.clone();
    let caps_disc = caps.clone();
    let disconnect_task = tokio::spawn(async move {
        tool_disc
            .execute(
                make_invocation_with_caps(
                    745,
                    serde_json::json!({ "op": "disconnect", "name": "box" }),
                    caps_disc,
                ),
                make_ctx(745),
            )
            .await
    });
    wait_for_condition(
        || !tool.open_session_endpoints().contains_key("box"),
        "box removed while forward_in_start is paused",
    )
    .await;
    let tool_reconn = tool.clone();
    let caps_reconn = caps.clone();
    let reconnect_task = tokio::spawn(async move {
        tool_reconn
            .execute(
                make_invocation_with_caps(
                    746,
                    serde_json::json!({ "op": "connect", "host": "a.example", "name": "box" }),
                    caps_reconn,
                ),
                make_ctx(746),
            )
            .await
    });
    tokio::task::yield_now().await;
    release_start.notify_one();

    let err_two = forward_in_start
        .await
        .expect("join in-start forward")
        .expect_err("stale forward must fail after session disconnect");
    assert!(matches!(err_two, SdkError::NotFound(_)), "got {err_two:?}");
    disconnect_task
        .await
        .expect("join disconnect")
        .expect("disconnect");
    reconnect_task
        .await
        .expect("join reconnect")
        .expect("reconnect");

    let listed = tool
        .execute(
            make_invocation_with_caps(747, serde_json::json!({ "op": "list" }), caps),
            make_ctx(747),
        )
        .await
        .expect("list");
    assert_eq!(listed.details_json["sessions"][0]["address"], "a.example");
    assert!(
        listed.details_json["sessions"][0]["forwards"].is_null(),
        "dead forward from prior instance must not be recorded on fresh session: {}",
        listed.details_json
    );
    assert_eq!(transport.active_ports("a.example", 22), Vec::<u16>::new());
    assert!(transport.is_connected("a.example", 22));
}

#[tokio::test]
async fn unforward_rejects_stale_session_instance_after_reconnect_to_same_endpoint() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (tool, transport, caps) = coordinated_tool(tmp.path(), &[("a.example", 0x68)]);

    tool.execute(
        make_invocation_with_caps(
            750,
            serde_json::json!({
                "op": "connect",
                "host": "a.example",
                "name": "box",
                "forward": ["D:1081", "D:1082"]
            }),
            caps.clone(),
        ),
        make_ctx(750),
    )
    .await
    .expect("connect box");

    let arrived = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    transport
        .hooks
        .lock()
        .expect("hooks lock")
        .pause_after_stop_forward_port = Some((1081, Arc::clone(&arrived), Arc::clone(&release)));

    let tool_unfwd = tool.clone();
    let caps_unfwd = caps.clone();
    let unforward_task = tokio::spawn(async move {
        tool_unfwd
            .execute(
                make_invocation_with_caps(
                    751,
                    serde_json::json!({ "op": "unforward", "name": "box" }),
                    caps_unfwd,
                ),
                make_ctx(751),
            )
            .await
    });

    arrived.notified().await;
    let tool_disc = tool.clone();
    let caps_disc = caps.clone();
    let disconnect_task = tokio::spawn(async move {
        tool_disc
            .execute(
                make_invocation_with_caps(
                    752,
                    serde_json::json!({ "op": "disconnect", "name": "box" }),
                    caps_disc,
                ),
                make_ctx(752),
            )
            .await
    });
    wait_for_condition(
        || !tool.open_session_endpoints().contains_key("box"),
        "box removed while unforward is paused after stop_forward(1081)",
    )
    .await;
    let tool_reconn = tool.clone();
    let caps_reconn = caps.clone();
    let reconnect_task = tokio::spawn(async move {
        tool_reconn
            .execute(
                make_invocation_with_caps(
                    753,
                    serde_json::json!({
                        "op": "connect",
                        "host": "a.example",
                        "name": "box",
                        "forward": "D:1082"
                    }),
                    caps_reconn,
                ),
                make_ctx(753),
            )
            .await
    });
    tokio::task::yield_now().await;
    release.notify_one();

    let err = unforward_task
        .await
        .expect("join unforward")
        .expect_err("stale unforward must fail with NotFound instead of mutating new instance");
    assert!(matches!(err, SdkError::NotFound(_)), "got {err:?}");
    disconnect_task
        .await
        .expect("join disconnect")
        .expect("disconnect");
    reconnect_task
        .await
        .expect("join reconnect")
        .expect("reconnect");

    let listed = tool
        .execute(
            make_invocation_with_caps(754, serde_json::json!({ "op": "list" }), caps),
            make_ctx(754),
        )
        .await
        .expect("list");
    let ports: Vec<u64> = listed.details_json["sessions"][0]["forwards"]
        .as_array()
        .expect("forwards array")
        .iter()
        .map(|fwd| fwd["listenPort"].as_u64().expect("listenPort"))
        .collect();
    assert_eq!(ports, [1082]);
    assert_eq!(transport.active_ports("a.example", 22), [1082]);
    assert!(transport.is_connected("a.example", 22));
}

#[tokio::test]
async fn disconnect_does_not_stop_shared_forward_started_by_concurrent_connect() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (tool, transport, caps) = coordinated_tool(tmp.path(), &[("h.example", 0x69)]);

    tool.execute(
        make_invocation_with_caps(
            760,
            serde_json::json!({
                "op": "connect",
                "host": "h.example",
                "name": "one",
                "forward": "D:1081"
            }),
            caps.clone(),
        ),
        make_ctx(760),
    )
    .await
    .expect("connect one");

    let arrived = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    transport
        .hooks
        .lock()
        .expect("hooks lock")
        .pause_after_forward_port = Some((1081, Arc::clone(&arrived), Arc::clone(&release)));

    let tool_two = tool.clone();
    let caps_two = caps.clone();
    let connect_two = tokio::spawn(async move {
        tool_two
            .execute(
                make_invocation_with_caps(
                    761,
                    serde_json::json!({
                        "op": "connect",
                        "host": "h.example",
                        "name": "two",
                        "forward": "D:1081"
                    }),
                    caps_two,
                ),
                make_ctx(761),
            )
            .await
    });

    arrived.notified().await;
    let tool_disc = tool.clone();
    let caps_disc = caps.clone();
    let disconnect_one = tokio::spawn(async move {
        tool_disc
            .execute(
                make_invocation_with_caps(
                    762,
                    serde_json::json!({ "op": "disconnect", "name": "one" }),
                    caps_disc,
                ),
                make_ctx(762),
            )
            .await
    });
    wait_for_condition(
        || !tool.open_session_endpoints().contains_key("one"),
        "one removed while two has started D:1081",
    )
    .await;
    release.notify_one();

    connect_two
        .await
        .expect("join two")
        .expect("connect two must succeed");
    disconnect_one
        .await
        .expect("join disconnect one")
        .expect("disconnect one must succeed");

    assert!(transport.is_connected("h.example", 22));
    assert_eq!(transport.close_count("h.example", 22), 0);
    assert_eq!(
        transport.active_ports("h.example", 22),
        [1081],
        "disconnecting session one must not stop D:1081 started by concurrent session two"
    );
    let listed = tool
        .execute(
            make_invocation_with_caps(763, serde_json::json!({ "op": "list" }), caps),
            make_ctx(763),
        )
        .await
        .expect("list");
    assert_eq!(listed.details_json["sessions"][0]["name"], "two");
    let listed_ports: Vec<u64> = listed.details_json["sessions"][0]["forwards"]
        .as_array()
        .expect("forwards array")
        .iter()
        .map(|fwd| fwd["listenPort"].as_u64().expect("listenPort"))
        .collect();
    assert_eq!(listed_ports, [1081]);
}

#[tokio::test]
async fn unforward_does_not_stop_forward_started_by_concurrent_sibling() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (tool, transport, caps) = coordinated_tool(tmp.path(), &[("h.example", 0x6a)]);

    tool.execute(
        make_invocation_with_caps(
            770,
            serde_json::json!({
                "op": "connect",
                "host": "h.example",
                "name": "one",
                "forward": "D:1081"
            }),
            caps.clone(),
        ),
        make_ctx(770),
    )
    .await
    .expect("connect one");
    tool.execute(
        make_invocation_with_caps(
            771,
            serde_json::json!({
                "op": "connect",
                "host": "root@h.example",
                "name": "two"
            }),
            caps.clone(),
        ),
        make_ctx(771),
    )
    .await
    .expect("connect two");

    let arrived = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    transport
        .hooks
        .lock()
        .expect("hooks lock")
        .pause_before_stop_forward_port = Some((1081, Arc::clone(&arrived), Arc::clone(&release)));

    let tool_unfwd = tool.clone();
    let caps_unfwd = caps.clone();
    let unforward_one = tokio::spawn(async move {
        tool_unfwd
            .execute(
                make_invocation_with_caps(
                    772,
                    serde_json::json!({
                        "op": "unforward",
                        "name": "one",
                        "forward": "D:1081"
                    }),
                    caps_unfwd,
                ),
                make_ctx(772),
            )
            .await
    });

    arrived.notified().await;
    let sibling_started = Arc::new(tokio::sync::Notify::new());
    let sibling_started_tx = Arc::clone(&sibling_started);
    let tool_fwd = tool.clone();
    let caps_fwd = caps.clone();
    let forward_two = tokio::spawn(async move {
        sibling_started_tx.notify_one();
        tool_fwd
            .execute(
                make_invocation_with_caps(
                    773,
                    serde_json::json!({
                        "op": "forward",
                        "name": "two",
                        "forward": "D:1081"
                    }),
                    caps_fwd,
                ),
                make_ctx(773),
            )
            .await
    });
    sibling_started.notified().await;
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    release.notify_one();

    unforward_one
        .await
        .expect("join unforward one")
        .expect("unforward one");
    forward_two
        .await
        .expect("join forward two")
        .expect("forward two");

    assert_eq!(
        transport.active_ports("h.example", 22),
        [1081],
        "unforward on session one must not tear down D:1081 started by sibling session two"
    );
    let listed = tool
        .execute(
            make_invocation_with_caps(774, serde_json::json!({ "op": "list" }), caps),
            make_ctx(774),
        )
        .await
        .expect("list");
    let sessions = listed.details_json["sessions"]
        .as_array()
        .expect("sessions");
    let one = sessions
        .iter()
        .find(|session| session["name"] == "one")
        .expect("session one");
    let two = sessions
        .iter()
        .find(|session| session["name"] == "two")
        .expect("session two");
    assert!(one["forwards"].is_null());
    let two_ports: Vec<u64> = two["forwards"]
        .as_array()
        .expect("two forwards")
        .iter()
        .map(|fwd| fwd["listenPort"].as_u64().expect("listenPort"))
        .collect();
    assert_eq!(two_ports, [1081]);
}

#[tokio::test]
async fn disconnect_close_does_not_tear_down_concurrent_sibling_connect() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (tool, transport, caps) = coordinated_tool(tmp.path(), &[("h.example", 0x6b)]);

    tool.execute(
        make_invocation_with_caps(
            780,
            serde_json::json!({
                "op": "connect",
                "host": "h.example",
                "name": "one",
                "forward": "D:1081"
            }),
            caps.clone(),
        ),
        make_ctx(780),
    )
    .await
    .expect("connect one");

    let arrived = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    transport
        .hooks
        .lock()
        .expect("hooks lock")
        .pause_before_close_host = Some((
        "h.example".to_owned(),
        Arc::clone(&arrived),
        Arc::clone(&release),
    ));

    let tool_disc = tool.clone();
    let caps_disc = caps.clone();
    let disconnect_one = tokio::spawn(async move {
        tool_disc
            .execute(
                make_invocation_with_caps(
                    781,
                    serde_json::json!({ "op": "disconnect", "name": "one" }),
                    caps_disc,
                ),
                make_ctx(781),
            )
            .await
    });

    arrived.notified().await;
    let connect_started = Arc::new(tokio::sync::Notify::new());
    let connect_started_tx = Arc::clone(&connect_started);
    let tool_two = tool.clone();
    let caps_two = caps.clone();
    let connect_two = tokio::spawn(async move {
        connect_started_tx.notify_one();
        tool_two
            .execute(
                make_invocation_with_caps(
                    782,
                    serde_json::json!({
                        "op": "connect",
                        "host": "h.example",
                        "name": "two",
                        "forward": "D:1082"
                    }),
                    caps_two,
                ),
                make_ctx(782),
            )
            .await
    });
    connect_started.notified().await;
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    release.notify_one();

    disconnect_one
        .await
        .expect("join disconnect one")
        .expect("disconnect one");
    connect_two
        .await
        .expect("join connect two")
        .expect("connect two");

    assert!(
        transport.is_connected("h.example", 22),
        "disconnect close must serialize with concurrent sibling connect and leave two connected"
    );
    assert_eq!(transport.active_ports("h.example", 22), [1082]);
    assert_eq!(
        tool.open_session_endpoints()
            .keys()
            .cloned()
            .collect::<Vec<_>>(),
        ["two"]
    );
}

#[tokio::test]
async fn cancelled_connect_does_not_prevent_concurrent_disconnect_from_closing_host() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (tool, transport, caps) = coordinated_tool(tmp.path(), &[("h.example", 0x6c)]);

    tool.execute(
        make_invocation_with_caps(
            790,
            serde_json::json!({
                "op": "connect",
                "host": "h.example",
                "name": "one",
                "forward": "D:1081"
            }),
            caps.clone(),
        ),
        make_ctx(790),
    )
    .await
    .expect("connect one");

    let arrived = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    transport
        .hooks
        .lock()
        .expect("hooks lock")
        .pause_after_forward_port = Some((1082, Arc::clone(&arrived), Arc::clone(&release)));

    let tool_two = tool.clone();
    let caps_two = caps.clone();
    let connect_two = tokio::spawn(async move {
        tool_two
            .execute(
                make_invocation_with_caps(
                    791,
                    serde_json::json!({
                        "op": "connect",
                        "host": "h.example",
                        "name": "two",
                        "forward": "D:1082"
                    }),
                    caps_two,
                ),
                make_ctx(791),
            )
            .await
    });

    arrived.notified().await;
    let tool_disc = tool.clone();
    let caps_disc = caps.clone();
    let disconnect_one = tokio::spawn(async move {
        tool_disc
            .execute(
                make_invocation_with_caps(
                    792,
                    serde_json::json!({ "op": "disconnect", "name": "one" }),
                    caps_disc,
                ),
                make_ctx(792),
            )
            .await
    });
    wait_for_condition(
        || !tool.open_session_endpoints().contains_key("one"),
        "one removed while connect_two is paused",
    )
    .await;

    // Cancel/drop connect_two without ever releasing it.
    connect_two.abort();
    assert!(
        connect_two
            .await
            .expect_err("aborted connect task must return JoinError")
            .is_cancelled()
    );

    disconnect_one
        .await
        .expect("join disconnect one")
        .expect("disconnect one must still close the host after sibling connect is cancelled");

    assert!(
        !transport.is_connected("h.example", 22),
        "host connection must be closed when cancelled connect exits"
    );
    assert_eq!(transport.close_count("h.example", 22), 1);
    assert_eq!(transport.active_ports("h.example", 22), Vec::<u16>::new());
    assert!(tool.open_session_endpoints().is_empty());
}

#[tokio::test]
async fn cancelled_sibling_mid_drain_stop_forward_requeues_cleanup_for_waiting_disconnect() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (tool, transport, caps) = coordinated_tool(tmp.path(), &[("h.example", 0x6d)]);

    tool.execute(
        make_invocation_with_caps(
            800,
            serde_json::json!({
                "op": "connect",
                "host": "h.example",
                "name": "one",
                "forward": ["D:1081", "D:1082"]
            }),
            caps.clone(),
        ),
        make_ctx(800),
    )
    .await
    .expect("connect one");

    // Hold the host lock with a sibling connect that fails `open_connection` and then enters
    // `drain_pending_cleanup_best_effort`, where we pause and abort it mid-`stop_forward`.
    let open_arrived = Arc::new(tokio::sync::Notify::new());
    let open_release = Arc::new(tokio::sync::Notify::new());
    let drain_arrived = Arc::new(tokio::sync::Notify::new());
    let drain_release = Arc::new(tokio::sync::Notify::new());
    {
        let mut hooks = transport.hooks.lock().expect("hooks lock");
        hooks.pause_open_host = Some((
            "h.example".to_owned(),
            Arc::clone(&open_arrived),
            Arc::clone(&open_release),
        ));
        hooks.fail_open_host = Some("h.example".to_owned());
        hooks.pause_before_stop_forward_port =
            Some((1081, Arc::clone(&drain_arrived), Arc::clone(&drain_release)));
    }

    let tool_two = tool.clone();
    let caps_two = caps.clone();
    let connect_two = tokio::spawn(async move {
        tool_two
            .execute(
                make_invocation_with_caps(
                    801,
                    serde_json::json!({
                        "op": "connect",
                        "host": "h.example",
                        "name": "two"
                    }),
                    caps_two,
                ),
                make_ctx(801),
            )
            .await
    });

    open_arrived.notified().await;

    let tool_disc = tool.clone();
    let caps_disc = caps.clone();
    let disconnect_one = tokio::spawn(async move {
        tool_disc
            .execute(
                make_invocation_with_caps(
                    802,
                    serde_json::json!({ "op": "disconnect", "name": "one" }),
                    caps_disc,
                ),
                make_ctx(802),
            )
            .await
    });
    wait_for_condition(
        || !tool.open_session_endpoints().contains_key("one"),
        "one removed and queued pending cleanup while sibling connect holds host lock",
    )
    .await;

    // Let sibling connect fail open_connection and start draining one's pending cleanup.
    open_release.notify_one();
    drain_arrived.notified().await;

    // Cancel the sibling while it is mid-drain on stop_forward(1081).
    connect_two.abort();
    assert!(
        connect_two
            .await
            .expect_err("aborted sibling connect must return JoinError")
            .is_cancelled()
    );

    // Waiting non-cancelled disconnect must inherit the re-queued forwards and close the host.
    disconnect_one
        .await
        .expect("join disconnect one")
        .expect("disconnect one must complete teardown after cancelled sibling mid-drain");

    assert!(
        !transport.is_connected("h.example", 22),
        "host connection must be closed when waiting disconnect finishes re-queued drain"
    );
    assert_eq!(transport.close_count("h.example", 22), 1);
    assert_eq!(transport.active_ports("h.example", 22), Vec::<u16>::new());
    assert!(tool.open_session_endpoints().is_empty());
}

#[tokio::test]
async fn cancelled_drain_mid_close_requeues_host_close_for_next_lock_holder() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (tool, transport, caps) = coordinated_tool(tmp.path(), &[("h.example", 0x6e)]);

    // Part 1: sibling connect is cancelled while awaiting close_connection inside
    // `drain_pending_cleanup_best_effort`, and the waiting non-cancelled disconnect closes it.
    tool.execute(
        make_invocation_with_caps(
            810,
            serde_json::json!({
                "op": "connect",
                "host": "h.example",
                "name": "one",
                "forward": "D:1081"
            }),
            caps.clone(),
        ),
        make_ctx(810),
    )
    .await
    .expect("connect one");

    let open_arrived = Arc::new(tokio::sync::Notify::new());
    let open_release = Arc::new(tokio::sync::Notify::new());
    let close_arrived = Arc::new(tokio::sync::Notify::new());
    let close_release = Arc::new(tokio::sync::Notify::new());
    {
        let mut hooks = transport.hooks.lock().expect("hooks lock");
        hooks.pause_open_host = Some((
            "h.example".to_owned(),
            Arc::clone(&open_arrived),
            Arc::clone(&open_release),
        ));
        hooks.fail_open_host = Some("h.example".to_owned());
        hooks.pause_before_close_host = Some((
            "h.example".to_owned(),
            Arc::clone(&close_arrived),
            Arc::clone(&close_release),
        ));
    }

    let tool_two = tool.clone();
    let caps_two = caps.clone();
    let connect_two = tokio::spawn(async move {
        tool_two
            .execute(
                make_invocation_with_caps(
                    811,
                    serde_json::json!({
                        "op": "connect",
                        "host": "h.example",
                        "name": "two"
                    }),
                    caps_two,
                ),
                make_ctx(811),
            )
            .await
    });
    open_arrived.notified().await;

    let tool_disc = tool.clone();
    let caps_disc = caps.clone();
    let disconnect_one = tokio::spawn(async move {
        tool_disc
            .execute(
                make_invocation_with_caps(
                    812,
                    serde_json::json!({ "op": "disconnect", "name": "one" }),
                    caps_disc,
                ),
                make_ctx(812),
            )
            .await
    });
    wait_for_condition(
        || !tool.open_session_endpoints().contains_key("one"),
        "one removed before sibling enters close_connection",
    )
    .await;

    open_release.notify_one();
    close_arrived.notified().await;

    connect_two.abort();
    assert!(
        connect_two
            .await
            .expect_err("aborted sibling connect must return JoinError")
            .is_cancelled()
    );

    disconnect_one
        .await
        .expect("join disconnect one")
        .expect("waiting disconnect must close host after sibling was cancelled mid-close");

    assert!(!transport.is_connected("h.example", 22));
    assert_eq!(transport.close_count("h.example", 22), 1);
    assert_eq!(transport.active_ports("h.example", 22), Vec::<u16>::new());

    // Part 2: disconnect itself is cancelled mid-drain; a subsequent host-lock holder must finish
    // stopping its forwards and closing the connection.
    {
        let mut hooks = transport.hooks.lock().expect("hooks lock");
        hooks.pause_open_host = None;
        hooks.fail_open_host = None;
    }
    tool.execute(
        make_invocation_with_caps(
            813,
            serde_json::json!({
                "op": "connect",
                "host": "h.example",
                "name": "three",
                "forward": "D:1083"
            }),
            caps.clone(),
        ),
        make_ctx(813),
    )
    .await
    .expect("connect three");

    let disc_arrived = Arc::new(tokio::sync::Notify::new());
    let disc_release = Arc::new(tokio::sync::Notify::new());
    transport
        .hooks
        .lock()
        .expect("hooks lock")
        .pause_before_stop_forward_port =
        Some((1083, Arc::clone(&disc_arrived), Arc::clone(&disc_release)));

    let tool_disc_three = tool.clone();
    let caps_disc_three = caps.clone();
    let disconnect_three = tokio::spawn(async move {
        tool_disc_three
            .execute(
                make_invocation_with_caps(
                    814,
                    serde_json::json!({ "op": "disconnect", "name": "three" }),
                    caps_disc_three,
                ),
                make_ctx(814),
            )
            .await
    });
    disc_arrived.notified().await;

    disconnect_three.abort();
    assert!(
        disconnect_three
            .await
            .expect_err("aborted disconnect must return JoinError")
            .is_cancelled()
    );
    assert!(transport.is_connected("h.example", 22));
    assert_eq!(transport.active_ports("h.example", 22), [1083]);

    // Trigger next host-lock holder via a connect that fails open_connection after pre-op drain.
    transport.hooks.lock().expect("hooks lock").fail_open_host = Some("h.example".to_owned());
    tool.execute(
        make_invocation_with_caps(
            815,
            serde_json::json!({
                "op": "connect",
                "host": "h.example",
                "name": "four"
            }),
            caps,
        ),
        make_ctx(815),
    )
    .await
    .expect_err("simulated open_connection failure must fail");

    assert!(
        !transport.is_connected("h.example", 22),
        "next host-lock holder must finish closing host after cancelled disconnect"
    );
    assert_eq!(transport.close_count("h.example", 22), 2);
    assert_eq!(transport.active_ports("h.example", 22), Vec::<u16>::new());
    assert!(tool.open_session_endpoints().is_empty());
}

#[tokio::test]
async fn cancelled_connect_and_forward_during_start_forward_clean_up_orphaned_tunnels_while_sibling_stays_open()
 {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (tool, transport, caps) = coordinated_tool(tmp.path(), &[("h.example", 0x6f)]);

    tool.execute(
        make_invocation_with_caps(
            820,
            serde_json::json!({
                "op": "connect",
                "host": "h.example",
                "name": "one",
                "forward": "D:1081"
            }),
            caps.clone(),
        ),
        make_ctx(820),
    )
    .await
    .expect("connect one");

    // 1. Cancel a sibling `connect` while awaiting `start_forward(1082)` after the transport has
    //    already bound D:1082, while session "one" stays open.
    let arrived_connect = Arc::new(tokio::sync::Notify::new());
    let release_connect = Arc::new(tokio::sync::Notify::new());
    transport
        .hooks
        .lock()
        .expect("hooks lock")
        .pause_after_forward_port = Some((
        1082,
        Arc::clone(&arrived_connect),
        Arc::clone(&release_connect),
    ));

    let tool_two = tool.clone();
    let caps_two = caps.clone();
    let connect_two = tokio::spawn(async move {
        tool_two
            .execute(
                make_invocation_with_caps(
                    821,
                    serde_json::json!({
                        "op": "connect",
                        "host": "h.example",
                        "name": "two",
                        "forward": "D:1082"
                    }),
                    caps_two,
                ),
                make_ctx(821),
            )
            .await
    });

    arrived_connect.notified().await;
    assert_eq!(transport.active_ports("h.example", 22), [1081, 1082]);

    connect_two.abort();
    assert!(
        connect_two
            .await
            .expect_err("aborted connect must return JoinError")
            .is_cancelled()
    );

    // Drain pending cleanup via an unrelated host-lock op while "one" stays open.
    tool.execute(
        make_invocation_with_caps(
            822,
            serde_json::json!({
                "op": "unforward",
                "name": "one",
                "forward": "D:1099"
            }),
            caps.clone(),
        ),
        make_ctx(822),
    )
    .await
    .expect("unforward drain after cancelled connect");

    assert!(transport.is_connected("h.example", 22));
    assert_eq!(transport.close_count("h.example", 22), 0);
    assert_eq!(
        transport.active_ports("h.example", 22),
        [1081],
        "orphaned D:1082 from cancelled connect must be stopped while sibling one remains open"
    );

    // 2. Cancel `forward` on "one" (where `close_if_unused` is false) mid-`start_forward(1084)`.
    let arrived_fwd = Arc::new(tokio::sync::Notify::new());
    let release_fwd = Arc::new(tokio::sync::Notify::new());
    transport
        .hooks
        .lock()
        .expect("hooks lock")
        .pause_after_forward_port =
        Some((1084, Arc::clone(&arrived_fwd), Arc::clone(&release_fwd)));

    let tool_fwd = tool.clone();
    let caps_fwd = caps.clone();
    let forward_one = tokio::spawn(async move {
        tool_fwd
            .execute(
                make_invocation_with_caps(
                    823,
                    serde_json::json!({
                        "op": "forward",
                        "name": "one",
                        "forward": "D:1084"
                    }),
                    caps_fwd,
                ),
                make_ctx(823),
            )
            .await
    });

    arrived_fwd.notified().await;
    assert_eq!(transport.active_ports("h.example", 22), [1081, 1084]);

    forward_one.abort();
    assert!(
        forward_one
            .await
            .expect_err("aborted forward must return JoinError")
            .is_cancelled()
    );

    tool.execute(
        make_invocation_with_caps(
            824,
            serde_json::json!({
                "op": "unforward",
                "name": "one",
                "forward": "D:1099"
            }),
            caps.clone(),
        ),
        make_ctx(824),
    )
    .await
    .expect("unforward drain after cancelled forward");

    assert!(transport.is_connected("h.example", 22));
    assert_eq!(transport.close_count("h.example", 22), 0);
    assert_eq!(
        transport.active_ports("h.example", 22),
        [1081],
        "orphaned D:1084 from cancelled forward must be stopped while session one stays open"
    );

    // 3. Cancelling a sibling connect mid-`start_forward` for a shared forward (D:1081) must NOT
    //    stop D:1081 because session "one" still owns it.
    let arrived_shared = Arc::new(tokio::sync::Notify::new());
    let release_shared = Arc::new(tokio::sync::Notify::new());
    transport
        .hooks
        .lock()
        .expect("hooks lock")
        .pause_after_forward_port = Some((
        1081,
        Arc::clone(&arrived_shared),
        Arc::clone(&release_shared),
    ));

    let tool_three = tool.clone();
    let caps_three = caps.clone();
    let connect_three = tokio::spawn(async move {
        tool_three
            .execute(
                make_invocation_with_caps(
                    825,
                    serde_json::json!({
                        "op": "connect",
                        "host": "h.example",
                        "name": "three",
                        "forward": "D:1081"
                    }),
                    caps_three,
                ),
                make_ctx(825),
            )
            .await
    });

    arrived_shared.notified().await;
    connect_three.abort();
    assert!(
        connect_three
            .await
            .expect_err("aborted shared-forward connect must return JoinError")
            .is_cancelled()
    );

    tool.execute(
        make_invocation_with_caps(
            826,
            serde_json::json!({
                "op": "unforward",
                "name": "one",
                "forward": "D:1099"
            }),
            caps.clone(),
        ),
        make_ctx(826),
    )
    .await
    .expect("unforward drain after cancelled shared-forward connect");

    assert!(transport.is_connected("h.example", 22));
    assert_eq!(transport.close_count("h.example", 22), 0);
    assert_eq!(
        transport.active_ports("h.example", 22),
        [1081],
        "in-use forward D:1081 owned by sibling one must survive cancelled connect cleanup"
    );

    let listed = tool
        .execute(
            make_invocation_with_caps(827, serde_json::json!({ "op": "list" }), caps),
            make_ctx(827),
        )
        .await
        .expect("list");
    assert_eq!(
        listed.details_json["sessions"].as_array().map(Vec::len),
        Some(1)
    );
    assert_eq!(listed.details_json["sessions"][0]["name"], "one");
    let listed_ports: Vec<u64> = listed.details_json["sessions"][0]["forwards"]
        .as_array()
        .expect("forwards array")
        .iter()
        .map(|fwd| fwd["listenPort"].as_u64().expect("listenPort"))
        .collect();
    assert_eq!(listed_ports, [1081]);
}

#[tokio::test]
async fn failed_connect_rollback_close_error_requeues_host_close_for_next_lock_holder() {
    // Part 1: `start_forwards_locked` failure + transient `close_connection` failure.
    let tmp_first = tempfile::tempdir().expect("tempdir");
    let (tool_first, transport_first, caps_first) =
        coordinated_tool(tmp_first.path(), &[("h.example", 0x70)]);
    {
        let mut hooks = transport_first.hooks.lock().expect("hooks lock");
        hooks.fail_start_forward_port = Some(9999);
        hooks.fail_close_host = Some("h.example".to_owned());
    }

    tool_first
        .execute(
            make_invocation_with_caps(
                830,
                serde_json::json!({
                    "op": "connect",
                    "host": "h.example",
                    "name": "one",
                    "forward": ["D:1081", "D:9999"]
                }),
                caps_first.clone(),
            ),
            make_ctx(830),
        )
        .await
        .expect_err("port 9999 failure must fail connect");

    assert!(tool_first.open_session_endpoints().is_empty());
    assert_eq!(
        transport_first.active_ports("h.example", 22),
        Vec::<u16>::new(),
        "started D:1081 must be stopped even when close_connection fails"
    );
    assert!(transport_first.is_connected("h.example", 22));
    assert_eq!(transport_first.close_count("h.example", 22), 0);
    assert_eq!(transport_first.close_attempt_count("h.example", 22), 1);

    // Clear close failure and force next connect's open_connection to fail so only pre-op drain
    // can close the leaked connection.
    {
        let mut hooks = transport_first.hooks.lock().expect("hooks lock");
        hooks.fail_close_host = None;
        hooks.fail_start_forward_port = None;
        hooks.fail_open_host = Some("h.example".to_owned());
    }
    tool_first
        .execute(
            make_invocation_with_caps(
                831,
                serde_json::json!({
                    "op": "connect",
                    "host": "h.example",
                    "name": "retry"
                }),
                caps_first,
            ),
            make_ctx(831),
        )
        .await
        .expect_err("simulated open_connection failure must fail");

    assert!(
        !transport_first.is_connected("h.example", 22),
        "subsequent host-lock holder must retry and close connection leaked by rollback close error"
    );
    assert_eq!(transport_first.close_count("h.example", 22), 1);
    assert_eq!(transport_first.close_attempt_count("h.example", 22), 2);
    assert!(tool_first.open_session_endpoints().is_empty());

    // Part 2: `commit_result` session-name conflict error + transient `close_connection` failure.
    let tmp_second = tempfile::tempdir().expect("tempdir");
    let (tool_second, transport_second, caps_second) = coordinated_tool(
        tmp_second.path(),
        &[("a.example", 0x71), ("b.example", 0x72)],
    );

    let arrived_second = Arc::new(tokio::sync::Notify::new());
    let release_second = Arc::new(tokio::sync::Notify::new());
    {
        let mut hooks = transport_second.hooks.lock().expect("hooks lock");
        hooks.open_barrier = Some(Arc::new(tokio::sync::Barrier::new(2)));
        hooks.pause_open_host = Some((
            "b.example".to_owned(),
            Arc::clone(&arrived_second),
            Arc::clone(&release_second),
        ));
        hooks.fail_close_host = Some("b.example".to_owned());
    }

    let tool_alpha = tool_second.clone();
    let caps_alpha = caps_second.clone();
    let connect_alpha = tokio::spawn(async move {
        let outcome = tool_alpha
            .execute(
                make_invocation_with_caps(
                    832,
                    serde_json::json!({
                        "op": "connect",
                        "host": "a.example",
                        "name": "shared"
                    }),
                    caps_alpha,
                ),
                make_ctx(832),
            )
            .await;
        arrived_second.notified().await;
        release_second.notify_one();
        outcome
    });

    let tool_beta = tool_second.clone();
    let caps_beta = caps_second.clone();
    let connect_beta = tokio::spawn(async move {
        tool_beta
            .execute(
                make_invocation_with_caps(
                    833,
                    serde_json::json!({
                        "op": "connect",
                        "host": "b.example",
                        "name": "shared",
                        "forward": "D:1082"
                    }),
                    caps_beta,
                ),
                make_ctx(833),
            )
            .await
    });

    connect_alpha
        .await
        .expect("join connect alpha")
        .expect("first connect to a.example must succeed");
    let conflict_err = connect_beta
        .await
        .expect("join connect beta")
        .expect_err("conflicting connect to b.example must fail");
    assert!(
        matches!(&conflict_err, SdkError::InvalidArgument(msg) if msg.contains("a.example")),
        "expected InvalidArgument naming a.example, got {conflict_err:?}"
    );

    assert_eq!(
        transport_second.active_ports("b.example", 22),
        Vec::<u16>::new()
    );
    assert!(transport_second.is_connected("b.example", 22));
    assert_eq!(transport_second.close_count("b.example", 22), 0);
    assert_eq!(transport_second.close_attempt_count("b.example", 22), 1);

    // Clear close failure and trigger next host-lock holder on b.example.
    {
        let mut hooks = transport_second.hooks.lock().expect("hooks lock");
        hooks.open_barrier = None;
        hooks.pause_open_host = None;
        hooks.fail_close_host = None;
        hooks.fail_open_host = Some("b.example".to_owned());
    }
    tool_second
        .execute(
            make_invocation_with_caps(
                834,
                serde_json::json!({
                    "op": "connect",
                    "host": "b.example",
                    "name": "other"
                }),
                caps_second,
            ),
            make_ctx(834),
        )
        .await
        .expect_err("simulated open_connection failure on b.example must fail");

    assert!(
        !transport_second.is_connected("b.example", 22),
        "subsequent host-lock holder must close b.example after commit-conflict close error"
    );
    assert_eq!(transport_second.close_count("b.example", 22), 1);
    assert_eq!(transport_second.close_attempt_count("b.example", 22), 2);
    assert!(transport_second.is_connected("a.example", 22));
    assert_eq!(
        tool_second
            .open_session_endpoints()
            .keys()
            .cloned()
            .collect::<Vec<_>>(),
        ["shared"]
    );
}
