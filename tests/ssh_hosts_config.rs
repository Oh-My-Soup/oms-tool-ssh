//! End-to-end integration tests proving `SshTool` consumes validated `ssh.json` entries and
//! enforces identity handles, per-host `known_hosts_path`, `strict_host_key_mode`,
//! `host_key_fingerprint`, and `compat` policy fields fail-closed.

#![forbid(unsafe_code)]

use std::{fs, path::PathBuf, sync::Arc};

use oms_contracts::{
    BranchId, CapabilitySpec, LogicalCallId, NetworkProtocol, RedirectPolicy, SecretHandleId,
    SessionId, ToolInvocation, ToolOutput, TurnId,
};
use oms_platform_user::private;
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, ProgressReporter, SdkError, Tool, ToolExecutionContext,
};
use oms_tool_ssh::{
    ConfinedOpenSshTransport, KnownHostsStore, MockSshTransport, OpenSshCommandBuilder,
    OpenSshExecutionMode, PresentedHostKey, SSH_TOOL_ID, SshConfigFile, SshHostConfigWriter,
    SshHostEntry, SshHostInfo, SshTool, SshToolConfig, StrictHostKeyMode,
    derive_opaque_identity_handle,
};
use serde_json::{Value, json};
use tempfile::TempDir;

fn private_root(temp: &TempDir, name: &str) -> PathBuf {
    let dir = temp.path().join(name);
    private::create_dir_all(&dir).unwrap();
    dir
}

fn tcp_cap(host: &str, port: u16) -> CapabilitySpec {
    CapabilitySpec::NetworkConnect {
        origin: format!("tcp://{host}:{port}"),
        protocol: NetworkProtocol::Tcp,
        redirect_policy: RedirectPolicy::DenyAll,
    }
}

fn secret_cap(handle: SecretHandleId, host: &str, port: u16) -> CapabilitySpec {
    CapabilitySpec::SecretUse {
        secret_handle: handle,
        destination_origin: format!("tcp://{host}:{port}"),
        operation: "ssh-login".to_owned(),
    }
}

async fn execute_tool(
    tool: &SshTool,
    args: Value,
    granted_capabilities: Vec<CapabilitySpec>,
) -> Result<ToolOutput, SdkError> {
    tool.execute(
        ToolInvocation {
            logical_call_id: LogicalCallId::new(1),
            tool_id: SSH_TOOL_ID.to_owned(),
            arguments_json: args,
            session_id: SessionId::initial(),
            branch_id: BranchId::initial(),
            turn_id: TurnId::initial(),
            binding: None,
            granted_capabilities,
        },
        ToolExecutionContext {
            host_caps: Arc::new(DenyAllHostCapProxy::new("unused in ssh test")),
            progress: ProgressReporter::noop(LogicalCallId::new(1)),
            cancel: CancelSignal::never(),
            earlier_settled: oms_sdk::EarlierSettled::default(),
        },
    )
    .await
}

#[tokio::test]
async fn ssh_tool_enforces_identity_known_hosts_fingerprint_strict_mode_and_compat_from_ssh_json() {
    let temp = TempDir::new().unwrap();
    let cfg_dir = private_root(&temp, "ssh-cfg");
    let writer = SshHostConfigWriter::in_dir(&cfg_dir).unwrap();

    let key_prod = PresentedHostKey::ed25519_from_raw_32([0x51; 32]);
    let key_rotated = PresentedHostKey::ed25519_from_raw_32([0x52; 32]);
    let custom_kh_path = cfg_dir.join("prod_known_hosts");
    fs::write(
        &custom_kh_path,
        format!(
            "{}\n",
            key_prod.to_known_hosts_line("prod.example.com", 2222)
        ),
    )
    .unwrap();

    // Persist a host with every security/policy field populated (including single-padded SHA256
    // fingerprint and compat = false).
    let padded_fp = format!("{}=", key_prod.sha256_fingerprint);
    let entry = SshHostEntry::new("prod-win", "prod.example.com")
        .with_user("deploy")
        .with_port(2222)
        .with_identity_file("~/.ssh/id_prod_ed25519")
        .with_known_hosts_path(custom_kh_path.to_str().unwrap())
        .with_strict_host_key_mode(StrictHostKeyMode::PinnedFingerprint)
        .with_host_key_fingerprint(padded_fp)
        .with_compat(false);
    writer.add(entry).unwrap();

    let mock = MockSshTransport::new();
    mock.register_host(
        "prod.example.com",
        2222,
        key_prod.clone(),
        SshHostInfo::windows_compat_bash(),
    );

    // Tool's default known_hosts store is EMPTY: verification must rely on ssh.json's
    // `known_hosts_path` + `host_key_fingerprint`.
    let tool = SshTool::new(
        SshToolConfig::new(temp.path())
            .with_ssh_hosts_config_writer(writer.clone())
            .with_transport(Arc::new(mock.clone()))
            .with_enforce_secret_use_capabilities(true),
    );

    // 1. `invocation_capabilities` requests BOTH NetworkConnect and SecretUse for the derived
    //    opaque identity handle (never raw path).
    let connect_args = json!({ "op": "connect", "host": "prod-win", "name": "prod-win" });
    let caps = tool.invocation_capabilities(&connect_args).unwrap();
    let expected_handle = derive_opaque_identity_handle("~/.ssh/id_prod_ed25519").unwrap();
    assert!(caps.contains(&tcp_cap("prod.example.com", 2222)));
    assert!(caps.contains(&secret_cap(
        expected_handle.clone(),
        "prod.example.com",
        2222
    )));

    // 2. Connecting without SecretUse capability fails closed.
    let missing_secret_cap = execute_tool(
        &tool,
        connect_args.clone(),
        vec![tcp_cap("prod.example.com", 2222)],
    )
    .await
    .unwrap_err();
    assert!(matches!(missing_secret_cap, SdkError::CapabilityDenied(_)));

    // 3. Connecting with required capabilities succeeds, binds key auth, verifies pinned
    //    fingerprint, and applies `compat: false` from ssh.json to the Windows host!
    let connected = execute_tool(&tool, connect_args.clone(), caps.clone())
        .await
        .unwrap();
    let session = &connected.details_json["sessions"][0];
    assert_eq!(session["address"], "deploy@prod.example.com:2222");
    assert_eq!(session["auth"], "key");
    assert_eq!(session["hostKeyFingerprint"], key_prod.sha256_fingerprint);
    assert_eq!(session["hostInfo"]["compatEnabled"], false);

    // `exec` and `forward` on the open session also re-enforce the ssh.json host-key policy.
    let exec_out = execute_tool(
        &tool,
        json!({ "op": "exec", "name": "prod-win", "command": "whoami" }),
        caps.clone(),
    )
    .await
    .unwrap();
    assert_eq!(
        exec_out.details_json["host_key_fingerprint"],
        key_prod.sha256_fingerprint
    );
    mock.rotate_host_key("prod.example.com", 2222, key_rotated.clone());
    let mid_session_exec_err = execute_tool(
        &tool,
        json!({ "op": "exec", "name": "prod-win", "command": "whoami" }),
        caps.clone(),
    )
    .await
    .unwrap_err();
    assert!(
        mid_session_exec_err.to_string().contains("HostKeyMismatch"),
        "mid-session exec must enforce pinned fingerprint, got {mid_session_exec_err}"
    );
    let mid_session_fwd_err = execute_tool(
        &tool,
        json!({ "op": "forward", "name": "prod-win", "forward": "D:1089" }),
        caps.clone(),
    )
    .await
    .unwrap_err();
    assert!(
        mid_session_fwd_err.to_string().contains("HostKeyMismatch"),
        "mid-session forward must enforce pinned fingerprint, got {mid_session_fwd_err}"
    );
    mock.rotate_host_key("prod.example.com", 2222, key_prod.clone());

    // Explicit per-call `compat: true` overrides ssh.json's `compat: false`.
    execute_tool(
        &tool,
        json!({ "op": "disconnect", "name": "prod-win" }),
        vec![],
    )
    .await
    .unwrap();
    let override_out = execute_tool(
        &tool,
        json!({ "op": "connect", "host": "prod-win", "name": "prod-win", "compat": true }),
        caps.clone(),
    )
    .await
    .unwrap();
    assert_eq!(
        override_out.details_json["sessions"][0]["hostInfo"]["compatEnabled"],
        true
    );
    execute_tool(
        &tool,
        json!({ "op": "disconnect", "name": "prod-win" }),
        vec![],
    )
    .await
    .unwrap();

    // 4. `list` exposes the configured ssh.json host with key auth and canonical fingerprint.
    let listed = execute_tool(&tool, json!({ "op": "list" }), vec![])
        .await
        .unwrap();
    let listed_sessions = listed.details_json["sessions"].as_array().unwrap();
    assert_eq!(listed_sessions.len(), 1);
    assert_eq!(listed_sessions[0]["name"], "prod-win");
    assert_eq!(listed_sessions[0]["auth"], "key");
    assert_eq!(
        listed_sessions[0]["hostKeyFingerprint"],
        key_prod.sha256_fingerprint
    );

    // 5. Rotating the server's host key fails closed with HostKeyMismatch EVEN IF the rotated key
    //    is added to `prod_known_hosts` (pinned fingerprint enforces exact key match!).
    fs::write(
        &custom_kh_path,
        format!(
            "{}\n{}\n",
            key_prod.to_known_hosts_line("prod.example.com", 2222),
            key_rotated.to_known_hosts_line("prod.example.com", 2222),
        ),
    )
    .unwrap();
    mock.rotate_host_key("prod.example.com", 2222, key_rotated);
    let mismatch_err = execute_tool(&tool, connect_args.clone(), caps.clone())
        .await
        .unwrap_err();
    assert!(
        mismatch_err.to_string().contains("HostKeyMismatch"),
        "expected HostKeyMismatch, got {mismatch_err}"
    );

    // 6. `@revoked` entry in `prod_known_hosts` fails closed even when the presented key matches
    //    `host_key_fingerprint`!
    mock.rotate_host_key("prod.example.com", 2222, key_prod.clone());
    fs::write(
        &custom_kh_path,
        format!(
            "@revoked {}\n",
            key_prod.to_known_hosts_line("prod.example.com", 2222)
        ),
    )
    .unwrap();
    let revoked_err = execute_tool(&tool, connect_args.clone(), caps.clone())
        .await
        .unwrap_err();
    assert!(
        revoked_err.to_string().contains("RevokedHostKey"),
        "expected RevokedHostKey, got {revoked_err}"
    );

    // 7. Corrupting ssh.json causes both `connect` and `list` to fail closed.
    private::replace_file(&writer.config_path(), b"{}").unwrap();
    assert!(execute_tool(&tool, connect_args, caps).await.is_err());
    assert!(
        execute_tool(&tool, json!({ "op": "list" }), vec![])
            .await
            .is_err()
    );
}

#[tokio::test]
async fn ssh_json_strict_mode_custom_known_hosts_missing_broker_and_proxy_jump_skip_fail_closed() {
    let temp = TempDir::new().unwrap();
    let cfg_dir = private_root(&temp, "ssh-cfg");
    let writer = SshHostConfigWriter::in_dir(&cfg_dir).unwrap();

    let key_api = PresentedHostKey::ed25519_from_raw_32([0x61; 32]);
    let custom_kh = cfg_dir.join("api_known_hosts");
    fs::write(
        &custom_kh,
        format!("{}\n", key_api.to_known_hosts_line("api.example.com", 22)),
    )
    .unwrap();

    writer
        .add(
            SshHostEntry::new("api", "api.example.com")
                .with_user("ops")
                .with_known_hosts_path(custom_kh.to_str().unwrap())
                .with_strict_host_key_mode(StrictHostKeyMode::Strict),
        )
        .unwrap();

    let mock = MockSshTransport::new();
    mock.register_host(
        "api.example.com",
        22,
        key_api.clone(),
        SshHostInfo::linux_bash(),
    );

    // `with_ssh_hosts_config_file` loads & wires ssh.json live.
    let tool = SshTool::new(
        SshToolConfig::new(temp.path())
            .with_ssh_hosts_config_file(writer.config_path())
            .unwrap()
            .with_transport(Arc::new(mock.clone())),
    );
    let args = json!({ "op": "connect", "host": "api", "name": "api" });
    let caps = tool.invocation_capabilities(&args).unwrap();
    execute_tool(&tool, args.clone(), caps.clone())
        .await
        .unwrap();
    execute_tool(&tool, json!({ "op": "disconnect", "name": "api" }), vec![])
        .await
        .unwrap();

    // Missing configured `known_hosts_path` fails closed.
    fs::remove_file(&custom_kh).unwrap();
    assert!(
        execute_tool(&tool, args.clone(), caps.clone())
            .await
            .is_err()
    );

    // Symlinked `known_hosts_path` fails closed on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let real_kh = cfg_dir.join("real_known_hosts");
        fs::write(
            &real_kh,
            format!("{}\n", key_api.to_known_hosts_line("api.example.com", 22)),
        )
        .unwrap();
        symlink(&real_kh, &custom_kh).unwrap();
        let sym_err = execute_tool(&tool, args.clone(), caps.clone())
            .await
            .unwrap_err();
        assert!(
            matches!(sym_err, SdkError::CapabilityDenied(_)),
            "symlinked known_hosts_path must be denied, got {sym_err:?}"
        );
        fs::remove_file(&custom_kh).unwrap();
    }

    // Restoring `custom_kh` and configuring an `identity_file` on a brokerless OpenSSH transport
    // must fail closed rather than silently downgrading to Agent auth.
    fs::write(
        &custom_kh,
        format!("{}\n", key_api.to_known_hosts_line("api.example.com", 22)),
    )
    .unwrap();
    writer
        .add(
            SshHostEntry::new("brokered", "brokered.example.com")
                .with_identity_file("~/.ssh/id_brokered")
                .with_strict_host_key_mode(StrictHostKeyMode::PinnedFingerprint)
                .with_host_key_fingerprint(key_api.sha256_fingerprint.clone()),
        )
        .unwrap();
    let brokerless_transport = Arc::new(ConfinedOpenSshTransport::new(
        OpenSshCommandBuilder::new(temp.path().join("ssh"), &custom_kh),
        temp.path(),
        OpenSshExecutionMode::CleanEnvProcess,
    ));
    brokerless_transport.register_scanned_host_key("brokered.example.com", 22, key_api.clone());
    let brokerless_tool = SshTool::new(
        SshToolConfig::new(temp.path())
            .with_ssh_hosts_config_writer(writer.clone())
            .with_transport(brokerless_transport),
    );
    let broker_args = json!({ "op": "connect", "host": "brokered", "name": "brokered" });
    let broker_caps = brokerless_tool
        .invocation_capabilities(&broker_args)
        .unwrap();
    let broker_err = execute_tool(&brokerless_tool, broker_args, broker_caps)
        .await
        .unwrap_err();
    assert!(
        broker_err.to_string().contains("SshCredentialBroker"),
        "identity_file without credential broker must fail closed, got {broker_err}"
    );

    // When a transport skips pre-connect host-key fetch (returning `None` behind a ProxyJump), an
    // ssh.json entry with a pinned fingerprint or custom `known_hosts_path` MUST fail closed!
    let ssh_cfg = SshConfigFile::parse(
        "Host jump-pinned\n  ProxyJump bastion.example.com\n",
        oms_tool_ssh::ConfigTrustLevel::TrustedUser,
    )
    .unwrap();
    writer
        .add(
            SshHostEntry::new("jump-pinned", "inner.example.com")
                .with_strict_host_key_mode(StrictHostKeyMode::PinnedFingerprint)
                .with_host_key_fingerprint(key_api.sha256_fingerprint.clone()),
        )
        .unwrap();
    let jump_transport = Arc::new(ConfinedOpenSshTransport::new(
        OpenSshCommandBuilder::new(temp.path().join("ssh"), &custom_kh),
        temp.path(),
        OpenSshExecutionMode::CleanEnvProcess,
    ));
    let mut default_kh = KnownHostsStore::new();
    default_kh.pin_host_key("inner.example.com", 22, &key_api);
    let jump_tool = SshTool::new(
        SshToolConfig::new(temp.path())
            .with_known_hosts(default_kh)
            .with_ssh_config(ssh_cfg)
            .with_ssh_hosts_config_writer(writer)
            .with_transport(jump_transport),
    );
    let jump_args = json!({ "op": "connect", "host": "jump-pinned", "name": "jump-pinned" });
    let jump_caps = jump_tool.invocation_capabilities(&jump_args).unwrap();
    let jump_err = execute_tool(&jump_tool, jump_args, jump_caps)
        .await
        .unwrap_err();
    assert!(
        matches!(jump_err, SdkError::CapabilityDenied(_)),
        "pinned fingerprint must fail closed when transport skips host-key fetch, got {jump_err:?}"
    );
}
