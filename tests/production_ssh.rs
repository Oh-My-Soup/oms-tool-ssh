//! Behavior-named integration and security tests covering production OpenSSH port forwarding,
//! brokered credential handles, `~/.ssh/config` loading (`ProxyJump` & unsafe directive rejection),
//! `ControlMaster` multiplexing, persistent remote POSIX shell sentinel framing, `TrampPath`, and
//! content-addressed (`SHA-256`) remote file transfers.

#![forbid(unsafe_code)]

use std::{collections::BTreeMap, fs, path::PathBuf, sync::Arc, time::Duration};

use oms_contracts::{
    BranchId, CapabilitySpec, ContentDigest, LogicalCallId, NetworkProtocol, RedirectPolicy,
    SecretHandleId, SessionId, ToolInvocation, TurnId,
};
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, ProgressReporter, SdkError, Tool, ToolExecutionContext,
};
use oms_tool_ssh::{
    ASKPASS_SECRET_FILE_ENV, AuthMethod, BrokeredPassword, BrokeredPrivateKey, ConfigTrustLevel,
    ConfinedOpenSshTransport, ControlCommand, ControlMasterArgMode, ControlMasterConfig,
    ControlMasterManager, EphemeralCredentialGuard, InMemorySshCredentialBroker, KnownHostsStore,
    MAX_PROXY_JUMP_HOPS, MockSshTransport, OpenSshCommandBuilder, OpenSshCommandOptions,
    OpenSshExecutionMode, PersistentRemoteShell, PersistentShellLimits, PersistentShellManager,
    PortForwardPolicy, PosixRemoteShell, PresentedHostKey, RemoteFileKind, SSH_TOOL_ID,
    SshConfigFile, SshCredentialBroker, SshEndpoint, SshError, SshFileTransfer,
    SshFileTransferConfig, SshForwardType, SshHostInfo, SshTool, SshToolConfig, SshTransport,
    TrampPath, TrampPathSyntax, build_framed_shell_packet, parse_port_forward_str,
};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

fn tcp_cap(host: &str, port: u16) -> CapabilitySpec {
    CapabilitySpec::NetworkConnect {
        origin: format!("tcp://{host}:{port}"),
        protocol: NetworkProtocol::Tcp,
        redirect_policy: RedirectPolicy::DenyAll,
    }
}

fn secret_cap(handle: &str, origin: &str) -> CapabilitySpec {
    CapabilitySpec::SecretUse {
        secret_handle: SecretHandleId::new(handle).expect("valid handle"),
        destination_origin: origin.to_owned(),
        operation: "ssh-login".to_owned(),
    }
}

fn make_invocation(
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
// Port-forward argument validation & loopback confinement
// ============================================================================

#[tokio::test]
async fn openssh_command_builder_enables_forwards_and_rejects_non_loopback_by_default() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let kh_path = tmp.path().join("known_hosts");
    let builder = OpenSshCommandBuilder::new("/usr/bin/ssh", &kh_path);
    let endpoint = SshEndpoint {
        host: "prod.example.com".to_owned(),
        username: Some("ops".to_owned()),
        port: 2222,
        explicit_port: true,
    };

    let forwards = vec![
        parse_port_forward_str("L:8080:127.0.0.1:80", SshForwardType::Local).unwrap(),
        parse_port_forward_str("R:9000:localhost:3000", SshForwardType::Local).unwrap(),
        parse_port_forward_str("D:1080", SshForwardType::Local).unwrap(),
    ];
    let options = OpenSshCommandOptions {
        forwards: &forwards,
        exit_on_forward_failure: true,
        no_stdin: true,
        no_remote_command: true,
        ..OpenSshCommandOptions::default()
    };
    let built = builder
        .build_with_options(&endpoint, &AuthMethod::Agent, &options)
        .expect("build with -L/-R/-D");

    assert!(built.args.contains(&"-oClearAllForwardings=no".to_owned()));
    assert!(
        built
            .args
            .contains(&"-oExitOnForwardFailure=yes".to_owned())
    );
    assert!(
        built
            .args
            .contains(&"-oStrictHostKeyChecking=yes".to_owned())
    );
    assert!(built.args.contains(&"-oProxyCommand=none".to_owned()));
    assert!(built.args.contains(&"-N".to_owned()));
    assert!(built.args.contains(&"-L".to_owned()));
    assert!(built.args.contains(&"-R".to_owned()));
    assert!(built.args.contains(&"-D".to_owned()));

    // Direct ConfinedOpenSshTransport::start_forward enforces loopback + non-privileged defaults!
    let transport =
        ConfinedOpenSshTransport::new(builder, tmp.path(), OpenSshExecutionMode::CleanEnvProcess);
    for denied_spec in [
        "0.0.0.0:8080:127.0.0.1:80",
        "[::]:8080:127.0.0.1:80",
        "127.0.0.1:443:127.0.0.1:8443",
        "D:80",
    ] {
        let fwd = parse_port_forward_str(denied_spec, SshForwardType::Local).unwrap();
        let err = transport
            .start_forward(&endpoint, &fwd)
            .await
            .expect_err("non-loopback or privileged forward must be denied");
        assert!(
            matches!(err, SshError::CapabilityDenied(_)),
            "expected CapabilityDenied for `{denied_spec}`, got {err:?}"
        );
    }
    let non_loopback =
        parse_port_forward_str("0.0.0.0:18080:127.0.0.1:80", SshForwardType::Local).unwrap();
    let permissive_transport = ConfinedOpenSshTransport::new(
        OpenSshCommandBuilder::new("/usr/bin/ssh", &kh_path),
        tmp.path(),
        OpenSshExecutionMode::CleanEnvProcess,
    )
    .with_forward_policy(PortForwardPolicy {
        allow_non_loopback_binds: true,
        allow_privileged_ports: false,
    });
    // Still fails closed on privileged port even when non-loopback is granted!
    let priv_fwd =
        parse_port_forward_str("0.0.0.0:80:127.0.0.1:8080", SshForwardType::Local).unwrap();
    assert!(matches!(
        permissive_transport
            .start_forward(&endpoint, &priv_fwd)
            .await,
        Err(SshError::CapabilityDenied(_))
    ));
    assert_eq!(non_loopback.bind_address, "0.0.0.0");
}

// ============================================================================
// Brokered credential handles: redaction, zeroization, and askpass env wiring
// ============================================================================

#[tokio::test]
async fn brokered_credential_handles_redact_all_outputs_and_never_place_secrets_in_argv_or_env() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let kh_path = tmp.path().join("known_hosts");
    let builder = OpenSshCommandBuilder::new("/usr/bin/ssh", &kh_path);
    let endpoint = SshEndpoint {
        host: "vault.example.com".to_owned(),
        username: Some("secops".to_owned()),
        port: 22,
        explicit_port: false,
    };

    let key_handle = SecretHandleId::new("sec_vault_key_handle").unwrap();
    let pw_handle = SecretHandleId::new("sec_vault_pw_handle").unwrap();
    let missing_handle = SecretHandleId::new("sec_missing_token_999").unwrap();
    let raw_secret_pw = "UltraSecret!Password$With'Quotes\\AndSpaces";
    let raw_key_material =
        b"-----BEGIN OPENSSH PRIVATE KEY-----\nSECRETKEYBYTES\n-----END OPENSSH PRIVATE KEY-----\n";

    let broker = InMemorySshCredentialBroker::new();
    broker
        .register_key(key_handle.clone(), raw_key_material.to_vec())
        .expect("register key");
    broker
        .register_password(pw_handle.clone(), raw_secret_pw.to_owned())
        .expect("register password");

    let broker_dbg = format!("{broker:?}");
    assert!(!broker_dbg.contains("sec_vault_key_handle"));
    assert!(!broker_dbg.contains("sec_vault_pw_handle"));
    assert!(!broker_dbg.contains(raw_secret_pw));
    assert!(!broker_dbg.contains("SECRETKEYBYTES"));

    // Missing handle fails closed without echoing the handle identifier!
    let missing_err = broker
        .resolve_password(&missing_handle, &endpoint)
        .await
        .expect_err("unknown handle must fail closed");
    assert!(matches!(missing_err, SshError::CapabilityDenied(_)));
    assert!(!missing_err.to_string().contains("sec_missing_token_999"));

    // Key handle materialization & OpenSSH argv wiring
    let resolved_key: BrokeredPrivateKey = broker
        .resolve_key(&key_handle, &endpoint)
        .await
        .expect("resolve key");
    assert_eq!(
        format!("{resolved_key:?}"),
        "BrokeredPrivateKey([REDACTED])"
    );
    let key_guard =
        EphemeralCredentialGuard::materialize_private_key(&resolved_key).expect("materialize key");
    let key_path = key_guard
        .identity_file_path()
        .expect("key path")
        .to_path_buf();
    let key_built = builder
        .build_with_options(
            &endpoint,
            &AuthMethod::KeyHandle(key_handle.clone()),
            &OpenSshCommandOptions {
                identity_file_from_broker: Some(&key_path),
                remote_command: Some("id"),
                ..OpenSshCommandOptions::default()
            },
        )
        .expect("build key command");
    assert!(key_built.args.contains(&"-oBatchMode=yes".to_owned()));
    assert!(key_built.args.contains(&"-oIdentitiesOnly=yes".to_owned()));
    assert!(key_built.args.contains(&"-i".to_owned()));
    assert!(
        !key_built
            .args
            .iter()
            .any(|arg| arg.contains("SECRETKEYBYTES"))
    );
    assert!(
        !key_built
            .clean_env
            .iter()
            .any(|(name, _)| name == "SSH_AUTH_SOCK")
    );
    drop(key_guard);
    assert!(!key_path.exists(), "ephemeral 0600 key must vanish on drop");

    // Password handle materialization & askpass wiring: password NEVER appears in argv or env!
    let resolved_pw: BrokeredPassword = broker
        .resolve_password(&pw_handle, &endpoint)
        .await
        .expect("resolve pw");
    assert_eq!(format!("{resolved_pw:?}"), "BrokeredPassword([REDACTED])");
    let pw_guard =
        EphemeralCredentialGuard::materialize_password(&resolved_pw).expect("materialize pw");
    let askpass = pw_guard.askpass_config().expect("askpass config");
    assert!(!format!("{askpass:?}").contains(raw_secret_pw));
    let pw_built = builder
        .build_with_options(
            &endpoint,
            &AuthMethod::PasswordHandle(pw_handle.clone()),
            &OpenSshCommandOptions {
                askpass: Some(&askpass),
                remote_command: Some("id"),
                ..OpenSshCommandOptions::default()
            },
        )
        .expect("build password command");
    assert!(pw_built.args.contains(&"-oBatchMode=no".to_owned()));
    assert!(
        pw_built
            .args
            .contains(&"-oNumberOfPasswordPrompts=1".to_owned())
    );
    assert!(
        pw_built
            .args
            .contains(&"-oPubkeyAuthentication=no".to_owned())
    );
    assert!(
        pw_built
            .clean_env
            .iter()
            .any(|(name, val)| name == "SSH_ASKPASS_REQUIRE" && val == "force")
    );
    assert!(
        pw_built
            .clean_env
            .iter()
            .any(|(name, _)| name == ASKPASS_SECRET_FILE_ENV)
    );
    for arg in &pw_built.args {
        assert!(!arg.contains(raw_secret_pw), "password leaked into argv");
    }
    for (name, val) in &pw_built.clean_env {
        assert!(
            !name.contains(raw_secret_pw) && !val.contains(raw_secret_pw),
            "password leaked into environment"
        );
    }
    drop(pw_guard);
    assert!(
        !askpass.secret_file.exists(),
        "ephemeral 0600 password file must vanish on drop"
    );

    // Removing credentials from broker revokes subsequent lookups immediately.
    assert!(broker.remove(&pw_handle));
    assert!(
        broker
            .resolve_password(&pw_handle, &endpoint)
            .await
            .is_err()
    );
    broker.clear();
    assert!(broker.resolve_key(&key_handle, &endpoint).await.is_err());
}

// ============================================================================
// ~/.ssh/config loader, ProxyJump resolution, and fail-closed unsafe directives
// ============================================================================

#[tokio::test]
async fn ssh_config_file_loader_resolves_proxy_jump_and_blocks_unsafe_directives() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ssh_dir = tmp.path().join(".ssh");
    fs::create_dir_all(&ssh_dir).expect("create .ssh");
    let user_cfg_path = ssh_dir.join("config");

    let user_cfg_text = r"
Host bastion
    HostName 10.10.0.1
    User jumpops
    Port 2201

Host app-prod
    HostName 10.20.0.5
    User deploy
    Port 2222
    IdentityFile ~/.ssh/id_ed25519_prod
    ProxyJump bastion,sec@edge.example.com:2202
    ProxyCommand sh -c 'nc %h %p'
    LocalCommand touch /tmp/should_never_run
    PermitLocalCommand yes

Host direct-box
    HostName 10.20.0.9
    ProxyJump none

Host *
    ProxyJump bastion
";
    fs::write(&user_cfg_path, user_cfg_text).expect("write user ssh_config");

    // 1. TrustedUser loader parses Host/HostName/User/Port/IdentityFile/ProxyJump and strips
    //    ProxyCommand/LocalCommand/PermitLocalCommand while recording what was stripped!
    let tool_cfg = SshToolConfig::new(tmp.path())
        .with_default_user_ssh_config(tmp.path())
        .expect("load user ~/.ssh/config");
    let parsed = tool_cfg.ssh_config.as_ref().expect("ssh_config loaded");
    assert_eq!(parsed.stripped_unsafe_directives().len(), 3);

    let app = parsed.resolve("app-prod");
    assert_eq!(app.hostname.as_deref(), Some("10.20.0.5"));
    assert_eq!(app.user.as_deref(), Some("deploy"));
    assert_eq!(app.port, Some(2222));
    assert!(app.identity_key_handle.is_some());
    assert_eq!(app.proxy_jump.len(), 2);
    assert_eq!(app.proxy_jump[0].host, "10.10.0.1");
    assert_eq!(app.proxy_jump[0].username.as_deref(), Some("jumpops"));
    assert_eq!(app.proxy_jump[0].port, 2201);
    assert_eq!(app.proxy_jump[1].host, "edge.example.com");
    assert_eq!(app.proxy_jump[1].username.as_deref(), Some("sec"));
    assert_eq!(app.proxy_jump[1].port, 2202);

    // `ProxyJump none` beats fallback `Host *` ProxyJump!
    let direct = parsed.resolve("direct-box");
    assert_eq!(direct.proxy_jump, Vec::new());

    // OpenSshCommandBuilder formats validated ProxyJump hops cleanly and always disables ProxyCommand.
    let builder = OpenSshCommandBuilder::new("/usr/bin/ssh", tmp.path().join("known_hosts"));
    let built = builder
        .build_with_options(
            &SshEndpoint {
                host: "10.20.0.5".to_owned(),
                username: Some("deploy".to_owned()),
                port: 2222,
                explicit_port: true,
            },
            &AuthMethod::Agent,
            &OpenSshCommandOptions {
                proxy_jump: &app.proxy_jump,
                remote_command: Some("hostname"),
                ..OpenSshCommandOptions::default()
            },
        )
        .expect("build with proxy_jump");
    assert!(
        built
            .args
            .contains(&"-oProxyJump=jumpops@10.10.0.1:2201,sec@edge.example.com:2202".to_owned())
    );
    assert!(built.args.contains(&"-oProxyCommand=none".to_owned()));

    // SshTool::invocation_capabilities MUST request NetworkConnect for the target AND all ProxyJump hops!
    let app_key = PresentedHostKey::ed25519_from_raw_32([0x9A; 32]);
    let mut kh = KnownHostsStore::new();
    kh.pin_host_key("10.20.0.5", 2222, &app_key);
    let mock = MockSshTransport::new();
    mock.register_host("10.20.0.5", 2222, app_key, SshHostInfo::linux_bash());
    let tool = SshTool::new(tool_cfg.with_known_hosts(kh).with_transport(Arc::new(mock)));
    let caps = tool
        .invocation_capabilities(&serde_json::json!({ "op": "connect", "host": "app-prod" }))
        .expect("capabilities");
    let origins: Vec<String> = caps
        .iter()
        .filter_map(|cap| match cap {
            CapabilitySpec::NetworkConnect { origin, .. } => Some(origin.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        origins,
        vec![
            "tcp://10.20.0.5:2222",
            "tcp://10.10.0.1:2201",
            "tcp://edge.example.com:2202"
        ]
    );

    // Connecting WITHOUT the ProxyJump hop grants must fail closed!
    let missing_jump_cap = tool
        .execute(
            make_invocation(
                10,
                serde_json::json!({ "op": "connect", "host": "app-prod", "name": "prod-jump" }),
                vec![tcp_cap("10.20.0.5", 2222)],
            ),
            make_ctx(10),
        )
        .await
        .expect_err("connect without ProxyJump hop NetworkConnect grant must fail closed");
    assert!(matches!(missing_jump_cap, SdkError::CapabilityDenied(_)));

    // Connecting WITH all target + ProxyJump hop grants succeeds!
    tool.execute(
        make_invocation(
            11,
            serde_json::json!({ "op": "connect", "host": "app-prod", "name": "prod-jump" }),
            caps,
        ),
        make_ctx(11),
    )
    .await
    .expect("connect with target and all ProxyJump hop grants must succeed");

    // 2. UntrustedProject loader MUST reject ProxyCommand / LocalCommand / PermitLocalCommand /
    //    KnownHostsCommand / RemoteCommand / Include fail-closed!
    for dangerous in [
        "Host evil\n  HostName 10.0.0.1\n  ProxyCommand nc %h %p\n",
        "Host evil\n  HostName 10.0.0.1\n  LocalCommand id\n",
        "Host evil\n  HostName 10.0.0.1\n  PermitLocalCommand yes\n",
        "Host evil\n  HostName 10.0.0.1\n  KnownHostsCommand /bin/true\n",
        "Host evil\n  HostName 10.0.0.1\n  RemoteCommand id\n",
        "Include /etc/ssh/ssh_config\n",
    ] {
        let err = SshConfigFile::parse(dangerous, ConfigTrustLevel::UntrustedProject)
            .expect_err("dangerous directive must fail closed");
        assert!(
            matches!(err, SshError::DangerousConfigDirective(_)),
            "{err:?}"
        );
    }

    // 3. Reject Match exec even in TrustedUser, and reject option-injected or excessive ProxyJump hops!
    assert!(matches!(
        SshConfigFile::parse(
            "Match exec \"id\"\n  User root\n",
            ConfigTrustLevel::TrustedUser
        ),
        Err(SshError::DangerousConfigDirective(_))
    ));
    assert!(
        SshConfigFile::parse(
            "Host bad\n  ProxyJump -oProxyCommand=sh\n",
            ConfigTrustLevel::TrustedUser
        )
        .is_err()
    );
    let too_many_hops = (0..=MAX_PROXY_JUMP_HOPS)
        .map(|idx| format!("hop{idx}.example.com"))
        .collect::<Vec<_>>()
        .join(",");
    assert!(
        SshConfigFile::parse(
            &format!("Host chain\n  ProxyJump {too_many_hops}\n"),
            ConfigTrustLevel::TrustedUser
        )
        .is_err()
    );

    // 4. Missing user ssh_config file is a clean no-op for `with_user_ssh_config_if_present`.
    let no_cfg = SshToolConfig::new(tmp.path())
        .with_user_ssh_config_if_present(tmp.path().join("does-not-exist"))
        .expect("missing optional user config is ok");
    assert!(no_cfg.ssh_config.is_none());
}

// ============================================================================
// ControlMaster CLI argument generation & capacity/teardown lifecycle
// ============================================================================

#[test]
fn control_master_builder_modes_and_capacity_enforcement_behave_deterministically() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let builder = OpenSshCommandBuilder::new("/usr/bin/ssh", tmp.path().join("known_hosts"));
    let endpoint = SshEndpoint {
        host: "mux.example.com".to_owned(),
        username: Some("deploy".to_owned()),
        port: 22,
        explicit_port: false,
    };
    let sock = PathBuf::from("/tmp/oms-cm/m-0123456789abcdef.sock");

    let auto_cmd = builder
        .build_with_options(
            &endpoint,
            &AuthMethod::Agent,
            &OpenSshCommandOptions {
                control_master: ControlMasterArgMode::Auto {
                    socket_path: &sock,
                    persist_secs: 90,
                },
                remote_command: Some("uptime"),
                ..OpenSshCommandOptions::default()
            },
        )
        .expect("build ControlMaster auto");
    assert!(auto_cmd.args.contains(&"-oControlMaster=auto".to_owned()));
    assert!(auto_cmd.args.contains(&"-oControlPersist=90".to_owned()));
    assert!(
        auto_cmd
            .args
            .contains(&"-oControlPath=/tmp/oms-cm/m-0123456789abcdef.sock".to_owned())
    );

    let start_cmd = builder
        .build_with_options(
            &endpoint,
            &AuthMethod::Agent,
            &OpenSshCommandOptions {
                control_master: ControlMasterArgMode::StartMaster {
                    socket_path: &sock,
                    persist_secs: 600,
                },
                ..OpenSshCommandOptions::default()
            },
        )
        .expect("build ControlMaster start");
    assert!(start_cmd.args.contains(&"-M".to_owned()));
    assert!(start_cmd.args.contains(&"-N".to_owned()));
    assert!(start_cmd.args.contains(&"-f".to_owned()));
    assert!(start_cmd.args.contains(&"-oControlMaster=yes".to_owned()));

    let fwd = parse_port_forward_str("L:8088:127.0.0.1:80", SshForwardType::Local).unwrap();
    let fwd_cmd = builder
        .build_with_options(
            &endpoint,
            &AuthMethod::Agent,
            &OpenSshCommandOptions {
                forwards: &[fwd],
                control_master: ControlMasterArgMode::ControlOp {
                    command: ControlCommand::Forward,
                    socket_path: &sock,
                },
                ..OpenSshCommandOptions::default()
            },
        )
        .expect("build ControlMaster -O forward");
    assert!(fwd_cmd.args.contains(&"-O".to_owned()));
    assert!(fwd_cmd.args.contains(&"forward".to_owned()));
    assert!(
        fwd_cmd
            .args
            .contains(&"-oClearAllForwardings=no".to_owned())
    );
    assert!(fwd_cmd.args.contains(&"-L".to_owned()));

    let cm_dir = tmp.path().join("cm");
    let cm_cfg = ControlMasterConfig::new(&cm_dir)
        .with_persist_secs(60)
        .with_max_masters(1);
    let manager = ControlMasterManager::new(cm_cfg).expect("manager");
    if manager.is_enabled() {
        let ep_two = SshEndpoint {
            host: "other.example.com".to_owned(),
            username: None,
            port: 22,
            explicit_port: false,
        };
        let entry = manager
            .register_master(&endpoint, &AuthMethod::Agent)
            .expect("first master");
        fs::write(&entry.socket_path, b"sock").expect("dummy sock");

        let cap_err = manager
            .register_master(&ep_two, &AuthMethod::Agent)
            .expect_err("exceeding max_masters must fail closed");
        assert!(matches!(cap_err, SshError::CapabilityDenied(_)));

        let removed = manager.cleanup_all();
        assert_eq!(removed.len(), 1);
        assert!(!entry.socket_path.exists());
    } else {
        assert!(
            manager
                .register_master(&endpoint, &AuthMethod::Agent)
                .is_err(),
            "disabled ControlMaster must fail closed on register_master"
        );
    }
}

// ============================================================================
// Persistent remote shell sentinel framing & epoch invalidation (cross-platform)
// ============================================================================

#[tokio::test]
async fn persistent_remote_shell_tracks_cwd_env_truncation_and_invalidates_epoch_on_close() {
    let (client_writer, mut server_reader) = tokio::io::duplex(16 * 1024);
    let (mut server_writer, client_reader) = tokio::io::duplex(16 * 1024);

    // Simulated remote POSIX shell responding with exact sentinel frames (split across chunks!).
    let server_task = tokio::spawn(async move {
        let mut lines = BufReader::new(&mut server_reader).lines();
        let mut step = 0u32;
        while let Ok(Some(line)) = lines.next_line().await {
            step = step.saturating_add(1);
            let token = line
                .split("OMS_")
                .nth(1)
                .and_then(|rest| rest.split(":begin").next())
                .expect("packet must contain sentinel token")
                .to_owned();
            let frame = if step == 1 {
                format!(
                    "\x1eOMS_{token}:begin\x1fhello from remote\n\
                     \x1eOMS_{token}:end:0\x1f\
                     \x1eOMS_{token}:cwd\x1f/srv/project\n\
                     \x1eOMS_{token}:env\x1fexport DEPLOY_ENV='staging'\nexport LD_PRELOAD='/bad.so'\n\
                     \x1eOMS_{token}:done\x1f\n"
                )
            } else {
                format!(
                    "\x1eOMS_{token}:begin\x1f0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ\
                     \x1eOMS_{token}:end:7\x1f\
                     \x1eOMS_{token}:cwd\x1f/srv/project/sub\n\
                     \x1eOMS_{token}:env\x1fexport DEPLOY_ENV='prod'\n\
                     \x1eOMS_{token}:done\x1f\n"
                )
            };
            // Write in small 7-byte slices to stress chunk-boundary sentinel reassembly!
            for chunk in frame.as_bytes().chunks(7) {
                server_writer.write_all(chunk).await.expect("write chunk");
                server_writer.flush().await.expect("flush chunk");
            }
        }
    });

    let limits = PersistentShellLimits {
        max_output_bytes: 20,
        ..PersistentShellLimits::default()
    };
    let shell = PersistentRemoteShell::from_streams(
        client_writer,
        client_reader,
        PosixRemoteShell::Sh,
        limits,
    );
    let endpoint = SshEndpoint {
        host: "shell.example.com".to_owned(),
        username: Some("ops".to_owned()),
        port: 22,
        explicit_port: false,
    };

    let manager = PersistentShellManager::new(limits);
    manager
        .register_shell("owner-a", &endpoint, shell)
        .expect("register shell");
    let epoch = manager.epoch("owner-a", &endpoint);

    let first = manager
        .execute_registered(
            "owner-a",
            &endpoint,
            PosixRemoteShell::Sh,
            "cd /srv/project && export DEPLOY_ENV=staging",
            Duration::from_secs(5),
            Some(epoch),
            &mut CancelSignal::never(),
        )
        .await
        .expect("first framed exec");
    assert_eq!(first.exit_code, Some(0));
    assert_eq!(first.stdout, "hello from remote\n");
    assert!(!first.truncated);
    assert!(first.state_captured);
    assert_eq!(first.state.cwd(), Some("/srv/project"));
    assert_eq!(first.state.get_env("DEPLOY_ENV"), Some("staging"));
    assert_eq!(first.state.get_env("LD_PRELOAD"), None);

    let second = manager
        .execute_registered(
            "owner-a",
            &endpoint,
            PosixRemoteShell::Sh,
            "false",
            Duration::from_secs(5),
            Some(epoch),
            &mut CancelSignal::never(),
        )
        .await
        .expect("second framed exec");
    assert_eq!(second.exit_code, Some(7));
    assert!(second.truncated);
    assert_eq!(second.stdout.len(), 20);
    assert_eq!(second.state.cwd(), Some("/srv/project/sub"));
    assert_eq!(second.state.get_env("DEPLOY_ENV"), Some("prod"));
    assert_eq!(second.state.command_count(), 2);

    // Rejects forbidden control characters before writing anything to the remote shell.
    assert!(matches!(
        build_framed_shell_packet("echo \x1b[31m", "0123456789abcdef", true),
        Err(SshError::OptionInjectionBlocked(_))
    ));

    // Closing the owner tears down the shell AND invalidates the captured epoch!
    manager.close_owner("owner-a").await;
    assert_eq!(manager.active_count(), 0);
    let stale_err = manager
        .execute_registered(
            "owner-a",
            &endpoint,
            PosixRemoteShell::Sh,
            "pwd",
            Duration::from_secs(5),
            Some(epoch),
            &mut CancelSignal::never(),
        )
        .await
        .expect_err("stale epoch must be rejected after owner close");
    assert!(matches!(stale_err, SshError::Cancelled(_)));

    server_task.abort();
}

// ============================================================================
// ssh:// & TRAMP CAS file transfer via MockSshTransport (cross-platform)
// ============================================================================

#[tokio::test]
async fn tramp_and_ssh_uri_cas_file_transfer_roundtrips_and_enforces_hash_checks_and_security() {
    let host_key = PresentedHostKey::ed25519_from_raw_32([0xA5; 32]);
    let mut known_hosts = KnownHostsStore::new();
    known_hosts.pin_host_key("files.example.com", 22, &host_key);

    let mock = MockSshTransport::new();
    mock.register_host("files.example.com", 22, host_key, SshHostInfo::linux_bash());
    mock.set_remote_home("files.example.com", 22, "/home/deploy");
    mock.put_remote_file(
        "files.example.com",
        22,
        "/home/deploy/app/config.toml",
        b"  mode = \"v1\"\n\ttrailing = true\n".to_vec(),
    );
    mock.put_remote_dir("files.example.com", 22, "/home/deploy/app/sub");
    mock.put_remote_symlink(
        "files.example.com",
        22,
        "/home/deploy/app/link.toml",
        "/etc/passwd",
    );
    mock.put_remote_special("files.example.com", 22, "/home/deploy/app/pipe");

    let mut open_sessions = BTreeMap::new();
    open_sessions.insert(
        "prod".to_owned(),
        SshEndpoint {
            host: "files.example.com".to_owned(),
            username: Some("deploy".to_owned()),
            port: 22,
            explicit_port: false,
        },
    );

    let transfer = SshFileTransfer::new(Arc::new(mock.clone()), Arc::new(known_hosts)).with_config(
        SshFileTransferConfig {
            enforce_network_capabilities: true,
            enforce_secret_use_capabilities: true,
            ..SshFileTransferConfig::default()
        },
    );
    let key_handle = SecretHandleId::new("sec_transfer_key").unwrap();
    let auth = AuthMethod::KeyHandle(key_handle);
    let caps = vec![
        tcp_cap("files.example.com", 22),
        secret_cap("sec_transfer_key", "tcp://files.example.com:22"),
    ];

    // 1. Stat regular file, symlink, directory, special, and missing via TRAMP & ssh://!
    let file_stat = transfer
        .stat(
            "/ssh:prod:~/app/config.toml",
            &open_sessions,
            &auth,
            &caps,
            &mut CancelSignal::never(),
        )
        .await
        .expect("stat regular file via home-relative TRAMP");
    assert_eq!(file_stat.kind, RemoteFileKind::File);
    assert_eq!(file_stat.remote_path, "/home/deploy/app/config.toml");
    let initial_digest = file_stat.sha256.expect("file digest");

    let link_stat = transfer
        .stat(
            "ssh://prod/~/app/link.toml",
            &open_sessions,
            &auth,
            &caps,
            &mut CancelSignal::never(),
        )
        .await
        .expect("stat symlink");
    assert_eq!(link_stat.kind, RemoteFileKind::Symlink);
    assert_eq!(link_stat.link_target.as_deref(), Some("/etc/passwd"));

    let missing_stat = transfer
        .stat(
            "ssh://prod/home/deploy/app/missing.txt",
            &open_sessions,
            &auth,
            &caps,
            &mut CancelSignal::never(),
        )
        .await
        .expect("stat missing");
    assert_eq!(missing_stat.kind, RemoteFileKind::Missing);

    // 2. Read byte-exact (preserving leading spaces, tabs, and final newline) + truncation check.
    let read_res = transfer
        .read_for_edit(
            "ssh://prod/home/deploy/app/config.toml",
            &open_sessions,
            &auth,
            None,
            &caps,
            &mut CancelSignal::never(),
        )
        .await
        .expect("read_for_edit");
    assert_eq!(
        read_res.text_utf8().unwrap(),
        "  mode = \"v1\"\n\ttrailing = true\n"
    );
    assert_eq!(read_res.sha256, initial_digest);
    assert!(!read_res.truncated);

    let truncated_res = transfer
        .read_cas(
            "/ssh:prod:/home/deploy/app/config.toml",
            &open_sessions,
            &auth,
            Some(8),
            &caps,
            &mut CancelSignal::never(),
        )
        .await
        .expect("bounded read");
    assert!(truncated_res.truncated);
    assert_eq!(truncated_res.bytes, b"  mode =");

    // read_for_edit refuses symlinks, directories, special files, and missing paths!
    for bad_path in [
        "ssh://prod/home/deploy/app/link.toml",
        "ssh://prod/home/deploy/app/sub",
        "ssh://prod/home/deploy/app/pipe",
        "ssh://prod/home/deploy/app/missing.txt",
    ] {
        assert!(
            transfer
                .read_for_edit(
                    bad_path,
                    &open_sessions,
                    &auth,
                    None,
                    &caps,
                    &mut CancelSignal::never()
                )
                .await
                .is_err(),
            "read_for_edit must refuse `{bad_path}`"
        );
    }

    // 3. CAS hash-checked edit succeeds on matching digest and rejects stale digest!
    let updated_bytes = b"  mode = \"v2\"\n";
    let cas_ok = transfer
        .cas_edit(
            "/ssh:prod:~/app/config.toml",
            &open_sessions,
            &auth,
            &initial_digest,
            updated_bytes,
            &caps,
            &mut CancelSignal::never(),
        )
        .await
        .expect("CAS edit with matching digest succeeds");
    assert_eq!(cas_ok.sha256, ContentDigest::sha256_of(updated_bytes));
    assert_eq!(
        mock.get_remote_file("files.example.com", 22, "/home/deploy/app/config.toml")
            .as_deref(),
        Some(updated_bytes.as_slice())
    );

    // Reusing the stale v1 digest fails closed with CasHashMismatch and leaves v2 untouched!
    let conflict = transfer
        .cas_edit(
            "ssh://prod/home/deploy/app/config.toml",
            &open_sessions,
            &auth,
            &initial_digest,
            b"stale overwrite",
            &caps,
            &mut CancelSignal::never(),
        )
        .await
        .expect_err("stale CAS digest must fail closed");
    match &conflict {
        SshError::CasHashMismatch {
            expected, actual, ..
        } => {
            assert_eq!(expected, initial_digest.as_hex());
            assert_eq!(actual.as_deref(), Some(cas_ok.sha256.as_hex()));
        }
        other => panic!("expected CasHashMismatch, got {other:?}"),
    }
    let sdk_err: SdkError = conflict.into();
    assert!(matches!(sdk_err, SdkError::FenceConflict(_)));
    assert_eq!(
        mock.get_remote_file("files.example.com", 22, "/home/deploy/app/config.toml")
            .as_deref(),
        Some(updated_bytes.as_slice())
    );

    // 4. Write binary bytes (including NUL!) and list directory (dirs sorted before files).
    let binary_payload = vec![0x00, 0x01, 0xFE, 0xFF, b'A', 0x00];
    let write_res = transfer
        .write(
            "ssh://prod/home/deploy/app/blob.bin",
            &open_sessions,
            &auth,
            &binary_payload,
            &caps,
            &mut CancelSignal::never(),
        )
        .await
        .expect("write binary blob");
    assert_eq!(write_res.bytes_written, binary_payload.len());
    let read_bin = transfer
        .read_cas(
            "/ssh:prod:/home/deploy/app/blob.bin",
            &open_sessions,
            &auth,
            None,
            &caps,
            &mut CancelSignal::never(),
        )
        .await
        .expect("read binary blob");
    assert_eq!(read_bin.bytes, binary_payload);

    let entries = transfer
        .list_dir(
            "ssh://prod/home/deploy/app",
            &open_sessions,
            &auth,
            &caps,
            &mut CancelSignal::never(),
        )
        .await
        .expect("list remote dir");
    assert_eq!(entries[0].name, "sub");
    assert_eq!(entries[0].kind, RemoteFileKind::Directory);
    assert!(entries.iter().any(|entry| entry.name == "blob.bin"));

    // 5. Security fail-closed gates: missing capability, traversal, shell metachars, MITM key swap!
    assert_eq!(
        TrampPath::parse("/ssh:prod:/home/deploy/app/config.toml")
            .unwrap()
            .syntax,
        TrampPathSyntax::Tramp
    );
    assert!(matches!(
        transfer
            .stat(
                "ssh://prod/home/deploy/app/config.toml",
                &open_sessions,
                &auth,
                &[],
                &mut CancelSignal::never()
            )
            .await,
        Err(SshError::CapabilityDenied(_))
    ));
    assert!(matches!(
        transfer
            .read_cas(
                "ssh://prod/home/deploy/../etc/passwd",
                &open_sessions,
                &auth,
                None,
                &caps,
                &mut CancelSignal::never()
            )
            .await,
        Err(SshError::OptionInjectionBlocked(_))
    ));
    assert!(matches!(
        TrampPath::parse("/ssh:prod:/tmp/evil;id"),
        Err(SshError::OptionInjectionBlocked(_))
    ));

    mock.rotate_host_key(
        "files.example.com",
        22,
        PresentedHostKey::ed25519_from_raw_32([0xEE; 32]),
    );
    assert!(matches!(
        transfer
            .read_cas(
                "ssh://prod/home/deploy/app/config.toml",
                &open_sessions,
                &auth,
                None,
                &caps,
                &mut CancelSignal::never()
            )
            .await,
        Err(SshError::HostKeyMismatch { .. })
    ));
}

// ============================================================================
// End-to-end Unix subprocess tests (POSIX /bin/sh — zero bashisms for dash CI)
// ============================================================================

#[cfg(unix)]
mod unix_production_end_to_end {
    use std::{os::unix::fs::MetadataExt as _, path::Path, process::Command};

    use super::*;

    fn write_posix_script(path: &Path, body: &str) {
        let status = Command::new("/bin/sh")
            .args([
                "-c",
                r#"printf '#!/bin/sh\n%s\n' "$2" > "$1" && chmod 700 "$1""#,
                "sh",
            ])
            .arg(path)
            .arg(body)
            .status()
            .expect("write script");
        assert!(status.success());
    }

    #[tokio::test]
    async fn confined_openssh_transport_supervises_live_port_forward_tunnels_and_cleans_up() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let kh_file = tmp.path().join("known_hosts");
        let log_file = tmp.path().join("ssh_invocations.log");
        let key = PresentedHostKey::ed25519_from_raw_32([0xB1; 32]);
        let mut kh = KnownHostsStore::new();
        kh.pin_host_key("tun.example.com", 22, &key);
        fs::write(&kh_file, key.to_known_hosts_line("tun.example.com", 22)).unwrap();

        // Stand-in POSIX ssh: stays alive on `-N` tunnel invocations, prints Linux on `uname -s`.
        let fake_ssh = tmp.path().join("fake_ssh");
        write_posix_script(
            &fake_ssh,
            &format!(
                r#"printf '%s\n' "$*" >> '{}'
for arg in "$@"; do
  if [ "$arg" = "-N" ]; then
    sleep 30
    exit 0
  fi
done
printf 'Linux\n'"#,
                log_file.display()
            ),
        );

        let transport = Arc::new(
            ConfinedOpenSshTransport::new(
                OpenSshCommandBuilder::new(&fake_ssh, &kh_file),
                tmp.path(),
                OpenSshExecutionMode::CleanEnvProcess,
            )
            .with_forward_startup_probe(Duration::from_millis(60)),
        );
        transport.register_scanned_host_key("tun.example.com", 22, key);

        let tool = SshTool::new(
            SshToolConfig::new(tmp.path())
                .with_known_hosts(kh)
                .with_transport(Arc::clone(&transport) as Arc<dyn SshTransport>),
        );
        let caps = vec![tcp_cap("tun.example.com", 22)];

        tool.execute(
            make_invocation(
                1,
                serde_json::json!({
                    "op": "connect",
                    "host": "deploy@tun.example.com",
                    "name": "tun",
                    "forward": ["L:18080:127.0.0.1:80", "R:19000:127.0.0.1:3000", "D:11080"]
                }),
                caps.clone(),
            ),
            make_ctx(1),
        )
        .await
        .expect("connect with live -L/-R/-D tunnels must succeed");

        assert_eq!(transport.active_forwards("tun.example.com", 22).len(), 3);

        let logged = fs::read_to_string(&log_file).expect("read ssh log");
        assert!(logged.contains("-oClearAllForwardings=no"), "{logged}");
        assert!(logged.contains("-oExitOnForwardFailure=yes"), "{logged}");
        assert!(
            logged.contains("-L 127.0.0.1:18080:127.0.0.1:80"),
            "{logged}"
        );
        assert!(
            logged.contains("-R 127.0.0.1:19000:127.0.0.1:3000"),
            "{logged}"
        );
        assert!(logged.contains("-D 127.0.0.1:11080"), "{logged}");

        tool.execute(
            make_invocation(
                2,
                serde_json::json!({ "op": "unforward", "name": "tun", "forward": "D:11080" }),
                caps.clone(),
            ),
            make_ctx(2),
        )
        .await
        .expect("unforward D:11080");
        assert_eq!(transport.active_forwards("tun.example.com", 22).len(), 2);

        tool.execute(
            make_invocation(
                3,
                serde_json::json!({ "op": "disconnect", "name": "tun" }),
                caps,
            ),
            make_ctx(3),
        )
        .await
        .expect("disconnect");
        assert_eq!(transport.active_forwards("tun.example.com", 22), Vec::new());
    }

    #[tokio::test]
    async fn confined_openssh_transport_delivers_brokered_key_and_askpass_then_scrubs_files() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let kh_file = tmp.path().join("known_hosts");
        let observed_path_file = tmp.path().join("observed_secret_path");
        let key = PresentedHostKey::ed25519_from_raw_32([0xB2; 32]);
        fs::write(&kh_file, key.to_known_hosts_line("auth.example.com", 22)).unwrap();

        let broker = Arc::new(InMemorySshCredentialBroker::new());
        let key_handle = SecretHandleId::new("sec_prod_id").unwrap();
        let pw_handle = SecretHandleId::new("sec_prod_pw").unwrap();
        broker
            .register_key(key_handle.clone(), b"PRIVATE_KEY_BODY_42".to_vec())
            .unwrap();
        broker
            .register_password(pw_handle.clone(), "pw$special 'quoted' \\slash".to_owned())
            .unwrap();

        // Stand-in POSIX ssh: verifies either `-i <file>` or `$SSH_ASKPASS` and records secret path.
        let fake_ssh = tmp.path().join("fake_auth_ssh");
        write_posix_script(
            &fake_ssh,
            &format!(
                r#"prev=""
idfile=""
for arg in "$@"; do
  if [ "$prev" = "-i" ]; then
    idfile="$arg"
    break
  fi
  prev="$arg"
done
if [ -n "$idfile" ]; then
  printf '%s' "$idfile" > '{}'
  printf 'KEY='
  cat -- "$idfile"
elif [ -n "$SSH_ASKPASS" ]; then
  printf '%s' "$OMS_SSH_SECRET_FILE" > '{}'
  printf 'PW='
  "$SSH_ASKPASS"
else
  printf 'NOAUTH\n'
fi"#,
                observed_path_file.display(),
                observed_path_file.display(),
            ),
        );

        let transport = ConfinedOpenSshTransport::new(
            OpenSshCommandBuilder::new(&fake_ssh, &kh_file),
            tmp.path(),
            OpenSshExecutionMode::CleanEnvProcess,
        )
        .with_credential_broker(broker);
        let endpoint = SshEndpoint {
            host: "auth.example.com".to_owned(),
            username: Some("deploy".to_owned()),
            port: 22,
            explicit_port: false,
        };

        // 1. KeyHandle delivers ephemeral 0600 file and deletes it immediately after return.
        let key_out = transport
            .exec_command(
                &endpoint,
                &AuthMethod::KeyHandle(key_handle),
                "whoami",
                Duration::from_secs(5),
                4096,
                &mut CancelSignal::never(),
            )
            .await
            .expect("brokered key exec");
        assert_eq!(key_out.stdout, "KEY=PRIVATE_KEY_BODY_42\n");
        let leaked_key_path = PathBuf::from(fs::read_to_string(&observed_path_file).unwrap());
        assert!(
            !leaked_key_path.exists(),
            "ephemeral key file `{}` must be deleted immediately on drop",
            leaked_key_path.display()
        );

        // 2. PasswordHandle invokes SSH_ASKPASS with exact special characters and deletes 0600 file.
        let pw_out = transport
            .exec_command(
                &endpoint,
                &AuthMethod::PasswordHandle(pw_handle),
                "whoami",
                Duration::from_secs(5),
                4096,
                &mut CancelSignal::never(),
            )
            .await
            .expect("brokered password exec");
        assert_eq!(pw_out.stdout, "PW=pw$special 'quoted' \\slash\n");
        let leaked_pw_path = PathBuf::from(fs::read_to_string(&observed_path_file).unwrap());
        assert!(
            !leaked_pw_path.exists(),
            "ephemeral password file `{}` must be deleted immediately on drop",
            leaked_pw_path.display()
        );
    }

    #[tokio::test]
    async fn confined_openssh_transport_multiplexes_via_control_master_and_cleans_up_socket() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let kh_file = tmp.path().join("known_hosts");
        let log_file = tmp.path().join("mux.log");
        let key = PresentedHostKey::ed25519_from_raw_32([0xB3; 32]);
        fs::write(&kh_file, key.to_known_hosts_line("mux.example.com", 22)).unwrap();

        let fake_ssh = tmp.path().join("fake_mux_ssh");
        write_posix_script(
            &fake_ssh,
            &format!(
                r#"printf '%s\n' "$*" >> '{}'
printf 'Linux\n'"#,
                log_file.display()
            ),
        );

        let cm_manager = Arc::new(ControlMasterManager::ephemeral(120).expect("ephemeral cm"));
        let transport = ConfinedOpenSshTransport::new(
            OpenSshCommandBuilder::new(&fake_ssh, &kh_file),
            tmp.path(),
            OpenSshExecutionMode::CleanEnvProcess,
        )
        .with_control_master(Arc::clone(&cm_manager));

        let endpoint = SshEndpoint {
            host: "mux.example.com".to_owned(),
            username: Some("ops".to_owned()),
            port: 22,
            explicit_port: false,
        };
        transport
            .open_connection(&endpoint, &AuthMethod::Agent, true)
            .await
            .expect("open multiplexed connection");
        let master = cm_manager.master_for(&endpoint).expect("registered master");
        fs::write(&master.socket_path, b"mux-socket").unwrap();

        let fwd = parse_port_forward_str("L:18090:127.0.0.1:8080", SshForwardType::Local).unwrap();
        transport
            .start_forward(&endpoint, &fwd)
            .await
            .expect("ControlMaster -O forward");
        transport
            .stop_forward(&endpoint, &fwd)
            .await
            .expect("ControlMaster -O cancel");
        transport
            .close_connection(&endpoint)
            .await
            .expect("ControlMaster -O exit");

        assert!(cm_manager.master_for(&endpoint).is_none());
        assert!(
            !master.socket_path.exists(),
            "ControlMaster socket must be unlinked on close_connection"
        );

        let log = fs::read_to_string(&log_file).unwrap();
        assert!(log.contains("-oControlMaster=auto"), "{log}");
        assert!(log.contains("-oControlPersist=120"), "{log}");
        assert!(log.contains("-O forward"), "{log}");
        assert!(log.contains("-O cancel"), "{log}");
        assert!(log.contains("-O exit"), "{log}");
    }

    #[tokio::test]
    async fn persistent_remote_shell_runs_real_posix_sh_retaining_cwd_env_and_fd_isolation() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let sub_dir = tmp.path().join("worksub");
        fs::create_dir_all(&sub_dir).unwrap();
        let canon_sub = fs::canonicalize(&sub_dir).unwrap();
        let kh_file = tmp.path().join("known_hosts");
        fs::write(&kh_file, "").unwrap();

        // Stand-in ssh that launches a real POSIX `/bin/sh -s`.
        let fake_ssh = tmp.path().join("fake_shell_ssh");
        write_posix_script(&fake_ssh, "exec /bin/sh -s");

        let transport = ConfinedOpenSshTransport::new(
            OpenSshCommandBuilder::new(&fake_ssh, &kh_file),
            tmp.path(),
            OpenSshExecutionMode::CleanEnvProcess,
        );
        let endpoint = SshEndpoint {
            host: "sh.example.com".to_owned(),
            username: None,
            port: 22,
            explicit_port: false,
        };

        let mut shell = PersistentRemoteShell::connect_via_openssh(
            &transport,
            &endpoint,
            &AuthMethod::Agent,
            PosixRemoteShell::Sh,
            PersistentShellLimits::default(),
        )
        .await
        .expect("connect persistent POSIX sh");

        let first = shell
            .execute(
                &format!(
                    "cd '{}' && export OMS_TRACKED='hello world'",
                    canon_sub.display()
                ),
                Duration::from_secs(5),
                &mut CancelSignal::never(),
            )
            .await
            .expect("cd + export");
        assert_eq!(first.exit_code, Some(0));
        assert!(first.state_captured);
        assert_eq!(
            first.state.cwd(),
            Some(canon_sub.to_string_lossy().as_ref())
        );
        assert_eq!(first.state.get_env("OMS_TRACKED"), Some("hello world"));

        // Second command inherits cwd and exported env, AND attempting to write to private FD 9
        // must fail cleanly without corrupting framing!
        let second = shell
            .execute(
                r#"printf '%s|%s\n' "$(pwd -P)" "$OMS_TRACKED"; (echo spoof >&9) 2>/dev/null || echo fd9_blocked"#,
                Duration::from_secs(5),
                &mut CancelSignal::never(),
            )
            .await
            .expect("retained state + fd9 isolation");
        assert_eq!(second.exit_code, Some(0));
        assert!(
            second
                .stdout
                .contains(&format!("{}|hello world\n", canon_sub.display())),
            "{}",
            second.stdout
        );
        assert!(second.stdout.contains("fd9_blocked"), "{}", second.stdout);

        shell.close().await;
        assert!(shell.is_closed());
    }

    #[tokio::test]
    async fn ssh_file_transfer_executes_real_posix_cas_scripts_preserving_file_mode() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::tempdir().expect("tempdir");
        let kh_file = tmp.path().join("known_hosts");
        let key = PresentedHostKey::ed25519_from_raw_32([0xB4; 32]);
        let mut known_hosts = KnownHostsStore::new();
        known_hosts.pin_host_key("posix.example.com", 22, &key);
        fs::write(&kh_file, key.to_known_hosts_line("posix.example.com", 22)).unwrap();

        // Stand-in ssh that runs the last argument (the remote POSIX command) locally with `/bin/sh -c`.
        let fake_ssh = tmp.path().join("fake_posix_ssh");
        write_posix_script(
            &fake_ssh,
            r#"cmd=""
for arg in "$@"; do
  cmd="$arg"
done
exec /bin/sh -c "$cmd""#,
        );

        let transport = Arc::new(ConfinedOpenSshTransport::new(
            OpenSshCommandBuilder::new(&fake_ssh, &kh_file),
            tmp.path(),
            OpenSshExecutionMode::CleanEnvProcess,
        ));
        transport.register_scanned_host_key("posix.example.com", 22, key);

        let target_file = tmp.path().join("secret.conf");
        fs::write(&target_file, b"token = \"alpha\"\n").unwrap();
        fs::set_permissions(&target_file, fs::Permissions::from_mode(0o600)).unwrap();

        let transfer = SshFileTransfer::new(transport, Arc::new(known_hosts));
        let mut open_sessions = BTreeMap::new();
        open_sessions.insert(
            "posix".to_owned(),
            SshEndpoint {
                host: "posix.example.com".to_owned(),
                username: None,
                port: 22,
                explicit_port: false,
            },
        );
        let caps = vec![tcp_cap("posix.example.com", 22)];
        let uri = format!("ssh://posix{}", target_file.display());

        let stat = transfer
            .stat(
                &uri,
                &open_sessions,
                &AuthMethod::Agent,
                &caps,
                &mut CancelSignal::never(),
            )
            .await
            .expect("real POSIX stat");
        assert_eq!(stat.kind, RemoteFileKind::File);
        assert_eq!(stat.size_bytes, Some(16));

        let read_v1 = transfer
            .read_for_edit(
                &uri,
                &open_sessions,
                &AuthMethod::Agent,
                None,
                &caps,
                &mut CancelSignal::never(),
            )
            .await
            .expect("real POSIX read_for_edit");
        assert_eq!(read_v1.bytes, b"token = \"alpha\"\n");
        assert_eq!(stat.sha256.as_ref(), Some(&read_v1.sha256));

        // CAS edit succeeds and preserves 0600 file permissions!
        let edited = transfer
            .cas_edit(
                &uri,
                &open_sessions,
                &AuthMethod::Agent,
                &read_v1.sha256,
                b"token = \"beta\"\n",
                &caps,
                &mut CancelSignal::never(),
            )
            .await
            .expect("real POSIX CAS edit");
        assert_eq!(edited.bytes_written, 15);
        assert_eq!(fs::read(&target_file).unwrap(), b"token = \"beta\"\n");
        assert_eq!(
            fs::symlink_metadata(&target_file).unwrap().mode() & 0o777,
            0o600,
            "in-place CAS edit must preserve existing 0600 permissions"
        );

        // Stale digest fails closed with CasHashMismatch and leaves beta intact!
        let stale = transfer
            .cas_edit(
                &uri,
                &open_sessions,
                &AuthMethod::Agent,
                &read_v1.sha256,
                b"stale",
                &caps,
                &mut CancelSignal::never(),
            )
            .await
            .expect_err("real POSIX stale CAS edit must fail");
        assert!(
            matches!(stale, SshError::CasHashMismatch { .. }),
            "{stale:?}"
        );
        assert_eq!(fs::read(&target_file).unwrap(), b"token = \"beta\"\n");

        // Write a brand-new nested file and list directory!
        let nested_file = tmp.path().join("nested").join("data.bin");
        let nested_uri = format!("ssh://posix{}", nested_file.display());
        transfer
            .write(
                &nested_uri,
                &open_sessions,
                &AuthMethod::Agent,
                &[0x00, 0x01, 0x02, 0xFF],
                &caps,
                &mut CancelSignal::never(),
            )
            .await
            .expect("real POSIX binary write");
        assert_eq!(fs::read(&nested_file).unwrap(), &[0x00, 0x01, 0x02, 0xFF]);

        let dir_uri = format!("ssh://posix{}", tmp.path().display());
        let listed = transfer
            .list_dir(
                &dir_uri,
                &open_sessions,
                &AuthMethod::Agent,
                &caps,
                &mut CancelSignal::never(),
            )
            .await
            .expect("real POSIX list_dir");
        assert_eq!(listed[0].name, "nested");
        assert_eq!(listed[0].kind, RemoteFileKind::Directory);
        assert!(listed.iter().any(|entry| entry.name == "secret.conf"));
    }
}
