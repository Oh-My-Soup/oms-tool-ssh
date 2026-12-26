//! What each call asks for, how host keys are obtained, and how a lost connection is reported.

#![forbid(unsafe_code)]

use std::{path::Path, sync::Arc};

use oms_contracts::{
    BranchId, CapabilitySpec, LogicalCallId, SessionId, ToolInvocation, ToolOutput, TurnId,
};
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, ProgressReporter, SdkError, Tool, ToolExecutionContext,
};
use oms_tool_ssh::{
    ConfigTrustLevel, ConfinedOpenSshTransport, KnownHostsStore, MockSshTransport,
    OpenSshCommandBuilder, OpenSshExecutionMode, PresentedHostKey, SSH_TOOL_ID, SshConfigFile,
    SshEndpoint, SshError, SshExecOutcome, SshHostInfo, SshTool, SshToolConfig, SshTransport,
};
use serde_json::{Value, json};

/// Run a call the way the runtime does: with exactly the capabilities it asks for.
async fn call(tool: &SshTool, args: Value) -> Result<ToolOutput, SdkError> {
    let granted_capabilities = tool.invocation_capabilities(&args)?;
    execute(tool, args, granted_capabilities).await
}

async fn execute(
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

fn origins(tool: &SshTool, args: &Value) -> Vec<String> {
    tool.invocation_capabilities(args)
        .expect("capabilities")
        .into_iter()
        .filter_map(|capability| match capability {
            CapabilitySpec::NetworkConnect { origin, .. } => Some(origin),
            _ => None,
        })
        .collect()
}

fn mock_tool(workspace: &Path) -> (SshTool, MockSshTransport) {
    let mock = MockSshTransport::new();
    let mut known_hosts = KnownHostsStore::new();
    for (host, seed) in [("a.example", 1), ("b.example", 2)] {
        let key = PresentedHostKey::ed25519_from_raw_32([seed; 32]);
        known_hosts.pin_host_key(host, 22, &key);
        mock.register_host(host, 22, key, SshHostInfo::linux_bash());
    }
    let tool = SshTool::new(
        SshToolConfig::new(workspace)
            .with_known_hosts(known_hosts)
            .with_transport(Arc::new(mock.clone())),
    );
    (tool, mock)
}

#[tokio::test]
async fn a_call_asks_for_exactly_the_host_it_contacts() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (tool, _mock) = mock_tool(tmp.path());

    let connect = json!({ "op": "connect", "host": "deploy@a.example", "name": "web" });
    assert_eq!(origins(&tool, &connect), ["tcp://a.example:22"]);
    assert_eq!(
        origins(
            &tool,
            &json!({ "op": "connect", "host": "c.example:2222", "forward": "8080:db.example:5432" })
        ),
        ["tcp://c.example:2222", "tcp://db.example:5432"]
    );
    // The server reaches the target of `-R` through this machine, so also a local one is named.
    assert_eq!(
        origins(
            &tool,
            &json!({ "op": "connect", "host": "a.example", "forward": "R:9000:localhost:5432" })
        ),
        ["tcp://a.example:22", "tcp://localhost:5432"]
    );
    assert_eq!(
        tool.invocation_capabilities(&json!({ "op": "list" }))
            .expect("list"),
        Vec::new()
    );

    let exec = json!({ "op": "exec", "name": "web", "command": "id" });
    let error = tool
        .invocation_capabilities(&exec)
        .expect_err("there is no such session yet");
    assert!(matches!(&error, SdkError::NotFound(_)), "{error}");

    call(&tool, connect).await.expect("connect");
    assert_eq!(origins(&tool, &exec), ["tcp://a.example:22"]);
    call(&tool, exec).await.expect("exec");
}

#[test]
fn a_raw_password_is_refused_before_anyone_sees_the_call() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (tool, _mock) = mock_tool(tmp.path());
    let error = tool
        .invocation_capabilities(
            &json!({ "op": "connect", "host": "a.example", "password": "hunter2" }),
        )
        .expect_err("raw passwords are refused");
    assert!(!error.to_string().contains("hunter2"), "{error}");
}

#[tokio::test]
async fn calls_to_the_same_host_share_a_lock_and_others_do_not() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (tool, _mock) = mock_tool(tmp.path());
    for (host, name) in [
        ("a.example", "one"),
        ("root@a.example", "two"),
        ("b.example", "other"),
    ] {
        call(
            &tool,
            json!({ "op": "connect", "host": host, "name": name }),
        )
        .await
        .expect("connect");
    }
    let locks = |name: &str| {
        tool.invocation_footprint(&json!({ "op": "exec", "name": name, "command": "id" }))
            .expect("footprint")
            .exclusive_lock_keys
    };
    let (one, two, other) = (locks("one"), locks("two"), locks("other"));
    assert!(one.iter().any(|key| two.contains(key)), "{one:?} {two:?}");
    assert!(
        !one.iter().any(|key| other.contains(key)),
        "{one:?} {other:?}"
    );

    let disconnect = tool
        .invocation_footprint(&json!({ "op": "disconnect", "name": "one" }))
        .expect("footprint")
        .exclusive_lock_keys;
    assert!(disconnect.iter().any(|key| one.contains(key)));
}

#[tokio::test]
async fn disconnect_and_unforward_share_host_lock_with_sibling_sessions_only() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (tool, _mock) = mock_tool(tmp.path());
    for (host, name) in [
        ("a.example", "one"),
        ("root@a.example", "two"),
        ("b.example", "other"),
    ] {
        call(
            &tool,
            json!({ "op": "connect", "host": host, "name": name }),
        )
        .await
        .expect("connect");
    }

    let footprint = |args: Value| {
        tool.invocation_footprint(&args)
            .expect("footprint")
            .exclusive_lock_keys
    };

    let sibling_connect = footprint(json!({
        "op": "connect",
        "host": "a.example",
        "name": "three"
    }));
    let sibling_exec = footprint(json!({ "op": "exec", "name": "two", "command": "id" }));
    let other_host_exec = footprint(json!({ "op": "exec", "name": "other", "command": "id" }));

    for args in [
        json!({ "op": "disconnect", "name": "one" }),
        json!({ "op": "unforward", "name": "one" }),
        json!({ "op": "unforward", "host": "one" }),
    ] {
        assert_eq!(
            tool.invocation_capabilities(&args).expect("capabilities"),
            Vec::new(),
            "disconnect/unforward must not require new capabilities for {args}"
        );
        let keys = footprint(args.clone());
        assert!(
            keys.contains(&"ssh:tcp://a.example:22".to_owned()),
            "expected host lock for {args}: {keys:?}"
        );
        assert!(
            keys.iter().any(|key| sibling_connect.contains(key)),
            "must conflict with sibling connect on same host for {args}: {keys:?} vs {sibling_connect:?}"
        );
        assert!(
            keys.iter().any(|key| sibling_exec.contains(key)),
            "must conflict with sibling exec on same host for {args}: {keys:?} vs {sibling_exec:?}"
        );
        assert!(
            !keys.iter().any(|key| other_host_exec.contains(key)),
            "must not conflict with unrelated host for {args}: {keys:?} vs {other_host_exec:?}"
        );
    }
}

#[tokio::test]
async fn only_listed_hosts_are_contacted_when_the_hosts_are_limited() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (tool, _mock) = mock_tool(tmp.path());
    let limited = SshTool::new(
        tool.config()
            .clone()
            .with_only_hosts(vec!["A.example".to_owned()]),
    );
    call(&limited, json!({ "op": "connect", "host": "a.example" }))
        .await
        .expect("a listed host");
    for host in ["b.example", "a.example:2222"] {
        let error = call(&limited, json!({ "op": "connect", "host": host }))
            .await
            .expect_err("a host that is not listed");
        assert!(matches!(&error, SdkError::CapabilityDenied(_)), "{error}");
    }
}

#[tokio::test]
async fn remote_forwards_are_refused_when_the_hosts_are_limited() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (tool, mock) = mock_tool(tmp.path());
    let config = SshConfigFile::parse(
        "Host web\n  HostName a.example\n  LocalForward 8080 localhost:80\n  RemoteForward 9001 localhost:5432\n",
        ConfigTrustLevel::TrustedUser,
    )
    .expect("ssh_config");
    let limited = SshTool::new(
        tool.config()
            .clone()
            .with_ssh_config(config)
            .with_only_hosts(vec!["a.example".to_owned()]),
    );
    call(
        &limited,
        json!({ "op": "connect", "host": "web", "name": "web" }),
    )
    .await
    .expect("a listed host");

    let all_grants = [
        limited
            .invocation_capabilities(&json!({ "op": "exec", "name": "web", "command": "id" }))
            .expect("capabilities"),
        tool.invocation_capabilities(
            &json!({ "op": "connect", "host": "a.example", "forward": "R:9000:192.168.1.10:5432" }),
        )
        .expect("nothing is refused if the user is asked"),
    ]
    .concat();
    for args in [
        json!({ "op": "forward", "name": "web", "forward": "R:9000:192.168.1.10:5432" }),
        json!({ "op": "connect", "host": "a.example", "forward": "R:9000:localhost:5432" }),
    ] {
        let unseen = limited
            .invocation_capabilities(&args)
            .expect_err("a remote forward");
        assert!(matches!(&unseen, SdkError::CapabilityDenied(_)), "{unseen}");
        let granted = execute(&limited, args, all_grants.clone())
            .await
            .expect_err("a grant does not help");
        assert!(
            matches!(&granted, SdkError::CapabilityDenied(_)),
            "{granted}"
        );
    }

    let open: Vec<String> = mock
        .active_forwards("a.example", 22)
        .into_iter()
        .map(|forward| forward.flag)
        .collect();
    assert_eq!(open, ["-L"], "only the local forward of the config file");
}

#[tokio::test]
async fn a_host_behind_a_jump_host_is_not_scanned_directly() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let transport = ConfinedOpenSshTransport::new(
        OpenSshCommandBuilder::new(tmp.path().join("ssh"), tmp.path().join("known_hosts")),
        tmp.path(),
        OpenSshExecutionMode::CleanEnvProcess,
    )
    .with_keyscan_program(tmp.path().join("no-such-keyscan"));
    let endpoint = |host: &str| SshEndpoint {
        host: host.to_owned(),
        username: None,
        port: 22,
        explicit_port: false,
    };
    let inner = endpoint("inner.example");

    let direct = transport.fetch_host_keys_with_proxy_jump(&inner, &[]).await;
    assert!(matches!(direct, Err(SshError::Transport(_))), "{direct:?}");
    let through_jump_host = transport
        .fetch_host_keys_with_proxy_jump(&inner, &[endpoint("bastion.example")])
        .await
        .expect("no scan");
    assert_eq!(through_jump_host, None);
}

#[tokio::test]
async fn a_command_that_may_still_run_is_not_reported_as_failed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (tool, mock) = mock_tool(tmp.path());
    let outcome = |exit_code: Option<i32>, timed_out: bool| SshExecOutcome {
        exit_code,
        stdout: "half done".to_owned(),
        stderr: String::new(),
        timed_out,
        truncated: false,
    };
    mock.set_command_response("a.example", 22, "slow", outcome(None, true));
    mock.set_command_response("a.example", 22, "cut", outcome(Some(255), false));
    mock.set_command_response("a.example", 22, "bad", outcome(Some(2), false));
    call(
        &tool,
        json!({ "op": "connect", "host": "a.example", "name": "a" }),
    )
    .await
    .expect("connect");
    let exec = |command: &str| {
        call(
            &tool,
            json!({ "op": "exec", "name": "a", "command": command }),
        )
    };

    let slow = exec("slow").await.expect_err("timed out");
    assert!(
        matches!(&slow, SdkError::TimedOut(reason) if reason.contains("half done")),
        "{slow}"
    );
    let cut = exec("cut").await.expect_err("connection lost");
    assert!(matches!(&cut, SdkError::ConnectionLost(_)), "{cut}");
    let bad = exec("bad")
        .await
        .expect("a failed command still has a result");
    assert!(bad.is_error);
}

#[test]
fn a_hashed_name_matches_only_its_host_and_port() {
    let key = PresentedHostKey::ed25519_from_raw_32([7; 32]);
    let plain_line = key.to_known_hosts_line("x", 22);
    let key_fields = plain_line.strip_prefix("x ").expect("host field");
    let store = KnownHostsStore::parse_known_hosts(&format!(
        "|1|MDEyMzQ1Njc4OWFiY2RlZmdoaWo=|UdyzpQN+Zq+/cv6NO0A4YDfXIdI= {key_fields}"
    ))
    .expect("parse");
    assert!(store.verify_host_key("H.example", 2222, &key).is_ok());
    assert!(store.verify_host_key("h.example", 22, &key).is_err());
    assert!(store.verify_host_key("i.example", 2222, &key).is_err());
}

#[cfg(unix)] // Shell scripts stand in for OpenSSH.
mod with_stand_ins {
    use std::{fs, process::Command, time::Duration};

    use super::*;

    #[tokio::test]
    async fn identity_files_and_jump_hosts_of_the_config_file_do_not_stop_a_login() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let known_hosts = tmp.path().join("known_hosts");
        let key = PresentedHostKey::ed25519_from_raw_32([7; 32]);
        fs::write(
            &known_hosts,
            format!(
                "{}\n{}\n",
                key.to_known_hosts_line("h.example", 22),
                key.to_known_hosts_line("inner.example", 22)
            ),
        )
        .expect("write");
        let keyscan = tmp.path().join("keyscan");
        write_program(
            &keyscan,
            &format!(
                "case \"$*\" in *inner.example*) exit 1;; esac\necho '{}'",
                key.to_known_hosts_line("h.example", 22)
            ),
        );
        let client = tmp.path().join("client");
        write_program(
            &client,
            "[ \"$SSH_AUTH_SOCK\" = /agent.sock ] || exit 255\necho Linux",
        );
        let ssh_config = SshConfigFile::parse(
            "Host inner.example\n  ProxyJump h.example\nHost *\n  IdentityFile ~/.ssh/id_ed25519\n",
            ConfigTrustLevel::TrustedUser,
        )
        .expect("ssh_config");
        let mut config = SshToolConfig::new(tmp.path())
            .with_ssh_config(ssh_config)
            .with_transport(Arc::new(
                ConfinedOpenSshTransport::new(
                    OpenSshCommandBuilder::new(&client, &known_hosts)
                        .with_agent_sock("/agent.sock"),
                    tmp.path(),
                    OpenSshExecutionMode::CleanEnvProcess,
                )
                .with_keyscan_program(&keyscan),
            ));
        config.known_hosts_file = Some(known_hosts);
        let tool = SshTool::new(config);

        for host in ["h.example", "inner.example"] {
            let connected = call(
                &tool,
                json!({ "op": "connect", "host": host, "name": host }),
            )
            .await
            .expect("the agent has a key");
            assert_eq!(connected.details_json["sessions"][0]["auth"], "agent");
            call(
                &tool,
                json!({ "op": "exec", "name": host, "command": "id" }),
            )
            .await
            .expect("exec");
        }
        let explicit = call(
            &tool,
            json!({ "op": "connect", "host": "h.example", "name": "k", "key_handle": "deploy" }),
        )
        .await
        .expect_err("a key handle that was asked for is never replaced by the agent");
        assert!(
            explicit.to_string().contains("SshCredentialBroker"),
            "{explicit}"
        );
    }

    #[tokio::test]
    async fn a_closed_session_leaves_the_host_scan_to_the_others() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let known_hosts = tmp.path().join("known_hosts");
        let key = PresentedHostKey::ed25519_from_raw_32([7; 32]);
        let line = key.to_known_hosts_line("h.example", 22);
        fs::write(&known_hosts, &line).expect("write");
        let scans = tmp.path().join("scans");
        let keyscan = tmp.path().join("keyscan");
        write_program(
            &keyscan,
            &format!("echo scan >> '{}'\necho '{line}'", scans.display()),
        );
        let client = tmp.path().join("client");
        write_program(&client, "echo Linux");
        let mut config = SshToolConfig::new(tmp.path()).with_transport(Arc::new(
            ConfinedOpenSshTransport::new(
                OpenSshCommandBuilder::new(&client, &known_hosts),
                tmp.path(),
                OpenSshExecutionMode::CleanEnvProcess,
            )
            .with_keyscan_program(&keyscan),
        ));
        config.known_hosts_file = Some(known_hosts);
        let tool = SshTool::new(config);
        let scan_count = || {
            fs::read_to_string(&scans)
                .expect("read scans")
                .lines()
                .count()
        };

        for name in ["a", "b"] {
            call(
                &tool,
                json!({ "op": "connect", "host": "h.example", "name": name }),
            )
            .await
            .expect("connect");
        }
        let before = scan_count();
        call(&tool, json!({ "op": "disconnect", "name": "a" }))
            .await
            .expect("disconnect");
        for _ in 0..2 {
            call(
                &tool,
                json!({ "op": "exec", "name": "b", "command": "uname" }),
            )
            .await
            .expect("exec");
        }
        assert_eq!(scan_count(), before, "the open session needs no new scan");

        call(&tool, json!({ "op": "disconnect", "name": "b" }))
            .await
            .expect("disconnect");
        call(
            &tool,
            json!({ "op": "connect", "host": "h.example", "name": "c" }),
        )
        .await
        .expect("connect");
        assert_eq!(scan_count(), before + 1, "a new session scans again");
    }

    /// Another process writes the file, so that no thread of this test can hold it open for writing.
    fn write_program(path: &Path, body: &str) {
        let status = Command::new("/bin/sh")
            .args([
                "-c",
                r#"printf '#!/bin/sh\n%s\n' "$2" > "$1" && chmod 700 "$1""#,
                "sh",
            ])
            .arg(path)
            .arg(body)
            .status()
            .expect("run sh");
        assert!(status.success());
    }

    #[tokio::test]
    async fn host_keys_are_asked_from_the_server_and_compared_with_the_users_file() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let known_hosts = tmp.path().join("known_hosts");
        let key = PresentedHostKey::ed25519_from_raw_32([7; 32]);
        let other_key = PresentedHostKey::ed25519_from_raw_32([8; 32]);
        let keyscan = tmp.path().join("keyscan");
        write_program(
            &keyscan,
            &format!(
                "echo '# h.example:22 SSH-2.0'\necho '{}'",
                key.to_known_hosts_line("h.example", 22)
            ),
        );
        let client = tmp.path().join("client");
        write_program(&client, "echo Linux");
        let mut config = SshToolConfig::new(tmp.path()).with_transport(Arc::new(
            ConfinedOpenSshTransport::new(
                OpenSshCommandBuilder::new(&client, &known_hosts),
                tmp.path(),
                OpenSshExecutionMode::CleanEnvProcess,
            )
            .with_keyscan_program(&keyscan),
        ));
        config.known_hosts_file = Some(known_hosts.clone());
        let tool = SshTool::new(config);
        let connect = || {
            call(
                &tool,
                json!({ "op": "connect", "host": "h.example", "name": "h" }),
            )
        };

        let unknown = connect().await.expect_err("no known_hosts file yet");
        assert!(unknown.to_string().contains("UnknownHostKey"), "{unknown}");

        fs::write(&known_hosts, other_key.to_known_hosts_line("h.example", 22)).expect("write");
        let changed = connect().await.expect_err("another key is pinned");
        assert!(changed.to_string().contains("HostKeyMismatch"), "{changed}");

        // The name as OpenSSH writes it with `HashKnownHosts yes`.
        let plain_line = key.to_known_hosts_line("h.example", 22);
        let key_fields = plain_line.strip_prefix("h.example ").expect("host field");
        fs::write(
            &known_hosts,
            format!(
                "sk-host.example sk-ssh-ed25519@openssh.com AAAA\n\
                 |1|MDEyMzQ1Njc4OWFiY2RlZmdoaWo=|V4ITEE9izMgT3rMdAVCb/LXtfy8= {key_fields}\n"
            ),
        )
        .expect("write");
        connect().await.expect("the pinned key");
        tokio::time::timeout(
            Duration::from_secs(20),
            call(
                &tool,
                json!({ "op": "exec", "name": "h", "command": "uname" }),
            ),
        )
        .await
        .expect("in time")
        .expect("exec");
    }
}
