//! `oms-tool-ssh` — Standalone confined Protobuf stdio RPC server binary
//! (RFC-0001 v5 §4.2, §4.4 Slot 3, Phase 3).

#![forbid(unsafe_code)]
#![expect(
    clippy::print_stderr,
    reason = "startup and exit diagnostics go to stderr; stdout carries only RPC frames"
)]

use std::{env, path::PathBuf, process::ExitCode, sync::Arc, time::Duration};

use oms_contracts::ConnectionEpoch;
use oms_tool_ssh::{
    ConfigTrustLevel, ConfinedOpenSshTransport, KnownHostsStore, OpenSshCommandBuilder,
    OpenSshExecutionMode, SshConfigFile, SshToolConfig, serve_tool_stdio,
};

struct CliOptions {
    connection_epoch: ConnectionEpoch,
    workspace_dir: PathBuf,
    known_hosts_path: Option<PathBuf>,
    ssh_config_path: Option<PathBuf>,
    confined: bool,
}

fn parse_cli_args<I>(args: I) -> Result<CliOptions, String>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter().skip(1);
    let mut connection_epoch = ConnectionEpoch::initial();
    let mut workspace_dir: Option<PathBuf> = None;
    let mut known_hosts_path: Option<PathBuf> = None;
    let mut ssh_config_path: Option<PathBuf> = None;
    let mut confined = false;

    while let Some(arg) = iter.next() {
        if arg == "--connection-epoch" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --connection-epoch".to_owned())?;
            connection_epoch = parse_epoch(&val)?;
        } else if let Some(val) = arg.strip_prefix("--connection-epoch=") {
            connection_epoch = parse_epoch(val)?;
        } else if arg == "--workspace-dir" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --workspace-dir".to_owned())?;
            workspace_dir = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--workspace-dir=") {
            workspace_dir = Some(PathBuf::from(val));
        } else if arg == "--known-hosts" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --known-hosts".to_owned())?;
            known_hosts_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--known-hosts=") {
            known_hosts_path = Some(PathBuf::from(val));
        } else if arg == "--ssh-config" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --ssh-config".to_owned())?;
            ssh_config_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--ssh-config=") {
            ssh_config_path = Some(PathBuf::from(val));
        } else if arg == "--confined" {
            confined = true;
        } else {
            return Err(format!("unknown argument `{arg}`"));
        }
    }

    let workspace_dir = match workspace_dir {
        Some(dir) => dir,
        None => env::current_dir()
            .map_err(|error| format!("failed to determine current directory: {error}"))?,
    };

    Ok(CliOptions {
        connection_epoch,
        workspace_dir,
        known_hosts_path,
        ssh_config_path,
        confined,
    })
}

fn parse_epoch(raw: &str) -> Result<ConnectionEpoch, String> {
    let val: u64 = raw
        .parse()
        .map_err(|error| format!("invalid --connection-epoch `{raw}`: {error}"))?;
    if val == 0 {
        return Err("--connection-epoch must be >= 1".to_owned());
    }
    Ok(ConnectionEpoch::new(val))
}

fn main() -> ExitCode {
    let opts = match parse_cli_args(env::args()) {
        Ok(options) => options,
        Err(msg) => {
            eprintln!("oms-tool-ssh: {msg}");
            return ExitCode::from(2);
        }
    };

    let kh_file = opts
        .known_hosts_path
        .clone()
        .unwrap_or_else(|| opts.workspace_dir.join(".oms_known_hosts"));

    let known_hosts = if let Some(path) = &opts.known_hosts_path {
        let raw = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(err) => {
                eprintln!(
                    "oms-tool-ssh: failed reading --known-hosts `{}`: {err}",
                    path.display()
                );
                return ExitCode::FAILURE;
            }
        };
        match KnownHostsStore::parse_known_hosts(&raw) {
            Ok(store) => store,
            Err(err) => {
                eprintln!("oms-tool-ssh: invalid known_hosts file: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        KnownHostsStore::new()
    };

    let mode = if opts.confined {
        OpenSshExecutionMode::OsConfined
    } else {
        OpenSshExecutionMode::CleanEnvProcess
    };
    let builder = OpenSshCommandBuilder::new("/usr/bin/ssh", kh_file);
    let transport = Arc::new(ConfinedOpenSshTransport::new(
        builder,
        opts.workspace_dir.clone(),
        mode,
    ));

    let mut config = SshToolConfig::new(opts.workspace_dir)
        .with_known_hosts(known_hosts)
        .with_transport(transport);

    if let Some(cfg_path) = &opts.ssh_config_path {
        let raw = match std::fs::read_to_string(cfg_path) {
            Ok(text) => text,
            Err(err) => {
                eprintln!(
                    "oms-tool-ssh: failed reading --ssh-config `{}`: {err}",
                    cfg_path.display()
                );
                return ExitCode::FAILURE;
            }
        };
        match SshConfigFile::parse(&raw, ConfigTrustLevel::TrustedUser) {
            Ok(parsed) => {
                config = config.with_ssh_config(parsed);
            }
            Err(err) => {
                eprintln!("oms-tool-ssh: invalid ssh_config: {err}");
                return ExitCode::FAILURE;
            }
        }
    }

    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("oms-tool-ssh: failed to build Tokio runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    let result = rt.block_on(serve_tool_stdio(config, opts.connection_epoch));
    rt.shutdown_timeout(Duration::from_millis(250));

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("oms-tool-ssh: RPC server exited with error: {err}");
            ExitCode::FAILURE
        }
    }
}
