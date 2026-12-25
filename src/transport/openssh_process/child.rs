//! Subprocess wrappers, tunnel process state, bounded I/O capture with optional piped stdin,
//! and `ssh-keyscan` parsing for [`super::ConfinedOpenSshTransport`].

use std::{
    io,
    path::{Path, PathBuf},
    process::ExitStatus,
    time::Duration,
};

use oms_confinement::{CaptureEnd, CapturedOutput, ConfinedChild, ProcessTree, capture_output};
use oms_sdk::CancelSignal;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use crate::{
    credential_broker::EphemeralCredentialGuard, error::SshError, known_hosts::PresentedHostKey,
    security::SshPortForward, transport::ssh_transport::SshExecOutcome,
};

/// Maximum stderr bytes drained when diagnosing a prematurely exited tunnel process.
pub(super) const MAX_TUNNEL_DIAGNOSTIC_BYTES: usize = 4096;

pub(super) enum SpawnedChild {
    CleanEnv(ProcessTree),
    Confined(ConfinedChild),
}

impl SpawnedChild {
    pub(super) fn take_stdin(&mut self) -> Option<tokio::process::ChildStdin> {
        match self {
            Self::CleanEnv(tree) => tree.take_stdin(),
            Self::Confined(child) => child.take_stdin(),
        }
    }

    pub(super) fn take_stdout(&mut self) -> Option<tokio::process::ChildStdout> {
        match self {
            Self::CleanEnv(tree) => tree.take_stdout(),
            Self::Confined(child) => child.take_stdout(),
        }
    }

    pub(super) fn take_stderr(&mut self) -> Option<tokio::process::ChildStderr> {
        match self {
            Self::CleanEnv(tree) => tree.take_stderr(),
            Self::Confined(child) => child.take_stderr(),
        }
    }

    pub(super) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        match self {
            Self::CleanEnv(tree) => tree.try_wait(),
            Self::Confined(child) => child.try_wait(),
        }
    }

    pub(super) async fn wait(&mut self) -> io::Result<ExitStatus> {
        match self {
            Self::CleanEnv(tree) => tree.wait().await,
            Self::Confined(child) => child.wait().await,
        }
    }

    pub(super) async fn kill_tree(&mut self) {
        match self {
            Self::CleanEnv(tree) => {
                drop(tree.kill().await);
            }
            Self::Confined(child) => {
                drop(child.kill_tree().await);
            }
        }
    }
}

pub(super) enum TunnelKind {
    ControlMasterManaged {
        socket_path: PathBuf,
    },
    DedicatedProcess {
        child: Box<SpawnedChild>,
        credential_guard: Option<EphemeralCredentialGuard>,
    },
}

pub(super) struct ActiveTunnel {
    pub(super) forward: SshPortForward,
    pub(super) kind: TunnelKind,
}

#[derive(Default)]
pub(super) struct ExtraConfinementAccess<'a> {
    pub(super) read_only_dirs: Vec<&'a Path>,
    pub(super) read_write_dirs: Vec<&'a Path>,
    pub(super) executable_files: Vec<&'a Path>,
    pub(super) allow_subprocess: bool,
}

pub(crate) struct SpawnedShellProcessChild {
    child: SpawnedChild,
}

impl SpawnedShellProcessChild {
    pub(super) fn new(child: SpawnedChild) -> Self {
        Self { child }
    }

    pub(crate) async fn kill_tree(&mut self) {
        self.child.kill_tree().await;
    }
}

pub(crate) struct SpawnedShellProcess {
    pub(crate) child: SpawnedShellProcessChild,
    pub(crate) stdin: tokio::process::ChildStdin,
    pub(crate) stdout: tokio::process::ChildStdout,
}

pub(super) async fn capture_with_optional_stdin<C: AsMut<ProcessTree>>(
    child: C,
    piped_stdin: Option<tokio::process::ChildStdin>,
    stdin_bytes: &[u8],
    timeout: Duration,
    max_output_bytes: usize,
    cancel: &mut CancelSignal,
) -> io::Result<CapturedOutput> {
    let Some(mut stdin) = piped_stdin else {
        return capture_output(child, timeout, max_output_bytes, cancel.cancelled()).await;
    };

    let capture_fut = capture_output(child, timeout, max_output_bytes, cancel.cancelled());
    tokio::pin!(capture_fut);

    let write_fut = async move {
        drop(stdin.write_all(stdin_bytes).await);
        drop(stdin.shutdown().await);
        drop(stdin);
    };
    tokio::pin!(write_fut);

    tokio::select! {
        biased;
        res = &mut capture_fut => res,
        () = &mut write_fut => capture_fut.await,
    }
}

pub(super) async fn drain_bounded_stderr(stderr: Option<tokio::process::ChildStderr>) -> String {
    let Some(err_pipe) = stderr else {
        return String::new();
    };
    let mut buf = Vec::new();
    let mut limited = err_pipe.take(MAX_TUNNEL_DIAGNOSTIC_BYTES as u64);
    drop(tokio::time::timeout(Duration::from_millis(200), limited.read_to_end(&mut buf)).await);
    String::from_utf8_lossy(&buf).trim().to_owned()
}

pub(super) fn exec_outcome(
    captured: &CapturedOutput,
    cancelled_text: &str,
) -> Result<SshExecOutcome, SshError> {
    let (exit_code, timed_out) = match captured.end {
        CaptureEnd::Exited { status, .. } => (status.code(), false),
        CaptureEnd::TimedOut => (None, true),
        CaptureEnd::Cancelled => return Err(SshError::Cancelled(cancelled_text.to_owned())),
    };
    Ok(SshExecOutcome {
        exit_code,
        stdout: String::from_utf8_lossy(&captured.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&captured.stderr).into_owned(),
        timed_out,
        truncated: captured.truncated,
    })
}

/// Lines that are comments or have a key type that is not supported are skipped.
pub(super) fn parse_keyscan_output(output: &str) -> Vec<PresentedHostKey> {
    output
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| {
            let mut fields = line.split_whitespace().skip(1);
            PresentedHostKey::from_openssh_base64(fields.next()?, fields.next()?).ok()
        })
        .collect()
}
