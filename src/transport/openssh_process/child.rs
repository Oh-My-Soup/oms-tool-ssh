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
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    task::JoinHandle,
};

use crate::{
    auth::AuthMethod, credential_broker::EphemeralCredentialGuard, endpoint::SshEndpoint,
    error::SshError, known_hosts::PresentedHostKey, security::SshPortForward,
    transport::ssh_transport::SshExecOutcome,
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
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort process-tree termination during teardown; child may have already exited"
                )]
                let _ = tree.kill().await;
            }
            Self::Confined(child) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort confined process-tree termination during teardown; child may have already exited"
                )]
                let _ = child.kill_tree().await;
            }
        }
    }
}

/// Continuously drains stdout and stderr pipes of a long-lived dedicated `ssh -N` tunnel process
/// so kernel pipe buffers can never fill and deadlock `write(2)` (while retaining up to
/// [`MAX_TUNNEL_DIAGNOSTIC_BYTES`] of initial stderr for startup-failure diagnostics).
pub(super) struct TunnelOutputDrains {
    stdout_task: Option<JoinHandle<()>>,
    stderr_task: Option<JoinHandle<String>>,
}

impl TunnelOutputDrains {
    pub(super) fn spawn(child: &mut SpawnedChild) -> Self {
        let stdout_task = child.take_stdout().map(|mut stdout| {
            tokio::spawn(async move {
                let mut sink = [0u8; 4096];
                while matches!(stdout.read(&mut sink).await, Ok(read) if read > 0) {}
            })
        });
        let stderr_task = child.take_stderr().map(|mut stderr| {
            tokio::spawn(async move {
                let mut captured = Vec::new();
                let mut chunk = [0u8; 4096];
                while let Ok(read) = stderr.read(&mut chunk).await {
                    if read == 0 {
                        break;
                    }
                    if captured.len() < MAX_TUNNEL_DIAGNOSTIC_BYTES {
                        let remaining = MAX_TUNNEL_DIAGNOSTIC_BYTES.saturating_sub(captured.len());
                        let take = read.min(remaining);
                        if let Some(slice) = chunk.get(..take) {
                            captured.extend_from_slice(slice);
                        }
                    }
                }
                String::from_utf8_lossy(&captured).trim().to_owned()
            })
        });
        Self {
            stdout_task,
            stderr_task,
        }
    }

    pub(super) fn abort(&mut self) {
        if let Some(handle) = self.stdout_task.take() {
            handle.abort();
        }
        if let Some(handle) = self.stderr_task.take() {
            handle.abort();
        }
    }

    pub(super) async fn collect_stderr_on_exit(&mut self) -> String {
        if let Some(handle) = self.stdout_task.take() {
            handle.abort();
        }
        let Some(mut stderr_handle) = self.stderr_task.take() else {
            return String::new();
        };
        match tokio::time::timeout(Duration::from_millis(200), &mut stderr_handle).await {
            Ok(Ok(text)) => text,
            Ok(Err(_)) => String::new(),
            Err(_) => {
                stderr_handle.abort();
                String::new()
            }
        }
    }
}

impl Drop for TunnelOutputDrains {
    fn drop(&mut self) {
        if let Some(handle) = self.stdout_task.take() {
            handle.abort();
        }
        if let Some(handle) = self.stderr_task.take() {
            handle.abort();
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
        output_drains: TunnelOutputDrains,
    },
}

pub(super) struct ActiveTunnel {
    pub(super) endpoint: SshEndpoint,
    pub(super) auth: AuthMethod,
    pub(super) proxy_jump: Vec<SshEndpoint>,
    pub(super) forward: SshPortForward,
    pub(super) kind: TunnelKind,
}

#[derive(Default)]
pub(super) struct ExtraConfinementAccess<'a> {
    pub(super) read_only_dirs: Vec<&'a Path>,
    pub(super) executable_files: Vec<&'a Path>,
    pub(super) allow_subprocess: bool,
}

pub(crate) struct SpawnedShellProcessChild {
    child: SpawnedChild,
    /// Continuously drains the child's piped `stderr` so OpenSSH warnings, banners, or keepalive
    /// diagnostics exceeding the OS pipe buffer (16-64 KiB) can never deadlock `write(2)`.
    stderr_drain: Option<JoinHandle<()>>,
}

impl SpawnedShellProcessChild {
    pub(super) fn new(mut child: SpawnedChild) -> Self {
        let stderr_drain = child.take_stderr().map(|mut stderr| {
            tokio::spawn(async move {
                let mut sink = [0u8; 4096];
                while matches!(stderr.read(&mut sink).await, Ok(read) if read > 0) {}
            })
        });
        Self {
            child,
            stderr_drain,
        }
    }

    pub(crate) async fn kill_tree(&mut self) {
        self.child.kill_tree().await;
        if let Some(handle) = self.stderr_drain.take() {
            handle.abort();
        }
    }
}

impl Drop for SpawnedShellProcessChild {
    fn drop(&mut self) {
        if let Some(handle) = self.stderr_drain.take() {
            handle.abort();
        }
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
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort stdin delivery; child may close stdin or exit early before reading all bytes"
        )]
        let _ = stdin.write_all(stdin_bytes).await;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort EOF signaling on child stdin pipe after write"
        )]
        let _ = stdin.shutdown().await;
        drop(stdin);
    };
    tokio::pin!(write_fut);

    tokio::select! {
        biased;
        res = &mut capture_fut => res,
        () = &mut write_fut => capture_fut.await,
    }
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
