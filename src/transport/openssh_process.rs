//! Transport that runs the OpenSSH client binary, in a clean environment or confined by the OS.

use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{Mutex, MutexGuard},
    time::Duration,
};

use async_trait::async_trait;
use oms_confinement::{
    CaptureEnd, CapturedOutput, ConfinementPolicy, StdioConfig, capture_output, spawn_clean_env,
    spawn_confined_with_stdio,
};
use oms_sdk::CancelSignal;

use super::{
    openssh_command::{BuiltOpenSshCommand, OpenSshCommandBuilder},
    ssh_transport::{SshExecOutcome, SshTransport},
};
use crate::{
    auth::AuthMethod, endpoint::SshEndpoint, error::SshError, host_info::SshHostInfo,
    known_hosts::PresentedHostKey, security::SshPortForward,
};

/// Execution confinement mode for [`ConfinedOpenSshTransport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OpenSshExecutionMode {
    #[default]
    CleanEnvProcess,
    OsConfined,
}

/// Real OpenSSH binary subprocess transport using [`OpenSshCommandBuilder`].
///
/// It cannot use key or password handles or open port forwards, and returns an error for them.
pub struct ConfinedOpenSshTransport {
    builder: OpenSshCommandBuilder,
    mode: OpenSshExecutionMode,
    workspace_dir: PathBuf,
    known_hosts_keys: Mutex<BTreeMap<(String, u16), PresentedHostKey>>,
}

impl ConfinedOpenSshTransport {
    pub fn new(
        builder: OpenSshCommandBuilder,
        workspace_dir: impl Into<PathBuf>,
        mode: OpenSshExecutionMode,
    ) -> Self {
        Self {
            builder,
            mode,
            workspace_dir: workspace_dir.into(),
            known_hosts_keys: Mutex::new(BTreeMap::new()),
        }
    }

    #[expect(
        clippy::expect_used,
        reason = "the lock is only poisoned if an earlier holder panicked"
    )]
    fn lock_host_keys(&self) -> MutexGuard<'_, BTreeMap<(String, u16), PresentedHostKey>> {
        self.known_hosts_keys.lock().expect("mutex not poisoned")
    }

    pub fn register_scanned_host_key(
        &self,
        host: impl Into<String>,
        port: u16,
        key: PresentedHostKey,
    ) {
        self.lock_host_keys()
            .insert((host.into().to_ascii_lowercase(), port), key);
    }

    async fn spawn_and_capture(
        &self,
        built: &BuiltOpenSshCommand,
        timeout: Duration,
        max_output_bytes: usize,
        cancel: &mut CancelSignal,
    ) -> Result<SshExecOutcome, SshError> {
        match self.mode {
            OpenSshExecutionMode::CleanEnvProcess => {
                let child = spawn_clean_env(
                    &built.program,
                    &built.args,
                    Some(&self.workspace_dir),
                    &built.clean_env,
                    StdioConfig::NullStdinPipedOutputs,
                )
                .map_err(|error| {
                    SshError::Transport(format!("failed spawning ssh client: {error}"))
                })?;
                let captured = capture_output(child, timeout, max_output_bytes, cancel.cancelled())
                    .await
                    .map_err(|error| SshError::Transport(format!("ssh wait failed: {error}")))?;
                exec_outcome(&captured, "SSH command cancelled")
            }
            OpenSshExecutionMode::OsConfined => {
                let policy = ConfinementPolicy::new(&built.program, "oms-tool-ssh")
                    .with_read_only_path(&self.workspace_dir)
                    .with_working_dir(&self.workspace_dir)
                    .with_allowed_env(built.clean_env.clone())
                    .with_allow_network(true)
                    .with_allow_subprocess(false);
                let child = spawn_confined_with_stdio(
                    &policy,
                    built.args.iter().map(String::as_str),
                    StdioConfig::NullStdinPipedOutputs,
                )
                .map_err(|error| {
                    SshError::CapabilityDenied(format!("confined ssh spawn failed: {error}"))
                })?;
                let captured = capture_output(child, timeout, max_output_bytes, cancel.cancelled())
                    .await
                    .map_err(|error| {
                        SshError::Transport(format!("confined ssh wait failed: {error}"))
                    })?;
                exec_outcome(&captured, "confined SSH command cancelled")
            }
        }
    }
}

fn exec_outcome(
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

/// Without this check `ssh` would run without the handle and try its default identity files.
fn refuse_secret_handle(auth: &AuthMethod) -> Result<(), SshError> {
    if auth.secret_handle().is_some() {
        return Err(SshError::InvalidArgument(
            "the OpenSSH transport cannot use a key handle, a password handle or an ssh_config `IdentityFile`"
                .to_owned(),
        ));
    }
    Ok(())
}

#[async_trait]
impl SshTransport for ConfinedOpenSshTransport {
    async fn fetch_host_key(&self, endpoint: &SshEndpoint) -> Result<PresentedHostKey, SshError> {
        let key = self
            .lock_host_keys()
            .get(&(endpoint.host.to_ascii_lowercase(), endpoint.port))
            .cloned();
        key.ok_or_else(|| SshError::UnknownHostKey {
            host: endpoint.host.clone(),
            port: endpoint.port,
        })
    }

    async fn open_connection(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        _compat: bool,
    ) -> Result<SshHostInfo, SshError> {
        refuse_secret_handle(auth)?;
        let built = self
            .builder
            .build(endpoint, auth, &[], None, Some("uname -s"))?;
        let mut cancel = CancelSignal::never();
        let outcome = self
            .spawn_and_capture(&built, Duration::from_secs(15), 4096, &mut cancel)
            .await?;
        if outcome.exit_code != Some(0) {
            return Err(SshError::Transport(format!(
                "ssh probe failed (exit {:?}): {}",
                outcome.exit_code,
                outcome.stderr.trim()
            )));
        }
        let os_lower = outcome.stdout.trim().to_ascii_lowercase();
        let os = if os_lower.contains("darwin") {
            "macos"
        } else if os_lower.contains("windows") || os_lower.contains("mingw") {
            "windows"
        } else {
            "linux"
        };
        Ok(SshHostInfo {
            os: os.to_owned(),
            shell: "bash".to_owned(),
            compat_enabled: false,
            compat_shell: None,
        })
    }

    async fn start_forward(
        &self,
        _endpoint: &SshEndpoint,
        forward: &SshPortForward,
    ) -> Result<(), SshError> {
        Err(SshError::InvalidArgument(format!(
            "the OpenSSH transport cannot open port forwards; `{} {}` was not started",
            forward.flag, forward.spec
        )))
    }

    async fn stop_forward(
        &self,
        _endpoint: &SshEndpoint,
        _forward: &SshPortForward,
    ) -> Result<(), SshError> {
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
        refuse_secret_handle(auth)?;
        let built = self
            .builder
            .build(endpoint, auth, &[], None, Some(command))?;
        self.spawn_and_capture(&built, timeout, max_output_bytes, cancel)
            .await
    }

    async fn close_connection(&self, _endpoint: &SshEndpoint) -> Result<(), SshError> {
        Ok(())
    }
}
