//! Transport that runs the OpenSSH client binary, in a clean environment or confined by the OS.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
    time::Duration,
};

use async_trait::async_trait;
use oms_confinement::{
    CHILD_LOCALE, CaptureEnd, CapturedOutput, ConfinementPolicy, StdioConfig, capture_output,
    spawn_clean_env, spawn_confined_with_stdio,
};
use oms_sdk::CancelSignal;

use super::{
    installed_client::keyscan_program,
    openssh_command::{BuiltOpenSshCommand, OpenSshCommandBuilder},
    ssh_transport::{SshExecOutcome, SshTransport},
};
use crate::{
    auth::AuthMethod,
    endpoint::SshEndpoint,
    error::SshError,
    host_info::SshHostInfo,
    known_hosts::PresentedHostKey,
    security::{SshPortForward, validate_ssh_host},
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
    keyscan_program: Option<PathBuf>,
    known_hosts_keys: Mutex<BTreeMap<(String, u16), PresentedHostKey>>,
    /// Keys from the last scan of each host.
    scanned_keys: Mutex<BTreeMap<(String, u16), ScannedKeys>>,
}

struct ScannedKeys {
    keys: Vec<PresentedHostKey>,
    /// `ssh` has logged in since the scan. It compares the key with `known_hosts` on every
    /// connection, so an open session needs no second scan.
    connected: bool,
}

fn host_id(endpoint: &SshEndpoint) -> (String, u16) {
    (endpoint.host.to_ascii_lowercase(), endpoint.port)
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
            keyscan_program: None,
            known_hosts_keys: Mutex::new(BTreeMap::new()),
            scanned_keys: Mutex::new(BTreeMap::new()),
        }
    }

    /// Ask servers for their host keys with this `ssh-keyscan` program. Without it only hosts with
    /// a registered key can be used.
    pub fn with_keyscan_program(mut self, program: impl Into<PathBuf>) -> Self {
        self.keyscan_program = Some(program.into());
        self
    }

    /// Like [`Self::with_keyscan_program`], with the program that belongs to the installed client.
    pub fn with_installed_keyscan(self) -> Self {
        self.with_keyscan_program(keyscan_program())
    }

    #[expect(
        clippy::expect_used,
        reason = "the lock is only poisoned if an earlier holder panicked"
    )]
    fn lock_scanned_keys(&self) -> MutexGuard<'_, BTreeMap<(String, u16), ScannedKeys>> {
        self.scanned_keys.lock().expect("mutex not poisoned")
    }

    async fn scan_host_keys(
        &self,
        program: &Path,
        endpoint: &SshEndpoint,
    ) -> Result<Vec<PresentedHostKey>, SshError> {
        let built = BuiltOpenSshCommand {
            program: program.to_owned(),
            args: vec![
                "-T".to_owned(),
                "10".to_owned(),
                "-p".to_owned(),
                endpoint.port.to_string(),
                "--".to_owned(),
                validate_ssh_host(&endpoint.host)?,
            ],
            clean_env: vec![("LC_ALL".to_owned(), CHILD_LOCALE.to_owned())],
        };
        let outcome = self
            .spawn_and_capture(
                &built,
                Duration::from_secs(20),
                64 * 1024,
                &mut CancelSignal::never(),
            )
            .await?;
        let keys = parse_keyscan_output(&outcome.stdout);
        if keys.is_empty() {
            return Err(SshError::Transport(format!(
                "`{}:{}` sent no usable host key: {}",
                endpoint.host,
                endpoint.port,
                outcome.stderr.trim()
            )));
        }
        Ok(keys)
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

/// Lines that are comments or have a key type that is not supported are skipped.
fn parse_keyscan_output(output: &str) -> Vec<PresentedHostKey> {
    output
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| {
            let mut fields = line.split_whitespace().skip(1);
            PresentedHostKey::from_openssh_base64(fields.next()?, fields.next()?).ok()
        })
        .collect()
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
        self.fetch_host_keys(endpoint)
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| SshError::UnknownHostKey {
                host: endpoint.host.clone(),
                port: endpoint.port,
            })
    }

    async fn fetch_host_keys(
        &self,
        endpoint: &SshEndpoint,
    ) -> Result<Vec<PresentedHostKey>, SshError> {
        let id = host_id(endpoint);
        if let Some(key) = self.lock_host_keys().get(&id) {
            return Ok(vec![key.clone()]);
        }
        let Some(program) = &self.keyscan_program else {
            return Ok(Vec::new());
        };
        let known = self
            .lock_scanned_keys()
            .get(&id)
            .filter(|scan| scan.connected)
            .map(|scan| scan.keys.clone());
        if let Some(keys) = known {
            return Ok(keys);
        }
        let keys = self.scan_host_keys(program, endpoint).await?;
        self.lock_scanned_keys().insert(
            id,
            ScannedKeys {
                keys: keys.clone(),
                connected: false,
            },
        );
        Ok(keys)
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
        if let Some(scan) = self.lock_scanned_keys().get_mut(&host_id(endpoint)) {
            scan.connected = true;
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

    async fn close_connection(&self, endpoint: &SshEndpoint) -> Result<(), SshError> {
        self.lock_scanned_keys().remove(&host_id(endpoint));
        Ok(())
    }
}
