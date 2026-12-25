//! Deterministic mock transport for offline tests, changed host-key simulation, and virtual
//! remote POSIX filesystem CAS file transfers.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use async_trait::async_trait;
use base64::Engine as _;
use oms_contracts::ContentDigest;
use oms_sdk::CancelSignal;

use super::ssh_transport::{SshExecOutcome, SshTransport};
use crate::{
    auth::AuthMethod,
    endpoint::SshEndpoint,
    error::SshError,
    file_transfer::{EXIT_CAS_MISMATCH, EXIT_DIRECTORY, EXIT_MISSING, EXIT_SPECIAL, EXIT_SYMLINK},
    host_info::SshHostInfo,
    known_hosts::PresentedHostKey,
    security::SshPortForward,
};

#[derive(Clone)]
enum MockFsNode {
    File(Vec<u8>),
    Directory,
    Symlink(String),
    Special,
}

#[derive(Clone)]
struct MockVirtualFs {
    home_dir: String,
    nodes: BTreeMap<String, MockFsNode>,
}

impl Default for MockVirtualFs {
    fn default() -> Self {
        let mut nodes = BTreeMap::new();
        nodes.insert("/".to_owned(), MockFsNode::Directory);
        Self {
            home_dir: "/home/user".to_owned(),
            nodes,
        }
    }
}

impl MockVirtualFs {
    fn ensure_parents(&mut self, abs_path: &str) {
        let mut current = String::new();
        let parts: Vec<&str> = abs_path
            .split('/')
            .filter(|segment| !segment.is_empty())
            .collect();
        if parts.len() <= 1 {
            return;
        }
        for segment in parts
            .get(..parts.len().saturating_sub(1))
            .unwrap_or_default()
        {
            current.push('/');
            current.push_str(segment);
            self.nodes
                .entry(current.clone())
                .or_insert(MockFsNode::Directory);
        }
    }

    fn execute_transfer_script(&mut self, script: &str, stdin: &[u8]) -> Option<SshExecOutcome> {
        if script.contains(r#"printf '\000%s\000' "$HOME""#) {
            return Some(SshExecOutcome {
                exit_code: Some(0),
                stdout: format!("\0{}\0", self.home_dir),
                stderr: String::new(),
                timed_out: false,
                truncated: false,
            });
        }

        let target_path = extract_single_quoted_var(script, "p=")?;

        if script.contains("printf 'symlink\\n'") && script.contains("printf 'missing\\n'") {
            return Some(self.handle_stat(&target_path));
        }

        if script.contains("head -c ") && script.contains("base64") {
            let reject_symlinks = script.contains(&format!("exit {EXIT_SYMLINK}"));
            let max_bytes = extract_head_c_limit(script)?;
            return Some(self.handle_read(&target_path, max_bytes, reject_symlinks));
        }

        if script.contains(&format!("exit {EXIT_CAS_MISMATCH}")) {
            let expected_hex = extract_single_quoted_var(script, "\"$h\" != ")?;
            return Some(self.handle_cas_edit(&target_path, &expected_hex, stdin));
        }

        if script.contains("mv -- \"$t\" \"$p\"") {
            return Some(self.handle_write(&target_path, stdin));
        }

        if script.contains("printf '%s\\t%s\\n'") {
            return Some(self.handle_list_dir(&target_path));
        }

        None
    }

    fn handle_stat(&self, path: &str) -> SshExecOutcome {
        let stdout = match self.nodes.get(path) {
            None => "missing\n".to_owned(),
            Some(MockFsNode::Directory) => "directory\n".to_owned(),
            Some(MockFsNode::Special) => "special\n".to_owned(),
            Some(MockFsNode::Symlink(target)) => format!("symlink\n{target}\n"),
            Some(MockFsNode::File(bytes)) => {
                let digest = ContentDigest::sha256_of(bytes);
                format!("file\n{}\n{}\n", bytes.len(), digest.as_hex())
            }
        };
        SshExecOutcome {
            exit_code: Some(0),
            stdout,
            stderr: String::new(),
            timed_out: false,
            truncated: false,
        }
    }

    fn handle_read(&self, path: &str, max_bytes: usize, reject_symlinks: bool) -> SshExecOutcome {
        match self.nodes.get(path) {
            None => exit_outcome(EXIT_MISSING, String::new()),
            Some(MockFsNode::Symlink(target)) if reject_symlinks => {
                exit_outcome(EXIT_SYMLINK, format!("{target}\n"))
            }
            Some(MockFsNode::Symlink(target)) => self.handle_read(target, max_bytes, false),
            Some(MockFsNode::Directory) => exit_outcome(EXIT_DIRECTORY, String::new()),
            Some(MockFsNode::Special) => exit_outcome(EXIT_SPECIAL, String::new()),
            Some(MockFsNode::File(bytes)) => {
                let slice = bytes.get(..bytes.len().min(max_bytes)).unwrap_or_default();
                let encoded = base64::engine::general_purpose::STANDARD.encode(slice);
                exit_outcome(0, format!("{encoded}\n"))
            }
        }
    }

    fn handle_write(&mut self, path: &str, content: &[u8]) -> SshExecOutcome {
        match self.nodes.get(path) {
            Some(MockFsNode::Directory) => return exit_outcome(EXIT_DIRECTORY, String::new()),
            Some(MockFsNode::Special) => return exit_outcome(EXIT_SPECIAL, String::new()),
            Some(MockFsNode::Symlink(target))
                if matches!(self.nodes.get(target), Some(MockFsNode::Directory)) =>
            {
                return exit_outcome(EXIT_DIRECTORY, String::new());
            }
            _ => {}
        }
        self.ensure_parents(path);
        self.nodes
            .insert(path.to_owned(), MockFsNode::File(content.to_vec()));
        exit_outcome(0, String::new())
    }

    fn handle_cas_edit(
        &mut self,
        path: &str,
        expected_hex: &str,
        new_content: &[u8],
    ) -> SshExecOutcome {
        match self.nodes.get(path) {
            None => return exit_outcome(EXIT_MISSING, String::new()),
            Some(MockFsNode::Symlink(target)) => {
                return exit_outcome(EXIT_SYMLINK, format!("{target}\n"));
            }
            Some(MockFsNode::Directory) => return exit_outcome(EXIT_DIRECTORY, String::new()),
            Some(MockFsNode::Special) => return exit_outcome(EXIT_SPECIAL, String::new()),
            Some(MockFsNode::File(existing)) => {
                let current_hex = ContentDigest::sha256_of(existing).as_hex().to_owned();
                if current_hex != expected_hex {
                    return exit_outcome(EXIT_CAS_MISMATCH, format!("{current_hex}\n"));
                }
            }
        }
        self.nodes
            .insert(path.to_owned(), MockFsNode::File(new_content.to_vec()));
        exit_outcome(0, String::new())
    }

    fn handle_list_dir(&self, path: &str) -> SshExecOutcome {
        match self.nodes.get(path) {
            None => return exit_outcome(EXIT_MISSING, String::new()),
            Some(MockFsNode::Directory) => {}
            Some(_) => return exit_outcome(EXIT_SPECIAL, String::new()),
        }
        let prefix = if path == "/" {
            "/".to_owned()
        } else {
            format!("{}/", path.trim_end_matches('/'))
        };
        let mut out = String::new();
        for (node_path, node) in &self.nodes {
            if let Some(tail) = node_path.strip_prefix(&prefix) {
                if !tail.is_empty() && !tail.contains('/') {
                    let kind = match node {
                        MockFsNode::File(_) => "file",
                        MockFsNode::Directory => "directory",
                        MockFsNode::Symlink(_) => "symlink",
                        MockFsNode::Special => "special",
                    };
                    out.push_str(kind);
                    out.push('\t');
                    out.push_str(tail);
                    out.push('\n');
                }
            }
        }
        exit_outcome(0, out)
    }
}

fn exit_outcome(code: i32, stdout: String) -> SshExecOutcome {
    SshExecOutcome {
        exit_code: Some(code),
        stdout,
        stderr: String::new(),
        timed_out: false,
        truncated: false,
    }
}

fn unwrap_posix_sh_c(command: &str) -> Option<String> {
    let inner = command.strip_prefix("sh -c '")?.strip_suffix('\'')?;
    Some(inner.replace("'\\''", "'"))
}

fn extract_single_quoted_var(script: &str, prefix: &str) -> Option<String> {
    let start = script.find(prefix)?.saturating_add(prefix.len());
    let rest = script.get(start..)?.strip_prefix('\'')?;
    let mut out = String::new();
    let mut rem = rest;
    loop {
        if let Some(after_esc) = rem.strip_prefix("'\\''") {
            out.push('\'');
            rem = after_esc;
            continue;
        }
        if rem.starts_with('\'') {
            return Some(out);
        }
        let ch = rem.chars().next()?;
        out.push(ch);
        rem = rem.get(ch.len_utf8()..)?;
    }
}

fn extract_head_c_limit(script: &str) -> Option<usize> {
    let start = script.find("head -c ")?.saturating_add("head -c ".len());
    let tail = script.get(start..)?;
    let end = tail
        .find(|ch: char| !ch.is_ascii_digit())
        .unwrap_or(tail.len());
    tail.get(..end)?.parse().ok()
}

#[derive(Clone)]
struct MockHostEntry {
    host_key: PresentedHostKey,
    host_info: SshHostInfo,
    canned_commands: BTreeMap<String, SshExecOutcome>,
    virtual_fs: Option<MockVirtualFs>,
}

#[derive(Clone, Copy)]
struct MockExecRequest<'a> {
    command: &'a str,
    stdin: &'a [u8],
    proxy_jump: &'a [SshEndpoint],
}

/// Recorded remote command execution audit entry on [`MockSshTransport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedSshExec {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub auth_kind: String,
    pub command: String,
    pub proxy_jump: Vec<SshEndpoint>,
}

#[derive(Default)]
struct MockSshState {
    hosts: BTreeMap<(String, u16), MockHostEntry>,
    connected: BTreeMap<(String, u16), bool>,
    forwards: BTreeMap<(String, u16), Vec<SshPortForward>>,
    proxy_jumps: BTreeMap<(String, u16), Vec<SshEndpoint>>,
    exec_log: Vec<RecordedSshExec>,
}

/// Deterministic mock SSH server/transport supporting genuine RFC 8709 Ed25519 host-key
/// presentation, live MITM key-rotation simulation, OS/shell host-info probing (`linux/bash`,
/// `windows/bash (compat)`), port forwarding, remote command execution, and an optional virtual
/// remote POSIX filesystem for CAS file transfer tests.
#[derive(Default, Clone)]
pub struct MockSshTransport {
    state: Arc<Mutex<MockSshState>>,
}

impl MockSshTransport {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock_state(&self) -> MutexGuard<'_, MockSshState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Register a simulated SSH server at `(host, port)` presenting `host_key` and `host_info`.
    pub fn register_host(
        &self,
        host: impl Into<String>,
        port: u16,
        host_key: PresentedHostKey,
        host_info: SshHostInfo,
    ) {
        let key = (host.into().to_ascii_lowercase(), port);
        self.lock_state().hosts.insert(
            key,
            MockHostEntry {
                host_key,
                host_info,
                canned_commands: BTreeMap::new(),
                virtual_fs: None,
            },
        );
    }

    /// Simulate a MITM attacker or unexpected server host-key change on `(host, port)`.
    pub fn rotate_host_key(
        &self,
        host: impl Into<String>,
        port: u16,
        new_host_key: PresentedHostKey,
    ) {
        let key = (host.into().to_ascii_lowercase(), port);
        if let Some(entry) = self.lock_state().hosts.get_mut(&key) {
            entry.host_key = new_host_key;
        }
    }

    /// Configure a canned [`SshExecOutcome`] for an exact `command` on `(host, port)`.
    pub fn set_command_response(
        &self,
        host: impl Into<String>,
        port: u16,
        command: impl Into<String>,
        outcome: SshExecOutcome,
    ) {
        let key = (host.into().to_ascii_lowercase(), port);
        if let Some(entry) = self.lock_state().hosts.get_mut(&key) {
            entry.canned_commands.insert(command.into(), outcome);
        }
    }

    /// Enable the virtual remote POSIX filesystem on `(host, port)` with a custom `$HOME`.
    pub fn set_remote_home(&self, host: &str, port: u16, home_dir: impl Into<String>) {
        let key = (host.to_ascii_lowercase(), port);
        if let Some(entry) = self.lock_state().hosts.get_mut(&key) {
            let vfs = entry.virtual_fs.get_or_insert_with(MockVirtualFs::default);
            let home = home_dir.into();
            vfs.ensure_parents(&home);
            vfs.nodes.insert(home.clone(), MockFsNode::Directory);
            vfs.home_dir = home;
        }
    }

    /// Put a regular file into the host's virtual remote POSIX filesystem (auto-enables virtual FS).
    pub fn put_remote_file(&self, host: &str, port: u16, path: impl Into<String>, bytes: Vec<u8>) {
        let key = (host.to_ascii_lowercase(), port);
        if let Some(entry) = self.lock_state().hosts.get_mut(&key) {
            let vfs = entry.virtual_fs.get_or_insert_with(MockVirtualFs::default);
            let abs_path = path.into();
            vfs.ensure_parents(&abs_path);
            vfs.nodes.insert(abs_path, MockFsNode::File(bytes));
        }
    }

    /// Read back a regular file's bytes from the host's virtual remote POSIX filesystem.
    pub fn get_remote_file(&self, host: &str, port: u16, path: &str) -> Option<Vec<u8>> {
        let key = (host.to_ascii_lowercase(), port);
        let guard = self.lock_state();
        let vfs = guard.hosts.get(&key)?.virtual_fs.as_ref()?;
        match vfs.nodes.get(path)? {
            MockFsNode::File(bytes) => Some(bytes.clone()),
            _ => None,
        }
    }

    /// Create a directory in the host's virtual remote POSIX filesystem.
    pub fn put_remote_dir(&self, host: &str, port: u16, path: impl Into<String>) {
        let key = (host.to_ascii_lowercase(), port);
        if let Some(entry) = self.lock_state().hosts.get_mut(&key) {
            let vfs = entry.virtual_fs.get_or_insert_with(MockVirtualFs::default);
            let abs_path = path.into();
            vfs.ensure_parents(&abs_path);
            vfs.nodes.insert(abs_path, MockFsNode::Directory);
        }
    }

    /// Create a symbolic link in the host's virtual remote POSIX filesystem.
    pub fn put_remote_symlink(
        &self,
        host: &str,
        port: u16,
        path: impl Into<String>,
        target: impl Into<String>,
    ) {
        let key = (host.to_ascii_lowercase(), port);
        if let Some(entry) = self.lock_state().hosts.get_mut(&key) {
            let vfs = entry.virtual_fs.get_or_insert_with(MockVirtualFs::default);
            let abs_path = path.into();
            vfs.ensure_parents(&abs_path);
            vfs.nodes
                .insert(abs_path, MockFsNode::Symlink(target.into()));
        }
    }

    /// Create a special (non-regular) file node in the host's virtual remote POSIX filesystem.
    pub fn put_remote_special(&self, host: &str, port: u16, path: impl Into<String>) {
        let key = (host.to_ascii_lowercase(), port);
        if let Some(entry) = self.lock_state().hosts.get_mut(&key) {
            let vfs = entry.virtual_fs.get_or_insert_with(MockVirtualFs::default);
            let abs_path = path.into();
            vfs.ensure_parents(&abs_path);
            vfs.nodes.insert(abs_path, MockFsNode::Special);
        }
    }

    pub fn active_forwards(&self, host: &str, port: u16) -> Vec<SshPortForward> {
        self.lock_state()
            .forwards
            .get(&(host.to_ascii_lowercase(), port))
            .cloned()
            .unwrap_or_default()
    }

    pub fn proxy_jump_for(&self, host: &str, port: u16) -> Vec<SshEndpoint> {
        self.lock_state()
            .proxy_jumps
            .get(&(host.to_ascii_lowercase(), port))
            .cloned()
            .unwrap_or_default()
    }

    pub fn executed_commands(&self) -> Vec<RecordedSshExec> {
        self.lock_state().exec_log.clone()
    }

    fn execute_mock(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        request: MockExecRequest<'_>,
        max_output_bytes: usize,
        cancel: &CancelSignal,
    ) -> Result<SshExecOutcome, SshError> {
        let MockExecRequest {
            command,
            stdin,
            proxy_jump,
        } = request;
        if cancel.is_cancelled() {
            return Err(SshError::Cancelled(
                "mock SSH exec cancelled before dispatch".into(),
            ));
        }
        let mut guard = self.lock_state();
        let key = (endpoint.host.to_ascii_lowercase(), endpoint.port);
        if !guard.hosts.contains_key(&key) {
            return Err(SshError::Transport(format!(
                "mock SSH host `{}:{}` is unreachable",
                endpoint.host, endpoint.port
            )));
        }

        let recorded_jump = if proxy_jump.is_empty() {
            guard.proxy_jumps.get(&key).cloned().unwrap_or_default()
        } else {
            proxy_jump.to_vec()
        };
        guard.exec_log.push(RecordedSshExec {
            host: endpoint.host.clone(),
            port: endpoint.port,
            username: endpoint.username.clone(),
            auth_kind: auth.public_kind().to_owned(),
            command: command.to_owned(),
            proxy_jump: recorded_jump,
        });

        let entry = guard.hosts.get_mut(&key).ok_or_else(|| {
            SshError::Transport(format!(
                "mock SSH host `{}:{}` is unreachable",
                endpoint.host, endpoint.port
            ))
        })?;

        let mut outcome = if let Some(canned) = entry.canned_commands.get(command) {
            canned.clone()
        } else if let Some(vfs) = entry.virtual_fs.as_mut() {
            if let Some(script) = unwrap_posix_sh_c(command) {
                vfs.execute_transfer_script(&script, stdin)
                    .unwrap_or_else(|| SshExecOutcome {
                        exit_code: Some(0),
                        stdout: format!("exec-ok:{command}\n"),
                        stderr: String::new(),
                        timed_out: false,
                        truncated: false,
                    })
            } else {
                SshExecOutcome {
                    exit_code: Some(0),
                    stdout: format!("exec-ok:{command}\n"),
                    stderr: String::new(),
                    timed_out: false,
                    truncated: false,
                }
            }
        } else {
            SshExecOutcome {
                exit_code: Some(0),
                stdout: format!("exec-ok:{command}\n"),
                stderr: String::new(),
                timed_out: false,
                truncated: false,
            }
        };

        if outcome.stdout.len() > max_output_bytes {
            let boundary = outcome.stdout.floor_char_boundary(max_output_bytes);
            outcome.stdout.truncate(boundary);
            outcome.truncated = true;
        }
        Ok(outcome)
    }
}

#[async_trait]
impl SshTransport for MockSshTransport {
    async fn fetch_host_key(&self, endpoint: &SshEndpoint) -> Result<PresentedHostKey, SshError> {
        let guard = self.lock_state();
        let entry = guard
            .hosts
            .get(&(endpoint.host.to_ascii_lowercase(), endpoint.port))
            .ok_or_else(|| {
                SshError::Transport(format!(
                    "mock SSH host `{}:{}` is unreachable",
                    endpoint.host, endpoint.port
                ))
            })?;
        Ok(entry.host_key.clone())
    }

    fn set_proxy_jump(&self, endpoint: &SshEndpoint, hops: &[SshEndpoint]) {
        let mut guard = self.lock_state();
        let key = (endpoint.host.to_ascii_lowercase(), endpoint.port);
        if hops.is_empty() {
            guard.proxy_jumps.remove(&key);
        } else {
            guard.proxy_jumps.insert(key, hops.to_vec());
        }
    }

    async fn open_connection(
        &self,
        endpoint: &SshEndpoint,
        _auth: &AuthMethod,
        compat: bool,
    ) -> Result<SshHostInfo, SshError> {
        let mut guard = self.lock_state();
        let key = (endpoint.host.to_ascii_lowercase(), endpoint.port);
        let entry = guard.hosts.get(&key).ok_or_else(|| {
            SshError::Transport(format!(
                "mock SSH host `{}:{}` is unreachable",
                endpoint.host, endpoint.port
            ))
        })?;
        let mut info = entry.host_info.clone();
        if info.os == "windows" && !compat {
            info.compat_enabled = false;
        }
        guard.connected.insert(key, true);
        Ok(info)
    }

    async fn open_connection_with_proxy_jump(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        proxy_jump: &[SshEndpoint],
        compat: bool,
    ) -> Result<SshHostInfo, SshError> {
        self.set_proxy_jump(endpoint, proxy_jump);
        self.open_connection(endpoint, auth, compat).await
    }

    async fn start_forward(
        &self,
        endpoint: &SshEndpoint,
        forward: &SshPortForward,
    ) -> Result<(), SshError> {
        let mut guard = self.lock_state();
        let list = guard
            .forwards
            .entry((endpoint.host.to_ascii_lowercase(), endpoint.port))
            .or_default();
        if !list.contains(forward) {
            list.push(forward.clone());
        }
        Ok(())
    }

    async fn stop_forward(
        &self,
        endpoint: &SshEndpoint,
        forward: &SshPortForward,
    ) -> Result<(), SshError> {
        let mut guard = self.lock_state();
        if let Some(list) = guard
            .forwards
            .get_mut(&(endpoint.host.to_ascii_lowercase(), endpoint.port))
        {
            list.retain(|active| active != forward);
        }
        Ok(())
    }

    async fn exec_command(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        command: &str,
        _timeout: Duration,
        max_output_bytes: usize,
        cancel: &mut CancelSignal,
    ) -> Result<SshExecOutcome, SshError> {
        self.execute_mock(
            endpoint,
            auth,
            MockExecRequest {
                command,
                stdin: &[],
                proxy_jump: &[],
            },
            max_output_bytes,
            cancel,
        )
    }

    async fn exec_command_with_stdin(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        command: &str,
        stdin: &[u8],
        _timeout: Duration,
        max_output_bytes: usize,
        cancel: &mut CancelSignal,
    ) -> Result<SshExecOutcome, SshError> {
        self.execute_mock(
            endpoint,
            auth,
            MockExecRequest {
                command,
                stdin,
                proxy_jump: &[],
            },
            max_output_bytes,
            cancel,
        )
    }

    async fn exec_command_with_stdin_and_proxy_jump(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        command: &str,
        stdin: &[u8],
        proxy_jump: &[SshEndpoint],
        _timeout: Duration,
        max_output_bytes: usize,
        cancel: &mut CancelSignal,
    ) -> Result<SshExecOutcome, SshError> {
        self.execute_mock(
            endpoint,
            auth,
            MockExecRequest {
                command,
                stdin,
                proxy_jump,
            },
            max_output_bytes,
            cancel,
        )
    }

    async fn close_connection(&self, endpoint: &SshEndpoint) -> Result<(), SshError> {
        let mut guard = self.lock_state();
        let key = (endpoint.host.to_ascii_lowercase(), endpoint.port);
        guard.connected.remove(&key);
        guard.forwards.remove(&key);
        Ok(())
    }
}
