//! Content-addressed (`SHA-256`) remote file transfer API (`stat`, `read_cas`, `read_for_edit`,
//! `write`, `cas_edit`, `list_dir`) over `ssh://` and single-hop TRAMP (`/ssh:host:/path`)
//! locations for remote `oms-tool-files` & `oms-tool-edit` integration (R19, CS-34, CS-37).

use std::{
    collections::{BTreeMap, hash_map::RandomState},
    hash::{BuildHasher as _, Hasher as _},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::Engine as _;
use oms_contracts::{CapabilitySpec, ContentDigest};
use oms_sdk::CancelSignal;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::{
    auth::AuthMethod,
    endpoint::SshEndpoint,
    error::SshError,
    known_hosts::KnownHostsStore,
    security::{verify_network_connect_capability, verify_secret_use_capability},
    ssh_config::SshConfigFile,
    tramp::{TrampPath, validate_remote_path},
    transport::SshTransport,
    uri::ResolvedSshLocation,
};

/// Default maximum single-transfer byte size (2 MiB).
pub const DEFAULT_MAX_TRANSFER_BYTES: usize = 2 * 1024 * 1024;

/// Hard ceiling on single-transfer byte size (8 MiB, CS-37).
pub const MAX_TRANSFER_BYTES_CAP: usize = 8 * 1024 * 1024;

/// Default per-operation remote transfer timeout in milliseconds (30 seconds).
pub const DEFAULT_TRANSFER_TIMEOUT_MS: u64 = 30_000;

/// Maximum remote directory listing payload in bytes (1 MiB, CS-37).
pub const MAX_REMOTE_DIR_LIST_BYTES: usize = 1024 * 1024;

/// Reserved remote POSIX exit statuses matching `oh-my-soup/src/ssh/file-transfer.ts`.
pub(crate) const EXIT_CAS_MISMATCH: i32 = 65;
pub(crate) const EXIT_MISSING: i32 = 66;
pub(crate) const EXIT_SYMLINK: i32 = 81;
pub(crate) const EXIT_DIRECTORY: i32 = 82;
pub(crate) const EXIT_SPECIAL: i32 = 83;

static TMP_NONCE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Classification of a remote POSIX filesystem entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteFileKind {
    File,
    Directory,
    Symlink,
    Special,
    Missing,
}

/// Metadata returned by [`SshFileTransfer::stat`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteStatResult {
    pub remote_path: String,
    pub kind: RemoteFileKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<ContentDigest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_target: Option<String>,
}

/// Result returned by [`SshFileTransfer::read_cas`] and [`SshFileTransfer::read_for_edit`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteCasReadResult {
    pub remote_path: String,
    pub bytes: Vec<u8>,
    pub sha256: ContentDigest,
    pub truncated: bool,
}

impl RemoteCasReadResult {
    /// Decode the fetched bytes as UTF-8 text.
    pub fn text_utf8(&self) -> Result<&str, SshError> {
        std::str::from_utf8(&self.bytes).map_err(|error| {
            SshError::InvalidArgument(format!(
                "remote file `{}` is not valid UTF-8: {error}",
                self.remote_path
            ))
        })
    }
}

/// Result returned by [`SshFileTransfer::write`] and [`SshFileTransfer::cas_edit`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteCasWriteResult {
    pub remote_path: String,
    pub bytes_written: usize,
    pub sha256: ContentDigest,
}

/// One child entry returned by [`SshFileTransfer::list_dir`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteDirEntry {
    pub name: String,
    pub kind: RemoteFileKind,
}

/// Configuration and limits for [`SshFileTransfer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SshFileTransferConfig {
    pub max_transfer_bytes: usize,
    pub timeout: Duration,
    pub enforce_network_capabilities: bool,
    pub enforce_secret_use_capabilities: bool,
    pub reject_symlinks_on_edit: bool,
}

impl Default for SshFileTransferConfig {
    fn default() -> Self {
        Self {
            max_transfer_bytes: DEFAULT_MAX_TRANSFER_BYTES,
            timeout: Duration::from_millis(DEFAULT_TRANSFER_TIMEOUT_MS),
            enforce_network_capabilities: true,
            enforce_secret_use_capabilities: false,
            reject_symlinks_on_edit: true,
        }
    }
}

/// Content-addressed (`SHA-256`) SSH/TRAMP remote file transfer client enforcing `TrampPath`
/// sanitization, `NetworkConnect` capabilities, and mandatory `known_hosts` host-key pinning on
/// every operation.
#[derive(Clone)]
pub struct SshFileTransfer {
    transport: Arc<dyn SshTransport>,
    known_hosts: Arc<KnownHostsStore>,
    ssh_config: Option<Arc<SshConfigFile>>,
    config: SshFileTransferConfig,
}

impl SshFileTransfer {
    pub fn new(transport: Arc<dyn SshTransport>, known_hosts: Arc<KnownHostsStore>) -> Self {
        Self {
            transport,
            known_hosts,
            ssh_config: None,
            config: SshFileTransferConfig::default(),
        }
    }

    pub fn with_ssh_config(mut self, ssh_config: Arc<SshConfigFile>) -> Self {
        self.ssh_config = Some(ssh_config);
        self
    }

    pub fn with_config(mut self, mut config: SshFileTransferConfig) -> Self {
        config.max_transfer_bytes = config.max_transfer_bytes.clamp(1, MAX_TRANSFER_BYTES_CAP);
        self.config = config;
        self
    }

    /// Parse and resolve an `ssh://` or `/ssh:` TRAMP location against open sessions and optional
    /// `~/.ssh/config`.
    pub fn resolve_location(
        &self,
        raw_path: &str,
        open_sessions: &BTreeMap<String, SshEndpoint>,
    ) -> Result<(TrampPath, ResolvedSshLocation), SshError> {
        let tramp = TrampPath::parse(raw_path)?;
        let resolved = tramp.resolve(open_sessions, self.ssh_config.as_deref())?;
        validate_remote_path(&resolved.remote_path, resolved.home_relative)?;
        Ok((tramp, resolved))
    }

    /// Verify capability grants (for both `endpoint` and any `ProxyJump` hops) and `known_hosts`
    /// host-key pinning before contacting `endpoint`.
    async fn verify_access(
        &self,
        endpoint: &SshEndpoint,
        proxy_jump: &[SshEndpoint],
        auth: &AuthMethod,
        granted_capabilities: &[CapabilitySpec],
    ) -> Result<(), SshError> {
        if self.config.enforce_network_capabilities {
            verify_network_connect_capability(&endpoint.host, endpoint.port, granted_capabilities)?;
            for hop in proxy_jump {
                verify_network_connect_capability(&hop.host, hop.port, granted_capabilities)?;
            }
        }
        if self.config.enforce_secret_use_capabilities {
            if let Some(secret_handle) = auth.secret_handle() {
                verify_secret_use_capability(
                    secret_handle,
                    &endpoint.network_origin(),
                    granted_capabilities,
                )?;
            }
        }
        if !self.known_hosts.names_host(&endpoint.host, endpoint.port) {
            return Err(SshError::UnknownHostKey {
                host: endpoint.host.clone(),
                port: endpoint.port,
            });
        }
        let mut verified = false;
        let mut last_err = SshError::UnknownHostKey {
            host: endpoint.host.clone(),
            port: endpoint.port,
        };
        let Some(presented_keys) = self
            .transport
            .fetch_host_keys_with_proxy_jump(endpoint, proxy_jump)
            .await?
        else {
            return Ok(());
        };
        for presented in presented_keys {
            match self
                .known_hosts
                .verify_host_key(&endpoint.host, endpoint.port, &presented)
            {
                Ok(_) => verified = true,
                Err(error @ SshError::RevokedHostKey { .. }) => return Err(error),
                Err(error) => last_err = error,
            }
        }
        if verified { Ok(()) } else { Err(last_err) }
    }

    /// Resolve the remote user's `$HOME` using NUL framing so login banners cannot corrupt it.
    pub async fn resolve_remote_home(
        &self,
        endpoint: &SshEndpoint,
        auth: &AuthMethod,
        granted_capabilities: &[CapabilitySpec],
        cancel: &mut CancelSignal,
    ) -> Result<String, SshError> {
        let proxy_jump = match &self.ssh_config {
            Some(cfg) => cfg.resolve_checked(&endpoint.host)?.proxy_jump,
            None => Vec::new(),
        };
        self.resolve_remote_home_with_proxy_jump(
            endpoint,
            &proxy_jump,
            auth,
            granted_capabilities,
            cancel,
        )
        .await
    }

    async fn resolve_remote_home_with_proxy_jump(
        &self,
        endpoint: &SshEndpoint,
        proxy_jump: &[SshEndpoint],
        auth: &AuthMethod,
        granted_capabilities: &[CapabilitySpec],
        cancel: &mut CancelSignal,
    ) -> Result<String, SshError> {
        self.verify_access(endpoint, proxy_jump, auth, granted_capabilities)
            .await?;
        let command = wrap_posix_sh(r#"printf '\000%s\000' "$HOME""#);
        let outcome = self
            .transport
            .exec_command_with_stdin_and_proxy_jump(
                endpoint,
                auth,
                &command,
                &[],
                proxy_jump,
                self.config.timeout,
                8192,
                cancel,
            )
            .await?;
        if outcome.timed_out {
            return Err(SshError::TimedOut(
                "remote HOME resolution timed out".to_owned(),
            ));
        }
        if outcome.exit_code != Some(0) {
            return Err(SshError::Transport(format!(
                "remote HOME lookup failed (exit {:?}): {}",
                outcome.exit_code,
                outcome.stderr.trim()
            )));
        }
        if outcome.truncated {
            return Err(SshError::Transport(
                "remote HOME lookup output was truncated by transport capture limit".to_owned(),
            ));
        }
        let first = outcome.stdout.find('\0').ok_or_else(|| {
            SshError::Transport("remote host did not return NUL-framed HOME".to_owned())
        })?;
        let after_first = outcome
            .stdout
            .get(first.saturating_add(1)..)
            .unwrap_or_default();
        let second = after_first.find('\0').ok_or_else(|| {
            SshError::Transport("remote host returned truncated NUL-framed HOME".to_owned())
        })?;
        let home = after_first.get(..second).unwrap_or_default();
        validate_remote_path(home, false)?;
        Ok(home.to_owned())
    }

    async fn resolve_effective_path(
        &self,
        raw_path: &str,
        open_sessions: &BTreeMap<String, SshEndpoint>,
        auth: &AuthMethod,
        granted_capabilities: &[CapabilitySpec],
        cancel: &mut CancelSignal,
    ) -> Result<(SshEndpoint, Vec<SshEndpoint>, String), SshError> {
        let (_tramp, resolved) = self.resolve_location(raw_path, open_sessions)?;
        self.verify_access(
            &resolved.endpoint,
            &resolved.proxy_jump,
            auth,
            granted_capabilities,
        )
        .await?;
        let abs_path = if resolved.home_relative {
            let home = self
                .resolve_remote_home_with_proxy_jump(
                    &resolved.endpoint,
                    &resolved.proxy_jump,
                    auth,
                    granted_capabilities,
                    cancel,
                )
                .await?;
            let home_trimmed = home.trim_end_matches('/');
            let combined = if resolved.remote_path == "~" {
                if home_trimmed.is_empty() {
                    "/".to_owned()
                } else {
                    home_trimmed.to_owned()
                }
            } else if let Some(tail) = resolved.remote_path.strip_prefix("~/") {
                format!("{home_trimmed}/{tail}")
            } else {
                format!("{home_trimmed}/{}", resolved.remote_path)
            };
            validate_remote_path(&combined, false)?;
            combined
        } else {
            resolved.remote_path
        };
        Ok((resolved.endpoint, resolved.proxy_jump, abs_path))
    }

    /// Inspect metadata (`kind`, `size_bytes`, `sha256`, `link_target`) for a remote `ssh://` or
    /// TRAMP path.
    pub async fn stat(
        &self,
        raw_path: &str,
        open_sessions: &BTreeMap<String, SshEndpoint>,
        auth: &AuthMethod,
        granted_capabilities: &[CapabilitySpec],
        cancel: &mut CancelSignal,
    ) -> Result<RemoteStatResult, SshError> {
        let (endpoint, proxy_jump, abs_path) = self
            .resolve_effective_path(raw_path, open_sessions, auth, granted_capabilities, cancel)
            .await?;
        let command = build_stat_command(&abs_path);
        let outcome = self
            .transport
            .exec_command_with_stdin_and_proxy_jump(
                &endpoint,
                auth,
                &command,
                &[],
                &proxy_jump,
                self.config.timeout,
                16 * 1024,
                cancel,
            )
            .await?;
        if outcome.timed_out {
            return Err(SshError::TimedOut(format!(
                "remote stat timed out for `{abs_path}`"
            )));
        }
        if outcome.exit_code != Some(0) {
            return Err(SshError::Transport(format!(
                "remote stat failed for `{abs_path}` (exit {:?}): {}",
                outcome.exit_code,
                outcome.stderr.trim()
            )));
        }
        if outcome.truncated {
            return Err(SshError::Transport(format!(
                "remote stat output for `{abs_path}` was truncated by transport capture limit"
            )));
        }
        parse_stat_output(&abs_path, &outcome.stdout)
    }

    /// Read a remote file's exact raw bytes and compute its `SHA-256` [`ContentDigest`].
    pub async fn read_cas(
        &self,
        raw_path: &str,
        open_sessions: &BTreeMap<String, SshEndpoint>,
        auth: &AuthMethod,
        max_bytes: Option<usize>,
        granted_capabilities: &[CapabilitySpec],
        cancel: &mut CancelSignal,
    ) -> Result<RemoteCasReadResult, SshError> {
        self.read_internal(
            raw_path,
            open_sessions,
            auth,
            max_bytes,
            false,
            granted_capabilities,
            cancel,
        )
        .await
    }

    /// Read an existing regular remote file for editing, failing closed on symlinks, directories,
    /// special files, or missing paths.
    pub async fn read_for_edit(
        &self,
        raw_path: &str,
        open_sessions: &BTreeMap<String, SshEndpoint>,
        auth: &AuthMethod,
        max_bytes: Option<usize>,
        granted_capabilities: &[CapabilitySpec],
        cancel: &mut CancelSignal,
    ) -> Result<RemoteCasReadResult, SshError> {
        self.read_internal(
            raw_path,
            open_sessions,
            auth,
            max_bytes,
            self.config.reject_symlinks_on_edit,
            granted_capabilities,
            cancel,
        )
        .await
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal helper bundling resolved transfer inputs"
    )]
    async fn read_internal(
        &self,
        raw_path: &str,
        open_sessions: &BTreeMap<String, SshEndpoint>,
        auth: &AuthMethod,
        max_bytes: Option<usize>,
        reject_symlinks: bool,
        granted_capabilities: &[CapabilitySpec],
        cancel: &mut CancelSignal,
    ) -> Result<RemoteCasReadResult, SshError> {
        let effective_max = max_bytes
            .unwrap_or(self.config.max_transfer_bytes)
            .clamp(1, self.config.max_transfer_bytes);
        let (endpoint, proxy_jump, abs_path) = self
            .resolve_effective_path(raw_path, open_sessions, auth, granted_capabilities, cancel)
            .await?;

        let probe_bytes = effective_max.saturating_add(1);
        let command = build_read_command(&abs_path, probe_bytes, reject_symlinks);
        let b64_budget = base64_output_budget(probe_bytes);
        let outcome = self
            .transport
            .exec_command_with_stdin_and_proxy_jump(
                &endpoint,
                auth,
                &command,
                &[],
                &proxy_jump,
                self.config.timeout,
                b64_budget,
                cancel,
            )
            .await?;

        if outcome.timed_out {
            return Err(SshError::TimedOut(format!(
                "remote read timed out for `{abs_path}`"
            )));
        }
        map_remote_path_exit_status(&abs_path, &outcome)?;
        if outcome.truncated {
            return Err(SshError::Transport(format!(
                "remote read output for `{abs_path}` was truncated by transport capture limit"
            )));
        }

        let compact_b64: String = outcome
            .stdout
            .chars()
            .filter(|ch| !ch.is_ascii_whitespace())
            .collect();
        let mut decoded = base64::engine::general_purpose::STANDARD
            .decode(compact_b64.as_bytes())
            .map_err(|error| {
                SshError::Transport(format!(
                    "failed decoding base64 remote file payload for `{abs_path}`: {error}"
                ))
            })?;
        let truncated = decoded.len() > effective_max;
        if truncated {
            decoded.truncate(effective_max);
        }
        let sha256 = ContentDigest::sha256_of(&decoded);
        Ok(RemoteCasReadResult {
            remote_path: abs_path,
            bytes: decoded,
            sha256,
            truncated,
        })
    }

    /// Write raw bytes to a remote file using `umask 077` staging into a sibling temp file with
    /// deterministic `EXIT` trap cleanup, preserving existing regular file mode/inode and refusing
    /// directories and special files.
    pub async fn write(
        &self,
        raw_path: &str,
        open_sessions: &BTreeMap<String, SshEndpoint>,
        auth: &AuthMethod,
        content: &[u8],
        granted_capabilities: &[CapabilitySpec],
        cancel: &mut CancelSignal,
    ) -> Result<RemoteCasWriteResult, SshError> {
        if content.len() > self.config.max_transfer_bytes {
            return Err(SshError::InvalidArgument(format!(
                "remote write payload ({} bytes) exceeds limit of {} bytes",
                content.len(),
                self.config.max_transfer_bytes
            )));
        }
        let (endpoint, proxy_jump, abs_path) = self
            .resolve_effective_path(raw_path, open_sessions, auth, granted_capabilities, cancel)
            .await?;
        if abs_path.ends_with('/') {
            return Err(SshError::InvalidArgument(format!(
                "remote write path `{abs_path}` ends with `/`; expected a file path"
            )));
        }

        let nonce = generate_tmp_nonce();
        let command = build_write_command(&abs_path, &nonce, content.len());
        let outcome = self
            .transport
            .exec_command_with_stdin_and_proxy_jump(
                &endpoint,
                auth,
                &command,
                content,
                &proxy_jump,
                self.config.timeout,
                8192,
                cancel,
            )
            .await?;

        if outcome.timed_out {
            return Err(SshError::TimedOut(format!(
                "remote write timed out for `{abs_path}`"
            )));
        }
        map_remote_path_exit_status(&abs_path, &outcome)?;

        Ok(RemoteCasWriteResult {
            remote_path: abs_path,
            bytes_written: content.len(),
            sha256: ContentDigest::sha256_of(content),
        })
    }

    /// Compare-and-swap (`SHA-256`) hash-checked remote edit: writes `new_content` into an
    /// existing regular remote file ONLY if its live remote `SHA-256` still equals
    /// `expected_sha256`. Fails closed with [`SshError::CasHashMismatch`] if modified concurrently,
    /// leaving the remote file completely untouched.
    #[expect(
        clippy::too_many_arguments,
        reason = "CAS edit requires path, session map, auth, expected digest, new bytes, caps, and cancel"
    )]
    pub async fn cas_edit(
        &self,
        raw_path: &str,
        open_sessions: &BTreeMap<String, SshEndpoint>,
        auth: &AuthMethod,
        expected_sha256: &ContentDigest,
        new_content: &[u8],
        granted_capabilities: &[CapabilitySpec],
        cancel: &mut CancelSignal,
    ) -> Result<RemoteCasWriteResult, SshError> {
        if new_content.len() > self.config.max_transfer_bytes {
            return Err(SshError::InvalidArgument(format!(
                "CAS edit payload ({} bytes) exceeds limit of {} bytes",
                new_content.len(),
                self.config.max_transfer_bytes
            )));
        }
        let (endpoint, proxy_jump, abs_path) = self
            .resolve_effective_path(raw_path, open_sessions, auth, granted_capabilities, cancel)
            .await?;
        if abs_path.ends_with('/') {
            return Err(SshError::InvalidArgument(format!(
                "CAS edit path `{abs_path}` ends with `/`; expected a regular file path"
            )));
        }

        let nonce = generate_tmp_nonce();
        let command = build_cas_edit_command(
            &abs_path,
            &nonce,
            expected_sha256.as_hex(),
            new_content.len(),
        );
        let outcome = self
            .transport
            .exec_command_with_stdin_and_proxy_jump(
                &endpoint,
                auth,
                &command,
                new_content,
                &proxy_jump,
                self.config.timeout,
                8192,
                cancel,
            )
            .await?;

        if outcome.timed_out {
            return Err(SshError::TimedOut(format!(
                "remote CAS edit timed out for `{abs_path}`"
            )));
        }
        if outcome.exit_code == Some(EXIT_CAS_MISMATCH) {
            let actual_trimmed = outcome.stdout.trim();
            let actual = (!outcome.truncated && !actual_trimmed.is_empty())
                .then(|| actual_trimmed.to_owned());
            return Err(SshError::CasHashMismatch {
                path: abs_path,
                expected: expected_sha256.as_hex().to_owned(),
                actual,
            });
        }
        map_remote_path_exit_status(&abs_path, &outcome)?;

        Ok(RemoteCasWriteResult {
            remote_path: abs_path,
            bytes_written: new_content.len(),
            sha256: ContentDigest::sha256_of(new_content),
        })
    }

    /// List immediate children of a remote directory sorted directories-first, then lexicographically.
    pub async fn list_dir(
        &self,
        raw_path: &str,
        open_sessions: &BTreeMap<String, SshEndpoint>,
        auth: &AuthMethod,
        granted_capabilities: &[CapabilitySpec],
        cancel: &mut CancelSignal,
    ) -> Result<Vec<RemoteDirEntry>, SshError> {
        let (endpoint, proxy_jump, abs_path) = self
            .resolve_effective_path(raw_path, open_sessions, auth, granted_capabilities, cancel)
            .await?;
        let command = build_list_dir_command(&abs_path);
        let outcome = self
            .transport
            .exec_command_with_stdin_and_proxy_jump(
                &endpoint,
                auth,
                &command,
                &[],
                &proxy_jump,
                self.config.timeout,
                MAX_REMOTE_DIR_LIST_BYTES,
                cancel,
            )
            .await?;

        if outcome.timed_out {
            return Err(SshError::TimedOut(format!(
                "remote directory listing timed out for `{abs_path}`"
            )));
        }
        if outcome.truncated {
            return Err(SshError::InvalidArgument(format!(
                "remote directory listing for `{abs_path}` exceeded {MAX_REMOTE_DIR_LIST_BYTES} byte limit"
            )));
        }
        map_remote_path_exit_status(&abs_path, &outcome)?;
        parse_list_dir_output(&outcome.stdout)
    }
}

fn shell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn wrap_posix_sh(script: &str) -> String {
    format!("sh -c {}", shell_single_quote(script))
}

fn portable_sha256_expr() -> &'static str {
    // Use a POSIX brace group rather than `(...)` so interpolating inside `$( ... )` never forms
    // `$((`, which strict POSIX shells such as `dash` parse as arithmetic expansion.
    r#"{ sha256sum "$p" 2>/dev/null || shasum -a 256 "$p" 2>/dev/null || openssl dgst -sha256 -r "$p" 2>/dev/null; } | { read -r d _rest && printf '%s' "$d"; }"#
}

fn build_stat_command(abs_path: &str) -> String {
    let quoted = shell_single_quote(abs_path);
    let sha_expr = portable_sha256_expr();
    let script = format!(
        "p={quoted}; \
         if [ -L \"$p\" ]; then printf 'symlink\\n'; readlink -- \"$p\" 2>/dev/null || true; \
         elif [ ! -e \"$p\" ]; then printf 'missing\\n'; \
         elif [ -d \"$p\" ]; then printf 'directory\\n'; \
         elif [ -f \"$p\" ]; then sz=$(wc -c < \"$p\" | tr -d '[:space:]'); h=$( {sha_expr} ); printf 'file\\n%s\\n%s\\n' \"$sz\" \"$h\"; \
         else printf 'special\\n'; fi"
    );
    wrap_posix_sh(&script)
}

fn build_read_command(abs_path: &str, max_bytes_plus_one: usize, reject_symlinks: bool) -> String {
    let quoted = shell_single_quote(abs_path);
    let symlink_guard = if reject_symlinks {
        format!("if [ -L \"$p\" ]; then readlink -- \"$p\" 2>/dev/null; exit {EXIT_SYMLINK}; fi; ")
    } else {
        String::new()
    };
    // POSIX sh (e.g. dash) lacks `set -o pipefail`, so capture `head`'s exit code via FD 4 while
    // forwarding base64 output on FD 3, and require BOTH `head` and the encoder to exit 0.
    let script = format!(
        "p={quoted}; {symlink_guard}\
         if [ ! -e \"$p\" ] && [ ! -L \"$p\" ]; then exit {EXIT_MISSING}; fi; \
         if [ -d \"$p\" ]; then exit {EXIT_DIRECTORY}; fi; \
         if [ ! -f \"$p\" ]; then exit {EXIT_SPECIAL}; fi; \
         exec 3>&1; \
         hrc=$( ( ( head -c {max_bytes_plus_one} -- \"$p\"; printf '%d' \"$?\" >&4 ) | ( \
         if command -v base64 >/dev/null 2>&1; then base64 >&3; \
         elif command -v openssl >/dev/null 2>&1; then openssl base64 >&3; \
         else exit 127; fi ) ) 4>&1 ); \
         brc=$?; \
         exec 3>&-; \
         [ \"$hrc\" = \"0\" ] && [ \"$brc\" = \"0\" ] || exit 1"
    );
    wrap_posix_sh(&script)
}

/// Script line that ends the upload unless all of its bytes arrived in `$t`. If the connection
/// breaks, `cat` sees a normal end of its input, and the target would get a part of the content.
fn complete_upload_guard(content_len: usize) -> String {
    format!(
        "if [ \"$(wc -c < \"$t\" | tr -d '[:space:]')\" != \"{content_len}\" ]; then \
         printf 'the upload was cut off\\n' >&2; \
         exit 1; \
         fi; "
    )
}

fn build_write_command(abs_path: &str, nonce: &str, content_len: usize) -> String {
    let quoted = shell_single_quote(abs_path);
    let tmp_quoted = shell_single_quote(&format!("{abs_path}.oms-tmp.{nonce}"));
    let upload_guard = complete_upload_guard(content_len);
    let script = format!(
        "p={quoted}; t={tmp_quoted}; trap 'rm -f -- \"$t\"' 0; \
         if [ -d \"$p\" ]; then exit {EXIT_DIRECTORY}; fi; \
         if [ -e \"$p\" ] && [ ! -L \"$p\" ] && [ ! -f \"$p\" ]; then exit {EXIT_SPECIAL}; fi; \
         umask 077; \
         mkdir -p -- \"$(dirname -- \"$t\")\" && \
         cat > \"$t\" && {{ {upload_guard}\
         if [ -d \"$p\" ]; then exit {EXIT_DIRECTORY}; \
         elif [ -f \"$p\" ] && [ ! -L \"$p\" ]; then cat \"$t\" > \"$p\" || exit 1; \
         elif [ -e \"$p\" ] && [ ! -L \"$p\" ]; then exit {EXIT_SPECIAL}; \
         else mv -- \"$t\" \"$p\"; fi; \
         }}"
    );
    wrap_posix_sh(&script)
}

fn build_cas_edit_command(
    abs_path: &str,
    nonce: &str,
    expected_hex: &str,
    content_len: usize,
) -> String {
    let quoted = shell_single_quote(abs_path);
    let tmp_quoted = shell_single_quote(&format!("{abs_path}.oms-tmp.{nonce}"));
    let expected_quoted = shell_single_quote(expected_hex);
    let upload_guard = complete_upload_guard(content_len);
    let sha_expr = portable_sha256_expr();
    // Validate target type/existence BEFORE staging into the parent directory so missing paths,
    // missing parents, or symlinks/directories in read-only dirs return NotFound/InvalidArgument
    // instead of a generic Transport error, then re-verify after staging against TOCTOU swaps.
    let script = format!(
        "p={quoted}; t={tmp_quoted}; trap 'rm -f -- \"$t\"' 0; \
         if [ -L \"$p\" ]; then readlink -- \"$p\" 2>/dev/null; exit {EXIT_SYMLINK}; fi; \
         if [ ! -e \"$p\" ]; then exit {EXIT_MISSING}; fi; \
         if [ -d \"$p\" ]; then exit {EXIT_DIRECTORY}; fi; \
         if [ ! -f \"$p\" ]; then exit {EXIT_SPECIAL}; fi; \
         umask 077; cat > \"$t\" || exit 1; {upload_guard}\
         if [ -L \"$p\" ]; then readlink -- \"$p\" 2>/dev/null; exit {EXIT_SYMLINK}; fi; \
         if [ ! -e \"$p\" ]; then exit {EXIT_MISSING}; fi; \
         if [ -d \"$p\" ]; then exit {EXIT_DIRECTORY}; fi; \
         if [ ! -f \"$p\" ]; then exit {EXIT_SPECIAL}; fi; \
         h=$( {sha_expr} ) || exit 1; \
         if [ -z \"$h\" ]; then exit 1; fi; \
         if [ \"$h\" != {expected_quoted} ]; then printf '%s\\n' \"$h\"; exit {EXIT_CAS_MISMATCH}; fi; \
         cat \"$t\" > \"$p\""
    );
    wrap_posix_sh(&script)
}

fn build_list_dir_command(abs_path: &str) -> String {
    let quoted = shell_single_quote(abs_path);
    let script = format!(
        "p={quoted}; \
         if [ ! -e \"$p\" ]; then exit {EXIT_MISSING}; fi; \
         if [ ! -d \"$p\" ]; then exit {EXIT_SPECIAL}; fi; \
         cd -- \"$p\" || exit 1; \
         for entry in ./* ./.[!.]* ./..?*; do \
         [ -e \"$entry\" ] || [ -L \"$entry\" ] || continue; \
         name=${{entry#./}}; \
         if [ -L \"$entry\" ]; then kind=symlink; \
         elif [ -d \"$entry\" ]; then kind=directory; \
         elif [ -f \"$entry\" ]; then kind=file; \
         else kind=special; fi; \
         printf '%s\\t%s\\n' \"$kind\" \"$name\"; \
         done"
    );
    wrap_posix_sh(&script)
}

fn map_remote_path_exit_status(
    abs_path: &str,
    outcome: &crate::SshExecOutcome,
) -> Result<(), SshError> {
    match outcome.exit_code {
        Some(0) => Ok(()),
        Some(EXIT_MISSING) => Err(SshError::NotFound(format!(
            "remote path `{abs_path}` does not exist"
        ))),
        Some(EXIT_SYMLINK) => {
            let target = oms_sdk::sanitize_terminal_text(outcome.stdout.trim());
            let suffix = if target.is_empty() {
                String::new()
            } else {
                format!(" -> `{target}`")
            };
            Err(SshError::InvalidArgument(format!(
                "remote path `{abs_path}` is a symbolic link{suffix}; refusing symlink edit"
            )))
        }
        Some(EXIT_DIRECTORY) => Err(SshError::InvalidArgument(format!(
            "remote path `{abs_path}` is a directory"
        ))),
        Some(EXIT_SPECIAL) => Err(SshError::InvalidArgument(format!(
            "remote path `{abs_path}` is a special (non-regular) file"
        ))),
        other => Err(SshError::Transport(format!(
            "remote file transfer failed for `{abs_path}` (exit {other:?}): {}",
            outcome.stderr.trim()
        ))),
    }
}

fn parse_stat_output(abs_path: &str, stdout: &str) -> Result<RemoteStatResult, SshError> {
    let mut lines = stdout.lines().map(|line| line.trim_end_matches('\r'));
    let kind_str = lines.next().unwrap_or_default().trim();
    match kind_str {
        "missing" => Ok(RemoteStatResult {
            remote_path: abs_path.to_owned(),
            kind: RemoteFileKind::Missing,
            size_bytes: None,
            sha256: None,
            link_target: None,
        }),
        "directory" => Ok(RemoteStatResult {
            remote_path: abs_path.to_owned(),
            kind: RemoteFileKind::Directory,
            size_bytes: None,
            sha256: None,
            link_target: None,
        }),
        "special" => Ok(RemoteStatResult {
            remote_path: abs_path.to_owned(),
            kind: RemoteFileKind::Special,
            size_bytes: None,
            sha256: None,
            link_target: None,
        }),
        "symlink" => {
            let target = lines
                .next()
                .map(str::trim)
                .filter(|val| !val.is_empty())
                .map(str::to_owned);
            Ok(RemoteStatResult {
                remote_path: abs_path.to_owned(),
                kind: RemoteFileKind::Symlink,
                size_bytes: None,
                sha256: None,
                link_target: target,
            })
        }
        "file" => {
            let size_bytes = lines.next().and_then(|val| val.trim().parse::<u64>().ok());
            let sha256 = lines
                .next()
                .map(str::trim)
                .filter(|hex_str| hex_str.len() == 64)
                .and_then(|hex_str| ContentDigest::from_hex(hex_str.to_ascii_lowercase()).ok());
            Ok(RemoteStatResult {
                remote_path: abs_path.to_owned(),
                kind: RemoteFileKind::File,
                size_bytes,
                sha256,
                link_target: None,
            })
        }
        other => Err(SshError::Transport(format!(
            "unexpected remote stat output `{other}` for `{abs_path}`"
        ))),
    }
}

fn parse_list_dir_output(stdout: &str) -> Result<Vec<RemoteDirEntry>, SshError> {
    let mut entries = Vec::new();
    for raw_line in stdout.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let Some((kind_str, name)) = line.split_once('\t') else {
            return Err(SshError::Transport(
                "malformed remote directory listing entry".to_owned(),
            ));
        };
        if name.is_empty() || name == "." || name == ".." || name.contains('/') {
            return Err(SshError::Transport(format!(
                "invalid remote directory entry name `{name}`"
            )));
        }
        let kind = match kind_str {
            "file" => RemoteFileKind::File,
            "directory" => RemoteFileKind::Directory,
            "symlink" => RemoteFileKind::Symlink,
            "special" => RemoteFileKind::Special,
            _ => {
                return Err(SshError::Transport(format!(
                    "unknown remote directory entry kind `{kind_str}`"
                )));
            }
        };
        entries.push(RemoteDirEntry {
            name: name.to_owned(),
            kind,
        });
    }
    entries.sort_by(|left, right| {
        let left_is_dir = left.kind != RemoteFileKind::Directory;
        let right_is_dir = right.kind != RemoteFileKind::Directory;
        left_is_dir
            .cmp(&right_is_dir)
            .then_with(|| left.name.cmp(&right.name))
    });
    Ok(entries)
}

fn base64_output_budget(raw_bytes: usize) -> usize {
    // 4/3 base64 expansion + periodic newlines (1 per 64 chars) + slack.
    let groups = raw_bytes.div_ceil(3);
    let b64_chars = groups.saturating_mul(4);
    let newlines = b64_chars.div_ceil(64);
    b64_chars.saturating_add(newlines).saturating_add(1024)
}

fn generate_tmp_nonce() -> String {
    let mut hasher = Sha256::new();
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(TMP_NONCE_SEQ.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    let epoch_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    hasher.update(epoch_ns.to_le_bytes());
    let state = RandomState::new();
    hasher.update(state.build_hasher().finish().to_le_bytes());
    let digest = hasher.finalize();
    hex::encode(digest.get(..8).unwrap_or_default())
}

#[cfg(all(test, unix))]
mod tests {
    use std::{
        fs,
        io::Write as _,
        process::{Command, Stdio},
    };

    use super::*;

    #[test]
    fn an_upload_that_was_cut_off_leaves_the_remote_file_alone() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let target = tmp.path().join("app.conf");
        let path = target.to_str().expect("UTF-8 path");
        let new_content = b"new content";
        let old_hex = ContentDigest::sha256_of(b"old");
        let commands = [
            build_write_command(path, "n", new_content.len()),
            build_cas_edit_command(path, "n", old_hex.as_hex(), new_content.len()),
        ];
        let upload = |command: &str, received: &[u8]| {
            let mut shell = Command::new("/bin/sh")
                .args(["-c", command])
                .stdin(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("run sh");
            let mut stdin = shell.stdin.take().expect("piped stdin");
            stdin.write_all(received).expect("send content");
            drop(stdin);
            shell.wait().expect("wait").success()
        };

        for command in commands {
            fs::write(&target, "old").expect("write");
            assert!(!upload(&command, b"new con"));
            assert_eq!(fs::read(&target).expect("read"), b"old");

            assert!(upload(&command, new_content));
            assert_eq!(fs::read(&target).expect("read"), new_content);
        }
        assert_eq!(fs::read_dir(tmp.path()).expect("list").count(), 1);
    }
}
