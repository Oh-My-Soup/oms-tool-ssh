//! Hardened `ssh.json` host configuration writer with fail-closed input validation,
//! symlink/traversal confinement, bounded reads, private atomic `0o600` persistence,
//! and strict credential / option-injection rejection.

mod parse;
#[cfg(test)]
mod tests;
mod validation;

use std::{
    collections::BTreeMap,
    fs, io,
    path::{Component, Path, PathBuf},
};

use oms_platform_fs_safe::{ConfinedRoot, EntryKind, FsSafeError, validate_relative_path};
use oms_platform_user::private;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use self::validation::validate_host_alias;
use self::{
    parse::parse_and_validate_document,
    validation::{
        map_host_ssh_error, reject_dangerous_directives, reject_raw_credential_text,
        validate_config_path_field, validate_description_field, validate_host_address,
        validate_sha256_fingerprint, validate_tags_field, validate_username_field,
    },
};
use crate::{
    endpoint::{DEFAULT_SSH_PORT, SshEndpoint},
    error::SshError,
    security::{validate_no_control_chars, validate_ssh_host},
};

/// Default canonical filename for persisted SSH host configurations.
pub const SSH_HOSTS_CONFIG_FILENAME: &str = "ssh.json";

/// Default maximum size of `ssh.json` read or written in bytes (256 KiB).
pub const DEFAULT_MAX_SSH_HOSTS_FILE_BYTES: usize = 256 * 1024;

/// Hard upper bound on `ssh.json` size in bytes (512 KiB).
pub const MAX_SSH_HOSTS_FILE_BYTES_CAP: usize = 512 * 1024;

/// Default maximum number of host entries permitted in `ssh.json`.
pub const DEFAULT_MAX_SSH_HOST_ENTRIES: usize = 256;

/// Hard upper bound on host entries permitted in `ssh.json`.
pub const MAX_SSH_HOST_ENTRIES_CAP: usize = 1024;

/// Maximum allowed length of a host alias in bytes.
pub const MAX_HOST_ALIAS_LEN: usize = 100;

/// Maximum allowed length of a host description in bytes.
pub const MAX_DESCRIPTION_LEN: usize = 512;

/// Maximum allowed number of tags on a single host entry.
pub const MAX_TAGS_PER_HOST: usize = 16;

/// Maximum allowed length of a single tag in bytes.
pub const MAX_TAG_LEN: usize = 64;

/// Maximum allowed length of an identity or `known_hosts` path field in bytes.
pub const MAX_PATH_VALUE_LEN: usize = 1024;

/// Typed errors produced by [`SshHostConfigWriter`] and [`SshHostEntry`] validation.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SshConfigWriterError {
    /// Host alias failed syntax or length validation.
    #[error("invalid SSH host alias: {0}")]
    InvalidAlias(String),

    /// Hostname or IP address failed validation.
    #[error("invalid SSH hostname: {0}")]
    InvalidHost(String),

    /// Username failed validation.
    #[error("invalid SSH username: {0}")]
    InvalidUsername(String),

    /// TCP port was outside `1..=65535`.
    #[error("invalid SSH port `{0}`: port must be between 1 and 65535")]
    InvalidPort(u16),

    /// Identity key path or `known_hosts` path failed validation.
    #[error("invalid SSH config path `{field}`: {reason}")]
    InvalidPathField { field: &'static str, reason: String },

    /// Pinned host-key fingerprint or strict host-key mode was invalid.
    #[error("invalid SSH host-key verification setting: {0}")]
    InvalidFingerprint(String),

    /// Description or tag metadata failed validation.
    #[error("invalid SSH host metadata `{field}`: {reason}")]
    InvalidMetadata { field: &'static str, reason: String },

    /// Option, metacharacter, control character, or OpenSSH `%`-token injection was blocked.
    #[error("SSH option or token injection blocked: {0}")]
    OptionInjectionBlocked(String),

    /// Forbidden OpenSSH execution directive (`ProxyCommand`, `LocalCommand`, etc.) was rejected.
    #[error("dangerous SSH directive rejected: {0}")]
    DangerousDirectiveRejected(String),

    /// Plaintext password, passphrase, or private key material was rejected without echoing it.
    #[error("raw credential or secret material rejected: {0}")]
    RawCredentialRejected(String),

    /// Attempted to add a host alias that already exists in `ssh.json`.
    #[error("SSH host alias `{0}` already exists")]
    DuplicateHostAlias(String),

    /// Attempted to update or remove a host alias that does not exist in `ssh.json`.
    #[error("SSH host alias `{0}` not found")]
    HostNotFound(String),

    /// Host count exceeded the configured bounded entry limit.
    #[error("SSH host count exceeds configured limit of {limit} entries")]
    HostLimitExceeded { limit: usize },

    /// `ssh.json` exceeded the configured bounded byte limit.
    #[error("SSH config file exceeds configured limit of {limit_bytes} bytes")]
    FileTooLarge { limit_bytes: usize },

    /// Symlink, parent traversal, or non-regular target path was blocked.
    #[error("symlink or path escape blocked at `{path}`: {reason}")]
    SymlinkOrEscapeBlocked { path: String, reason: String },

    /// Existing `ssh.json` was corrupt, non-UTF-8, or violated the strict schema.
    #[error("corrupt or unsupported SSH config file: {reason}")]
    CorruptConfig { reason: String },

    /// Underlying filesystem I/O failure.
    #[error("SSH config I/O error during {operation}: {detail}")]
    Io {
        operation: &'static str,
        detail: String,
    },
}

impl From<SshConfigWriterError> for SshError {
    fn from(error: SshConfigWriterError) -> Self {
        match error {
            SshConfigWriterError::OptionInjectionBlocked(msg) => Self::OptionInjectionBlocked(msg),
            SshConfigWriterError::DangerousDirectiveRejected(msg) => {
                Self::DangerousConfigDirective(msg)
            }
            SshConfigWriterError::RawCredentialRejected(msg) => Self::RawSecretRejected(msg),
            SshConfigWriterError::HostNotFound(alias) => Self::NotFound(alias),
            SshConfigWriterError::SymlinkOrEscapeBlocked { path, reason } => {
                Self::CapabilityDenied(format!("symlink or path escape at `{path}`: {reason}"))
            }
            SshConfigWriterError::Io { operation, detail } => {
                Self::Transport(format!("ssh.json {operation}: {detail}"))
            }
            other => Self::InvalidArgument(other.to_string()),
        }
    }
}

/// Fail-closed host-key verification mode stored in `ssh.json`.
///
/// Trust-On-First-Use modes (`no`, `off`, `accept-new`) are never represented or accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StrictHostKeyMode {
    /// Enforce pinned `known_hosts` verification (`StrictHostKeyChecking=yes`).
    #[default]
    Strict,
    /// Require an explicit pinned `SHA256:<base64>` host-key fingerprint on the entry.
    PinnedFingerprint,
}

impl StrictHostKeyMode {
    pub(crate) fn parse_strict(raw: &str) -> Result<Self, SshConfigWriterError> {
        validate_no_control_chars(raw, "strict_host_key_mode")
            .map_err(|err| SshConfigWriterError::OptionInjectionBlocked(err.to_string()))?;
        reject_dangerous_directives(raw, "strict_host_key_mode")?;
        reject_raw_credential_text(raw, "strict_host_key_mode")?;
        match raw {
            "strict" => Ok(Self::Strict),
            "pinned_fingerprint" => Ok(Self::PinnedFingerprint),
            _ => Err(SshConfigWriterError::OptionInjectionBlocked(
                "strict_host_key_mode must be `strict` or `pinned_fingerprint` (TOFU and disabled host-key checking are forbidden)"
                    .to_owned(),
            )),
        }
    }
}

/// Validated SSH host entry managed by [`SshHostConfigWriter`].
///
/// Intentionally excludes option/command-injection directives (`ProxyCommand`, `LocalCommand`,
/// `PermitLocalCommand`, `RemoteCommand`) and plaintext password/passphrase fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshHostEntry {
    /// Logical host alias key in `ssh.json`.
    pub alias: String,
    /// Target hostname, FQDN, or IPv4/IPv6 literal.
    pub host: String,
    /// Optional login username.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Optional TCP port (`1..=65535`; defaults to `22` when omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Optional identity/key file path (never raw private key material).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_file: Option<String>,
    /// Optional `known_hosts` file path for pinned host-key verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known_hosts_path: Option<String>,
    /// Optional strict host-key verification mode (fail-closed only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strict_host_key_mode: Option<StrictHostKeyMode>,
    /// Optional pinned `SHA256:<base64>` host-key fingerprint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_key_fingerprint: Option<String>,
    /// Optional human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Optional bounded list of non-sensitive tags.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Optional POSIX compatibility mode hint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compat: Option<bool>,
}

impl SshHostEntry {
    /// Create a minimal [`SshHostEntry`] for `alias` targeting `host`.
    pub fn new(alias: impl Into<String>, host: impl Into<String>) -> Self {
        Self {
            alias: alias.into(),
            host: host.into(),
            user: None,
            port: None,
            identity_file: None,
            known_hosts_path: None,
            strict_host_key_mode: None,
            host_key_fingerprint: None,
            description: None,
            tags: Vec::new(),
            compat: None,
        }
    }

    /// Set the optional login username.
    pub fn with_user(mut self, user: impl Into<String>) -> Self {
        self.user = Some(user.into());
        self
    }

    /// Set the optional TCP port (`1..=65535`).
    pub const fn with_port(mut self, port: u16) -> Self {
        self.port = Some(port);
        self
    }

    /// Set the optional identity/key file path.
    pub fn with_identity_file(mut self, path: impl Into<String>) -> Self {
        self.identity_file = Some(path.into());
        self
    }

    /// Set the optional `known_hosts` file path.
    pub fn with_known_hosts_path(mut self, path: impl Into<String>) -> Self {
        self.known_hosts_path = Some(path.into());
        self
    }

    /// Set the optional strict host-key verification mode.
    pub const fn with_strict_host_key_mode(mut self, mode: StrictHostKeyMode) -> Self {
        self.strict_host_key_mode = Some(mode);
        self
    }

    /// Set the optional pinned `SHA256:<base64>` host-key fingerprint.
    pub fn with_host_key_fingerprint(mut self, fingerprint: impl Into<String>) -> Self {
        self.host_key_fingerprint = Some(fingerprint.into());
        self
    }

    /// Set the optional human-readable description.
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Set the optional list of classification tags.
    pub fn with_tags(mut self, tags: Vec<String>) -> Self {
        self.tags = tags;
        self
    }

    /// Set the optional compatibility mode flag.
    pub const fn with_compat(mut self, compat: bool) -> Self {
        self.compat = Some(compat);
        self
    }

    /// Strictly validate every field of this host entry fail-closed.
    pub fn validate(&self) -> Result<(), SshConfigWriterError> {
        validate_host_alias(&self.alias)?;
        validate_host_address(&self.host)?;

        if let Some(user) = &self.user {
            validate_username_field(user)?;
        }
        if let Some(port) = self.port {
            if port == 0 {
                return Err(SshConfigWriterError::InvalidPort(0));
            }
        }
        if let Some(identity_file) = &self.identity_file {
            validate_config_path_field(identity_file, "identity_file")?;
        }
        if let Some(known_hosts_path) = &self.known_hosts_path {
            validate_config_path_field(known_hosts_path, "known_hosts_path")?;
        }
        if let Some(fingerprint) = &self.host_key_fingerprint {
            validate_sha256_fingerprint(fingerprint)?;
        }
        if self.strict_host_key_mode == Some(StrictHostKeyMode::PinnedFingerprint)
            && self.host_key_fingerprint.is_none()
        {
            return Err(SshConfigWriterError::InvalidFingerprint(
                "`strict_host_key_mode` set to `pinned_fingerprint` requires `host_key_fingerprint`"
                    .to_owned(),
            ));
        }
        if let Some(description) = &self.description {
            validate_description_field(description)?;
        }
        validate_tags_field(&self.tags)?;
        Ok(())
    }

    /// Convert this validated entry into an [`SshEndpoint`].
    pub fn to_endpoint(&self) -> Result<SshEndpoint, SshConfigWriterError> {
        self.validate()?;
        let canonical_host = validate_ssh_host(&self.host).map_err(map_host_ssh_error)?;
        Ok(SshEndpoint {
            host: canonical_host,
            username: self.user.clone(),
            port: self.port.unwrap_or(DEFAULT_SSH_PORT),
            explicit_port: self.port.is_some(),
        })
    }

    fn to_stored_record(&self) -> StoredSshHostRecord {
        StoredSshHostRecord {
            host: self.host.clone(),
            user: self.user.clone(),
            port: self.port,
            identity_file: self.identity_file.clone(),
            known_hosts_path: self.known_hosts_path.clone(),
            strict_host_key_mode: self.strict_host_key_mode,
            host_key_fingerprint: self.host_key_fingerprint.clone(),
            description: self.description.clone(),
            tags: self.tags.clone(),
            compat: self.compat,
        }
    }
}

/// Validated `ssh.json` document containing bounded host entries sorted by alias.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SshHostConfigFile {
    /// Host entries keyed by their validated alias.
    pub hosts: BTreeMap<String, SshHostEntry>,
}

impl SshHostConfigFile {
    /// Returns `true` when no hosts are configured.
    pub fn is_empty(&self) -> bool {
        self.hosts.is_empty()
    }

    /// Returns the number of configured hosts.
    pub fn len(&self) -> usize {
        self.hosts.len()
    }

    /// Look up a host entry by exact alias.
    pub fn get(&self, alias: &str) -> Option<&SshHostEntry> {
        self.hosts.get(alias)
    }
}

#[derive(Serialize)]
struct StoredSshConfigDocument {
    hosts: BTreeMap<String, StoredSshHostRecord>,
}

#[derive(Serialize)]
struct StoredSshHostRecord {
    host: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    identity_file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    known_hosts_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    strict_host_key_mode: Option<StrictHostKeyMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    host_key_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    compat: Option<bool>,
}

/// Hardened reader and atomic `0o600` writer for `ssh.json` host configurations.
///
/// Uses [`ConfinedRoot`] for symlink-proof, bounded reads and
/// [`oms_platform_user::private::replace_file`] for atomic private persistence, while never
/// silently overwriting corrupt, oversized, or symlinked configuration files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshHostConfigWriter {
    root_dir: PathBuf,
    relative_path: String,
    max_file_bytes: usize,
    max_hosts: usize,
}

impl SshHostConfigWriter {
    /// Create a writer targeting `config_path` (e.g. `<dir>/ssh.json`).
    ///
    /// Rejects empty paths, control characters, missing filenames, and `..` traversal components.
    pub fn new(config_path: impl Into<PathBuf>) -> Result<Self, SshConfigWriterError> {
        let path = config_path.into();
        validate_no_parent_traversal(&path)?;
        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| SshConfigWriterError::SymlinkOrEscapeBlocked {
                path: path.display().to_string(),
                reason: "config path must end with a valid UTF-8 filename".to_owned(),
            })?;
        validate_relative_path(file_name).map_err(|err| {
            SshConfigWriterError::SymlinkOrEscapeBlocked {
                path: path.display().to_string(),
                reason: err.to_string(),
            }
        })?;
        let root_dir = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
            _ => PathBuf::from("."),
        };
        Ok(Self {
            root_dir,
            relative_path: file_name.to_owned(),
            max_file_bytes: DEFAULT_MAX_SSH_HOSTS_FILE_BYTES,
            max_hosts: DEFAULT_MAX_SSH_HOST_ENTRIES,
        })
    }

    /// Create a writer targeting `ssh.json` directly inside `root_dir`.
    pub fn in_dir(root_dir: impl Into<PathBuf>) -> Result<Self, SshConfigWriterError> {
        Self::confined(root_dir, SSH_HOSTS_CONFIG_FILENAME)
    }

    /// Create a writer confined beneath `root_dir` at a validated relative path (e.g.
    /// `".oms/ssh.json"`). Every component beneath `root_dir` is checked without following links.
    pub fn confined(
        root_dir: impl Into<PathBuf>,
        relative_path: impl Into<String>,
    ) -> Result<Self, SshConfigWriterError> {
        let root = root_dir.into();
        let rel = relative_path.into();
        if root.as_os_str().is_empty() {
            return Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
                path: String::new(),
                reason: "confined root directory must not be empty".to_owned(),
            });
        }
        validate_no_parent_traversal(&root)?;
        validate_relative_path(&rel).map_err(|err| {
            SshConfigWriterError::SymlinkOrEscapeBlocked {
                path: rel.clone(),
                reason: err.to_string(),
            }
        })?;
        Ok(Self {
            root_dir: root,
            relative_path: rel,
            max_file_bytes: DEFAULT_MAX_SSH_HOSTS_FILE_BYTES,
            max_hosts: DEFAULT_MAX_SSH_HOST_ENTRIES,
        })
    }

    /// Configure the maximum `ssh.json` file size in bytes (`1..=MAX_SSH_HOSTS_FILE_BYTES_CAP`).
    pub fn with_max_file_bytes(mut self, max_bytes: usize) -> Result<Self, SshConfigWriterError> {
        if max_bytes == 0 || max_bytes > MAX_SSH_HOSTS_FILE_BYTES_CAP {
            return Err(SshConfigWriterError::InvalidMetadata {
                field: "max_file_bytes",
                reason: format!("must be between 1 and {MAX_SSH_HOSTS_FILE_BYTES_CAP}"),
            });
        }
        self.max_file_bytes = max_bytes;
        Ok(self)
    }

    /// Configure the maximum number of host entries (`1..=MAX_SSH_HOST_ENTRIES_CAP`).
    pub fn with_max_hosts(mut self, max_hosts: usize) -> Result<Self, SshConfigWriterError> {
        if max_hosts == 0 || max_hosts > MAX_SSH_HOST_ENTRIES_CAP {
            return Err(SshConfigWriterError::InvalidMetadata {
                field: "max_hosts",
                reason: format!("must be between 1 and {MAX_SSH_HOST_ENTRIES_CAP}"),
            });
        }
        self.max_hosts = max_hosts;
        Ok(self)
    }

    /// Full target path of the managed `ssh.json` file.
    pub fn config_path(&self) -> PathBuf {
        self.root_dir.join(&self.relative_path)
    }

    /// Load and strictly validate `ssh.json`.
    ///
    /// Returns an empty [`SshHostConfigFile`] if the config file (or its not-yet-created parent
    /// directory) does not exist. Fails closed on symlinks, non-regular files, oversized files
    /// (checking `truncated` on bounded reads), corrupt JSON, forbidden directives, or raw
    /// credential fields.
    pub fn load(&self) -> Result<SshHostConfigFile, SshConfigWriterError> {
        let Some(root) = self.open_existing_confined_root()? else {
            return Ok(SshHostConfigFile::default());
        };
        let bounded = match root.read_file_bounded(&self.relative_path, self.max_file_bytes) {
            Ok(read_res) => read_res,
            Err(FsSafeError::NotFound { .. }) => return Ok(SshHostConfigFile::default()),
            Err(err) => return Err(map_fs_safe_error(err, &self.config_path())),
        };
        if bounded.truncated || bounded.bytes.len() > self.max_file_bytes {
            return Err(SshConfigWriterError::FileTooLarge {
                limit_bytes: self.max_file_bytes,
            });
        }
        let content = String::from_utf8(bounded.bytes).map_err(|err| {
            SshConfigWriterError::CorruptConfig {
                reason: format!("invalid UTF-8 in ssh.json: {err}"),
            }
        })?;
        parse_and_validate_document(&content, self.max_hosts)
    }

    /// List all validated host entries in deterministic alias order.
    pub fn list(&self) -> Result<Vec<SshHostEntry>, SshConfigWriterError> {
        let config = self.load()?;
        Ok(config.hosts.into_values().collect())
    }

    /// Validate and add a new host entry to `ssh.json`.
    ///
    /// Rejects duplicate aliases, invalid/injected fields, host-count overflow, and never
    /// clobbers an existing corrupt, oversized, or symlinked file.
    pub fn add(&self, entry: SshHostEntry) -> Result<SshHostEntry, SshConfigWriterError> {
        entry.validate()?;
        let mut config = self.load()?;
        if config.hosts.contains_key(&entry.alias) {
            return Err(SshConfigWriterError::DuplicateHostAlias(entry.alias));
        }
        let next_count =
            config
                .hosts
                .len()
                .checked_add(1)
                .ok_or(SshConfigWriterError::HostLimitExceeded {
                    limit: self.max_hosts,
                })?;
        if next_count > self.max_hosts {
            return Err(SshConfigWriterError::HostLimitExceeded {
                limit: self.max_hosts,
            });
        }
        config.hosts.insert(entry.alias.clone(), entry.clone());
        self.write_config(&config)?;
        Ok(entry)
    }

    /// Validate and update an existing host entry in `ssh.json`.
    ///
    /// Fails closed with [`SshConfigWriterError::HostNotFound`] if the alias does not exist, and
    /// never clobbers an existing corrupt, oversized, or symlinked file.
    pub fn update(&self, entry: SshHostEntry) -> Result<SshHostEntry, SshConfigWriterError> {
        entry.validate()?;
        let mut config = self.load()?;
        if !config.hosts.contains_key(&entry.alias) {
            return Err(SshConfigWriterError::HostNotFound(entry.alias));
        }
        config.hosts.insert(entry.alias.clone(), entry.clone());
        self.write_config(&config)?;
        Ok(entry)
    }

    /// Remove an existing host entry by `alias` from `ssh.json`, returning the removed entry.
    ///
    /// Fails closed if `alias` is invalid or absent, or if the existing file is corrupt,
    /// oversized, or a symlink.
    pub fn remove(&self, alias: &str) -> Result<SshHostEntry, SshConfigWriterError> {
        validate_host_alias(alias)?;
        let mut config = self.load()?;
        let removed = config
            .hosts
            .remove(alias)
            .ok_or_else(|| SshConfigWriterError::HostNotFound(alias.to_owned()))?;
        self.write_config(&config)?;
        Ok(removed)
    }

    fn open_existing_confined_root(&self) -> Result<Option<ConfinedRoot>, SshConfigWriterError> {
        reject_symlink_in_ancestry(&self.root_dir)?;
        match fs::symlink_metadata(&self.root_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
                        path: self.root_dir.display().to_string(),
                        reason: "config parent directory is a symlink".to_owned(),
                    });
                }
                if !meta.is_dir() {
                    return Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
                        path: self.root_dir.display().to_string(),
                        reason: "config parent path is not a directory".to_owned(),
                    });
                }
                let root = ConfinedRoot::open(&self.root_dir)
                    .map_err(|err| map_fs_safe_error(err, &self.root_dir))?;
                Ok(Some(root))
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(SshConfigWriterError::Io {
                operation: "inspect config parent directory",
                detail: err.to_string(),
            }),
        }
    }

    fn ensure_confined_parent_and_target(&self) -> Result<PathBuf, SshConfigWriterError> {
        reject_symlink_in_ancestry(&self.root_dir)?;
        private::create_dir_all(&self.root_dir).map_err(|err| {
            map_private_fs_error(&err, "create private config directory", &self.root_dir)
        })?;

        let root = ConfinedRoot::open(&self.root_dir)
            .map_err(|err| map_fs_safe_error(err, &self.root_dir))?;

        let components = validate_relative_path(&self.relative_path).map_err(|err| {
            SshConfigWriterError::SymlinkOrEscapeBlocked {
                path: self.relative_path.clone(),
                reason: err.to_string(),
            }
        })?;

        if components.len() > 1 {
            let parent_count = components.len().saturating_sub(1);
            let mut rel_prefix = String::new();
            let mut fs_prefix = self.root_dir.clone();
            for component in components.iter().take(parent_count) {
                if !rel_prefix.is_empty() {
                    rel_prefix.push('/');
                }
                rel_prefix.push_str(component);
                fs_prefix.push(component);
                match root.stat_entry(&rel_prefix) {
                    Ok(info) if info.kind == EntryKind::Directory => {}
                    Ok(info) if info.kind == EntryKind::Symlink => {
                        return Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
                            path: fs_prefix.display().to_string(),
                            reason: "config subdirectory is a symlink".to_owned(),
                        });
                    }
                    Ok(info) => {
                        return Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
                            path: fs_prefix.display().to_string(),
                            reason: format!("expected directory, found {:?}", info.kind),
                        });
                    }
                    Err(FsSafeError::NotFound { .. }) => {
                        private::create_dir_all(&fs_prefix).map_err(|err| {
                            map_private_fs_error(
                                &err,
                                "create private config subdirectory",
                                &fs_prefix,
                            )
                        })?;
                    }
                    Err(err) => return Err(map_fs_safe_error(err, &fs_prefix)),
                }
            }
        }

        let target_path = self.config_path();
        match root.stat_entry(&self.relative_path) {
            Ok(info) if info.kind == EntryKind::File => {}
            Ok(info) if info.kind == EntryKind::Symlink => {
                return Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
                    path: target_path.display().to_string(),
                    reason: "target ssh.json path is a symlink".to_owned(),
                });
            }
            Ok(info) => {
                return Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
                    path: target_path.display().to_string(),
                    reason: format!("target ssh.json is not a regular file ({:?})", info.kind),
                });
            }
            Err(FsSafeError::NotFound { .. }) => {}
            Err(err) => return Err(map_fs_safe_error(err, &target_path)),
        }

        Ok(target_path)
    }

    fn write_config(&self, config: &SshHostConfigFile) -> Result<(), SshConfigWriterError> {
        if config.hosts.len() > self.max_hosts {
            return Err(SshConfigWriterError::HostLimitExceeded {
                limit: self.max_hosts,
            });
        }

        let mut stored_hosts = BTreeMap::new();
        for (alias, entry) in &config.hosts {
            if alias != &entry.alias {
                return Err(SshConfigWriterError::InvalidAlias(
                    "host map key does not match entry alias".to_owned(),
                ));
            }
            entry.validate()?;
            stored_hosts.insert(alias.clone(), entry.to_stored_record());
        }

        let document = StoredSshConfigDocument {
            hosts: stored_hosts,
        };
        let mut serialized = serde_json::to_string_pretty(&document).map_err(|err| {
            SshConfigWriterError::CorruptConfig {
                reason: format!("failed serializing ssh.json: {err}"),
            }
        })?;
        serialized.push('\n');
        if serialized.len() > self.max_file_bytes {
            return Err(SshConfigWriterError::FileTooLarge {
                limit_bytes: self.max_file_bytes,
            });
        }

        let target_path = self.ensure_confined_parent_and_target()?;
        private::replace_file(&target_path, serialized.as_bytes()).map_err(|err| {
            map_private_fs_error(&err, "atomically persist private ssh.json", &target_path)
        })
    }
}

fn validate_no_parent_traversal(path: &Path) -> Result<(), SshConfigWriterError> {
    if let Some(text) = path.to_str() {
        validate_no_control_chars(text, "config_path")
            .map_err(|err| SshConfigWriterError::OptionInjectionBlocked(err.to_string()))?;
    }
    for component in path.components() {
        if matches!(component, Component::ParentDir) {
            return Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
                path: path.display().to_string(),
                reason: "parent directory traversal (`..`) is not allowed".to_owned(),
            });
        }
    }
    Ok(())
}

fn reject_symlink_in_ancestry(dir: &Path) -> Result<(), SshConfigWriterError> {
    let mut prefix = PathBuf::new();
    for component in dir.components() {
        prefix.push(component.as_os_str());
        if matches!(component, Component::RootDir | Component::Prefix(_)) {
            continue;
        }
        if cfg!(target_os = "macos") && matches!(prefix.to_str(), Some("/tmp" | "/var" | "/etc")) {
            continue;
        }
        match fs::symlink_metadata(&prefix) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
                        path: prefix.display().to_string(),
                        reason: "ancestor directory is a symlink".to_owned(),
                    });
                }
                if !meta.is_dir() {
                    return Err(SshConfigWriterError::SymlinkOrEscapeBlocked {
                        path: prefix.display().to_string(),
                        reason: "ancestor path is not a directory".to_owned(),
                    });
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                // Remaining deeper components do not exist yet; every existing prefix was verified.
                break;
            }
            Err(err) => {
                return Err(SshConfigWriterError::Io {
                    operation: "inspect config directory ancestry",
                    detail: err.to_string(),
                });
            }
        }
    }
    Ok(())
}

fn map_fs_safe_error(error: FsSafeError, path: &Path) -> SshConfigWriterError {
    match error {
        FsSafeError::SymlinkBlocked { .. }
        | FsSafeError::PathEscape { .. }
        | FsSafeError::PathTraversal { .. }
        | FsSafeError::AbsolutePathNotAllowed { .. }
        | FsSafeError::InvalidPath { .. }
        | FsSafeError::NotARegularFile { .. }
        | FsSafeError::NotADirectory { .. } => SshConfigWriterError::SymlinkOrEscapeBlocked {
            path: path.display().to_string(),
            reason: error.to_string(),
        },
        other => SshConfigWriterError::Io {
            operation: "confined filesystem access",
            detail: other.to_string(),
        },
    }
}

fn map_private_fs_error(
    error: &io::Error,
    operation: &'static str,
    path: &Path,
) -> SshConfigWriterError {
    if error.kind() == io::ErrorKind::InvalidInput
        || error.kind() == io::ErrorKind::NotADirectory
        || error.to_string().contains("symlink")
    {
        SshConfigWriterError::SymlinkOrEscapeBlocked {
            path: path.display().to_string(),
            reason: error.to_string(),
        }
    } else {
        SshConfigWriterError::Io {
            operation,
            detail: error.to_string(),
        }
    }
}
