//! `oms-tool-ssh` — Hardened SSH session registry, `~/.ssh/config` parser, mandatory
//! `known_hosts` SHA-256 host-key verifier, port-forwarding manager (`-L`/`-R`/`-D`),
//! `ssh://` internal URI resolver, remote command executor, and standalone Protobuf stdio
//! RPC server for OMS v2 (RFC-0001 v5 §4.2, §4.3, §4.4 Slot 3, R13, R19, B5, Phase 3).
//!
//! # Security Guarantees
//! - `#![forbid(unsafe_code)]`
//! - **Zero Option-Injection / Command-Injection**: strictly rejects any `host`, `user`,
//!   `name`, or config value starting with `-` (blocking `-oProxyCommand=...`,
//!   `-oLocalCommand=...`), containing whitespace/control chars/shell metacharacters, or
//!   declaring `ProxyCommand`/`LocalCommand` in untrusted project SSH configs; confined
//!   OpenSSH commands always enforce `-oBatchMode=yes`, `-oStrictHostKeyChecking=yes`,
//!   `-oProxyCommand=none`, `-oPermitLocalCommand=no`, clean env, and `--` end-of-options.
//! - **Opaque `SecretHandleId` Credentials (`R19`)**: rejects raw passwords and raw private
//!   keys fail-closed without echoing; custom `Debug` and tool outputs redact even opaque
//!   `SecretHandleId` strings.
//! - **Mandatory Host-Key Pinning (MITM Fail-Closed)**: verifies Ed25519/ECDSA/RSA SHA-256
//!   host-key fingerprints against `known_hosts` before completing `connect`, `forward`, or
//!   `exec` (`UnknownHostKey` / `HostKeyMismatch` / `RevokedHostKey` fail closed; zero TOFU).
//! - **Capability & Port-Forward Enforcement**: enforces `NetworkConnect` against resolved
//!   `(hostname, port)` and blocks non-loopback binds (`0.0.0.0`) and privileged ports `< 1024`
//!   unless explicitly granted.

#![forbid(unsafe_code)]

mod auth;
pub mod config_writer;
pub mod control_master;
pub mod credential_broker;
mod endpoint;
mod error;
pub mod file_transfer;
mod host_glob;
mod host_info;
pub mod known_hosts;
pub mod persistent_shell;
pub mod security;
mod session_info;
pub mod ssh_config;
pub mod tool;
pub mod tramp;
pub mod transport;
pub mod uri;

use std::sync::Arc;

pub use auth::AuthMethod;
pub use config_writer::{
    DEFAULT_MAX_SSH_HOST_ENTRIES, DEFAULT_MAX_SSH_HOSTS_FILE_BYTES, MAX_DESCRIPTION_LEN,
    MAX_HOST_ALIAS_LEN, MAX_PATH_VALUE_LEN, MAX_SSH_HOST_ENTRIES_CAP, MAX_SSH_HOSTS_FILE_BYTES_CAP,
    MAX_TAG_LEN, MAX_TAGS_PER_HOST, ResolvedSshHostEntry, SSH_HOSTS_CONFIG_FILENAME,
    SshConfigWriterError, SshHostConfigFile, SshHostConfigWriter, SshHostEntry, StrictHostKeyMode,
    validate_host_alias,
};
pub use control_master::{
    ControlCommand, ControlMasterConfig, ControlMasterEntry, ControlMasterManager,
    ControlMasterSnapshot, DEFAULT_CONTROL_PERSIST_SECS, DEFAULT_MAX_CONTROL_MASTERS,
    MAX_CONTROL_MASTERS_CAP, MAX_CONTROL_PERSIST_SECS, MIN_CONTROL_PERSIST_SECS,
    control_path_fits_sun_path, supports_control_master,
};
pub use credential_broker::{
    ASKPASS_SECRET_FILE_ENV, AskpassConfig, BrokeredPassword, BrokeredPrivateKey,
    EphemeralCredentialGuard, InMemorySshCredentialBroker, MAX_BROKERED_KEY_BYTES,
    MAX_BROKERED_PASSWORD_BYTES, SshCredentialBroker,
};
pub use endpoint::{DEFAULT_SSH_PORT, SshEndpoint};
pub use error::SshError;
pub use file_transfer::{
    DEFAULT_MAX_TRANSFER_BYTES, DEFAULT_TRANSFER_TIMEOUT_MS, MAX_REMOTE_DIR_LIST_BYTES,
    MAX_TRANSFER_BYTES_CAP, RemoteCasReadResult, RemoteCasWriteResult, RemoteDirEntry,
    RemoteFileKind, RemoteStatResult, SshFileTransfer, SshFileTransferConfig,
};
pub use host_info::{SshHostInfo, describe_host_info};
pub use known_hosts::{
    KnownHostsStore, PresentedHostKey, SUPPORTED_HOST_KEY_ALGORITHMS, VerifiedHostKey,
    compute_openssh_sha256_fingerprint,
};
use oms_contracts::{ConnectionEpoch, ContractSlot, TrustClass};
pub use oms_sdk::Tool as ToolExecutor;
use oms_sdk::{RpcToolServer, SdkError, default_handshake_info};
use oms_wire::{WireLimits, proto::HandshakeInfo};
pub use persistent_shell::{
    DEFAULT_SHELL_MAX_OUTPUT_BYTES, MAX_PERSISTENT_SHELL_COMMAND_BYTES,
    MAX_PERSISTENT_SHELL_SESSIONS_CAP, MAX_SHELL_OUTPUT_BYTES_CAP, MAX_STATE_TRAILER_BYTES,
    ParsedShellFrame, PersistentRemoteShell, PersistentShellLimits, PersistentShellManager,
    PosixRemoteShell, RemoteShellExecOutcome, RemoteShellState, ShellEpoch, ShellFrameParser,
    build_framed_shell_packet, generate_frame_nonce,
};
pub use security::{
    MAX_SESSION_NAME_LEN, ParsedDestination, PortForwardPolicy, SshForwardType, SshPortForward,
    StructuredForwardInput, enforce_port_forward_policy, is_loopback_host, parse_port_forward_str,
    parse_port_forward_structured, parse_ssh_destination, validate_no_control_chars,
    validate_session_name, validate_ssh_host, validate_ssh_user, verify_network_connect_capability,
    verify_secret_use_capability,
};
pub use session_info::{SshSessionInfo, describe_session};
pub use ssh_config::{
    ConfigTrustLevel, MAX_PROXY_JUMP_HOPS, MAX_SSH_CONFIG_BYTES, ResolvedHostConfig, SshConfigFile,
    derive_opaque_identity_handle,
};
pub use tool::{
    DEFAULT_EXEC_TIMEOUT_MS, DEFAULT_MAX_OUTPUT_BYTES, MAX_EXEC_TIMEOUT_MS, MAX_OUTPUT_BYTES_CAP,
    OPENSSH_CLIENT_HANDLE, SSH_TOOL_ID, SshOp, SshTool, SshToolConfig,
};
pub use tramp::{
    MAX_TRAMP_PATH_LEN, TrampPath, TrampPathSyntax, encode_ssh_path, validate_remote_path,
};
pub use transport::{
    BuiltOpenSshCommand, ConfinedOpenSshTransport, ControlMasterArgMode, MockSshTransport,
    OpenSshCommandBuilder, OpenSshCommandOptions, OpenSshExecutionMode, RecordedSshExec,
    SshExecOutcome, SshTransport,
};
pub use uri::{ParsedSshUri, ResolvedSshLocation, parse_ssh_uri, resolve_ssh_uri};

/// Canonical OMS module identifier advertised in `oms-module.toml` and RPC `Hello`.
pub const MODULE_ID: &str = "oms/tool-ssh";

/// Canonical OMS publisher identifier advertised in `oms-module.toml`.
pub const PUBLISHER_ID: &str = "oms-dev";

/// Semantic package version of `oms-tool-ssh`.
pub const MODULE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Embedded `oms-module.toml` manifest for this tool module.
pub fn module_manifest_toml() -> &'static str {
    include_str!("../oms-module.toml")
}

/// Build the RPC [`HandshakeInfo`] advertised by `oms-tool-ssh`.
pub fn handshake_info(limits: &WireLimits) -> HandshakeInfo {
    default_handshake_info(
        MODULE_ID,
        MODULE_VERSION,
        TrustClass::ConfinedNative,
        &[ContractSlot::Tool],
        limits,
    )
}

/// Build a ready-to-serve [`RpcToolServer`] hosting [`SshTool`] for `config`.
pub fn build_rpc_server(config: SshToolConfig) -> RpcToolServer {
    let limits = WireLimits::default();
    RpcToolServer::new(handshake_info(&limits))
        .with_limits(limits)
        .with_tool(Arc::new(SshTool::new(config)))
}

/// Serve [`SshTool`] over confined Protobuf stdio RPC for `connection_epoch`.
pub async fn serve_tool_stdio(
    config: SshToolConfig,
    connection_epoch: ConnectionEpoch,
) -> Result<(), SdkError> {
    build_rpc_server(config).serve_stdio(connection_epoch).await
}
