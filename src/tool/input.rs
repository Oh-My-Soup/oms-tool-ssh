//! Arguments of a call of the SSH tool.

use oms_contracts::SecretHandleId;
use oms_sdk::SdkError;
use serde::{Deserialize, Serialize};

use crate::{
    error::SshError,
    security::{
        SshForwardType, SshPortForward, StructuredForwardInput, parse_port_forward_str,
        parse_port_forward_structured,
    },
};

/// Operations supported by [`SshTool`](super::SshTool) (`op` field).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SshOp {
    Connect,
    Disconnect,
    List,
    Forward,
    Unforward,
    Exec,
}

impl SshOp {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Connect => "connect",
            Self::Disconnect => "disconnect",
            Self::List => "list",
            Self::Forward => "forward",
            Self::Unforward => "unforward",
            Self::Exec => "exec",
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
pub(super) enum ForwardInputSpec {
    Single(String),
    Multiple(Vec<String>),
}

/// JSON input schema for [`SshTool`](super::SshTool).
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SshToolInput {
    pub(super) op: SshOp,
    #[serde(default)]
    pub(super) host: Option<String>,
    #[serde(default)]
    pub(super) name: Option<String>,
    #[serde(default)]
    pub(super) user: Option<String>,
    #[serde(default)]
    pub(super) port: Option<u16>,
    /// Opaque `SecretHandleId` for private-key authentication (R19).
    #[serde(default)]
    pub(super) key_handle: Option<String>,
    /// Opaque `SecretHandleId` for password authentication (R19).
    #[serde(default)]
    pub(super) password_handle: Option<String>,
    /// Forbidden raw password field — explicitly trapped to fail closed without echoing!
    #[serde(default)]
    pub(super) password: Option<String>,
    /// Forbidden raw private key / path field — explicitly trapped to fail closed without echoing!
    #[serde(default)]
    pub(super) key: Option<String>,
    #[serde(default)]
    pub(super) compat: Option<bool>,
    #[serde(default)]
    pub(super) forward: Option<ForwardInputSpec>,
    #[serde(default)]
    pub(super) forward_type: Option<SshForwardType>,
    #[serde(default)]
    pub(super) local_port: Option<u16>,
    #[serde(default)]
    pub(super) local_host: Option<String>,
    #[serde(default)]
    pub(super) remote_port: Option<u16>,
    #[serde(default)]
    pub(super) remote_host: Option<String>,
    #[serde(default)]
    pub(super) command: Option<String>,
    #[serde(default)]
    pub(super) uri: Option<String>,
    #[serde(default)]
    pub(super) timeout_ms: Option<u64>,
    #[serde(default)]
    pub(super) max_output_bytes: Option<usize>,
}

pub(super) fn validate_opaque_secret_handle(
    raw: &str,
    field_name: &str,
) -> Result<SecretHandleId, SshError> {
    if raw.contains("-----BEGIN")
        || raw.contains("PRIVATE KEY")
        || raw.contains('\n')
        || raw.contains('\r')
        || raw.contains(' ')
    {
        return Err(SshError::RawSecretRejected(format!(
            "`{field_name}` appears to contain raw key/secret material instead of an opaque SecretHandleId (R19)"
        )));
    }
    SecretHandleId::new(raw.to_owned())
        .map_err(|_| SshError::InvalidArgument(format!("invalid `{field_name}` identifier")))
}

pub(super) fn collect_requested_forwards(
    input: &SshToolInput,
) -> Result<Vec<SshPortForward>, SshError> {
    let default_type = input.forward_type.unwrap_or(SshForwardType::Local);
    let mut out = Vec::new();

    if let Some(fwd_spec) = &input.forward {
        match fwd_spec {
            ForwardInputSpec::Single(spec) => {
                if !spec.trim().is_empty() {
                    out.push(parse_port_forward_str(spec, default_type)?);
                }
            }
            ForwardInputSpec::Multiple(list) => {
                for item in list {
                    if !item.trim().is_empty() {
                        out.push(parse_port_forward_str(item, default_type)?);
                    }
                }
            }
        }
    }

    if input.local_port.is_some() || input.remote_port.is_some() {
        let structured = StructuredForwardInput {
            forward_type: input.forward_type,
            local_port: input.local_port,
            local_host: input.local_host.clone(),
            remote_port: input.remote_port,
            remote_host: input.remote_host.clone(),
        };
        out.push(parse_port_forward_structured(&structured, default_type)?);
    }

    Ok(out)
}

pub(super) fn parse_input(arguments: &serde_json::Value) -> Result<SshToolInput, SdkError> {
    SshToolInput::deserialize(arguments)
        .map_err(|error| SdkError::InvalidArgument(format!("invalid ssh tool arguments: {error}")))
}
