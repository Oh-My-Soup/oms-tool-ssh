//! Checks of an SSH destination against the granted capabilities.

use oms_contracts::{CapabilitySpec, NetworkProtocol, SecretHandleId};

use crate::{endpoint::DEFAULT_SSH_PORT, error::SshError};

/// Verify that `(resolved_host, resolved_port)` is authorized by an explicit
/// [`CapabilitySpec::NetworkConnect`] grant (`protocol == Tcp`).
pub fn verify_network_connect_capability(
    resolved_host: &str,
    resolved_port: u16,
    granted_capabilities: &[CapabilitySpec],
) -> Result<(), SshError> {
    let bare = resolved_host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(resolved_host);
    let host_fmt = if bare.contains(':') {
        format!("[{bare}]")
    } else {
        bare.to_owned()
    };

    let expected_tcp = format!("tcp://{host_fmt}:{resolved_port}");
    let expected_ssh = format!("ssh://{host_fmt}:{resolved_port}");
    let expected_bare = format!("{host_fmt}:{resolved_port}");
    let expected_default_host =
        (resolved_port == DEFAULT_SSH_PORT).then(|| format!("tcp://{host_fmt}"));
    let wildcard_port = format!("tcp://*:{resolved_port}");

    let allowed = granted_capabilities.iter().any(|cap| match cap {
        CapabilitySpec::NetworkConnect {
            origin,
            protocol: NetworkProtocol::Tcp,
            ..
        } => {
            origin.eq_ignore_ascii_case(&expected_tcp)
                || origin.eq_ignore_ascii_case(&expected_ssh)
                || origin.eq_ignore_ascii_case(&expected_bare)
                || expected_default_host
                    .as_deref()
                    .is_some_and(|expected| origin.eq_ignore_ascii_case(expected))
                || origin == &wildcard_port
                || origin == "tcp://*:*"
        }
        _ => false,
    });

    if !allowed {
        return Err(SshError::CapabilityDenied(format!(
            "NetworkConnect capability not granted for SSH destination `{expected_tcp}`"
        )));
    }
    Ok(())
}

/// Optionally verify [`CapabilitySpec::SecretUse`] when `require_secret_use_cap` is enabled.
pub fn verify_secret_use_capability(
    secret_handle: &SecretHandleId,
    destination_origin: &str,
    granted_capabilities: &[CapabilitySpec],
) -> Result<(), SshError> {
    let allowed = granted_capabilities.iter().any(|cap| match cap {
        CapabilitySpec::SecretUse {
            secret_handle: granted_handle,
            destination_origin: granted_origin,
            ..
        } => {
            granted_handle == secret_handle
                && (granted_origin.eq_ignore_ascii_case(destination_origin)
                    || granted_origin == "*")
        }
        _ => false,
    });

    if !allowed {
        return Err(SshError::CapabilityDenied(format!(
            "SecretUse capability not granted for destination `{destination_origin}`"
        )));
    }
    Ok(())
}
