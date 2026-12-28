//! SSH security hardening: zero option-injection / command-injection validators,
//! destination & port-forward parsers, loopback/privileged-port enforcement, and
//! `NetworkConnect` / `SecretUse` capability checks (RFC-0001 v5 §4.3, R19, B5).

mod capability_grants;
mod control_chars;
mod destination;
mod identifiers;
#[cfg(any(target_os = "macos", test))]
pub(crate) mod macos_acl;
mod port_forward;

pub use self::{
    capability_grants::{verify_network_connect_capability, verify_secret_use_capability},
    control_chars::validate_no_control_chars,
    destination::{ParsedDestination, parse_port_str, parse_ssh_destination},
    identifiers::{
        MAX_SESSION_NAME_LEN, validate_session_name, validate_ssh_host, validate_ssh_user,
    },
    port_forward::{
        PortForwardPolicy, SshForwardType, SshPortForward, StructuredForwardInput,
        enforce_port_forward_policy, is_loopback_host, parse_port_forward_str,
        parse_port_forward_structured,
    },
};
