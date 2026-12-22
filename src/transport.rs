//! Pluggable async [`SshTransport`] trait, hardened [`OpenSshCommandBuilder`] (`--` end-of-options,
//! `-oBatchMode=yes`, `-oStrictHostKeyChecking=yes`, `-oProxyCommand=none`, `-oPermitLocalCommand=no`,
//! clean env), OS-confined [`ConfinedOpenSshTransport`], and deterministic [`MockSshTransport`].

pub(crate) mod installed_client;
mod mock;
mod openssh_command;
mod openssh_process;
mod ssh_transport;

pub use self::{
    mock::{MockSshTransport, RecordedSshExec},
    openssh_command::{BuiltOpenSshCommand, OpenSshCommandBuilder},
    openssh_process::{ConfinedOpenSshTransport, OpenSshExecutionMode},
    ssh_transport::{SshExecOutcome, SshTransport},
};
