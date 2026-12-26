//! Pluggable async [`SshTransport`] trait, hardened [`OpenSshCommandBuilder`] (`--` end-of-options,
//! `-oBatchMode=yes`, `-oStrictHostKeyChecking=yes`, `-oProxyCommand=none`, `-oPermitLocalCommand=no`,
//! clean env), OS-confined [`ConfinedOpenSshTransport`], and deterministic [`MockSshTransport`].

pub(crate) mod installed_client;
mod mock;
mod openssh_command;
pub(crate) mod openssh_process;
mod ssh_transport;

pub(crate) use self::openssh_process::SpawnedShellProcess;
pub use self::{
    mock::{MockSshTransport, RecordedSshExec},
    openssh_command::{
        BuiltOpenSshCommand, ControlMasterArgMode, OpenSshCommandBuilder, OpenSshCommandOptions,
    },
    openssh_process::{ConfinedOpenSshTransport, OpenSshExecutionMode},
    ssh_transport::{SshExecOutcome, SshTransport},
};
