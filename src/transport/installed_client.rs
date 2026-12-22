//! Where the system keeps the OpenSSH programs, and what they expect there.

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

use std::path::PathBuf;

#[cfg(unix)]
use self::unix as system;
#[cfg(windows)]
use self::windows as system;

/// A file without content.
pub(super) const NULL_DEVICE: &str = system::NULL_DEVICE;

pub(crate) fn ssh_program() -> PathBuf {
    system::find("ssh")
}

pub(crate) fn keyscan_program() -> PathBuf {
    system::find("ssh-keyscan")
}

/// Address of the agent if no variable names one. Only Windows has a fixed address.
pub(crate) const fn default_agent() -> Option<&'static str> {
    system::DEFAULT_AGENT
}
