//! OpenSSH as part of the system.

use std::path::{Path, PathBuf};

pub(super) const NULL_DEVICE: &str = "/dev/null";
pub(super) const DEFAULT_AGENT: Option<&str> = None;

pub(super) fn find(name: &str) -> PathBuf {
    Path::new("/usr/bin").join(name)
}
