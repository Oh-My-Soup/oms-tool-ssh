//! OpenSSH as an optional feature of Windows, or another one in the search path.

use std::{env, path::PathBuf};

pub(super) const NULL_DEVICE: &str = "NUL";

/// The pipe of the `ssh-agent` service.
pub(super) const DEFAULT_AGENT: Option<&str> = Some(r"\\.\pipe\openssh-ssh-agent");

/// The first program found, or the path in the system folder if there is none, so that the error
/// of the start names it.
pub(super) fn find(name: &str) -> PathBuf {
    let file = format!("{name}.exe");
    let system_root =
        env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    let of_the_system = system_root.join(r"System32\OpenSSH").join(&file);
    if of_the_system.is_file() {
        return of_the_system;
    }
    env::split_paths(&env::var_os("PATH").unwrap_or_default())
        .filter(|folder| folder.is_absolute())
        .map(|folder| folder.join(&file))
        .find(|program| program.is_file())
        .unwrap_or(of_the_system)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_program_is_named_by_its_path_in_the_system_folder() {
        let path = find("oms-no-such-program");
        assert!(path.is_absolute());
        assert!(path.ends_with(r"System32\OpenSSH\oms-no-such-program.exe"));
    }
}
