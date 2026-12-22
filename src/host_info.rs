//! Operating system and shell of a remote host.

use serde::{Deserialize, Serialize};

/// Probed remote OS and shell facts (matching upstream `SSHHostInfo`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshHostInfo {
    pub os: String,
    pub shell: String,
    #[serde(default)]
    pub compat_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compat_shell: Option<String>,
}

impl SshHostInfo {
    pub fn linux_bash() -> Self {
        Self {
            os: "linux".to_owned(),
            shell: "bash".to_owned(),
            compat_enabled: false,
            compat_shell: None,
        }
    }

    pub fn windows_compat_bash() -> Self {
        Self {
            os: "windows".to_owned(),
            shell: "cmd".to_owned(),
            compat_enabled: true,
            compat_shell: Some("bash".to_owned()),
        }
    }

    pub fn windows_cmd() -> Self {
        Self {
            os: "windows".to_owned(),
            shell: "cmd".to_owned(),
            compat_enabled: false,
            compat_shell: None,
        }
    }
}

/// Format remote host OS/shell info matching upstream `describeHostInfo`:
/// `"linux/bash"`, `"windows/cmd"`, `"windows/powershell"`, `"windows/bash (compat)"`, or `"probing"`.
pub fn describe_host_info(info: Option<&SshHostInfo>) -> String {
    let Some(info) = info else {
        return "probing".to_owned();
    };
    if info.os == "windows" {
        if info.compat_enabled {
            let compat = info.compat_shell.as_deref().unwrap_or("bash");
            return format!("windows/{compat} (compat)");
        }
        let sh = if info.shell == "powershell" {
            "powershell"
        } else {
            "cmd"
        };
        return format!("windows/{sh}");
    }
    format!("{}/{}", info.os, info.shell)
}
