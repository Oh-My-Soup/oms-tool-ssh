//! Public summary of an SSH session.

use serde::{Deserialize, Serialize};

use crate::{
    host_info::{SshHostInfo, describe_host_info},
    security::SshPortForward,
};

/// Public session summary returned by [`crate::SshTool`] (never contains secret handles or raw secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshSessionInfo {
    pub name: String,
    pub address: String,
    pub auth: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_info: Option<SshHostInfo>,
    pub ad_hoc: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forwards: Vec<SshPortForward>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_key_fingerprint: Option<String>,
}

/// Format an [`SshSessionInfo`] summary line matching upstream `describeSession`.
pub fn describe_session(session: &SshSessionInfo) -> String {
    let forwards_suffix = if session.forwards.is_empty() {
        String::new()
    } else {
        let specs = session
            .forwards
            .iter()
            .map(|forward| format!("{} {}", forward.flag, forward.spec))
            .collect::<Vec<_>>()
            .join(", ");
        format!(" · forwards: {specs}")
    };
    let origin_kind = if session.ad_hoc {
        "open session"
    } else {
        "configured host"
    };
    format!(
        "{} → {} · {} auth · {} · {}{}",
        session.name,
        session.address,
        session.auth,
        describe_host_info(session.host_info.as_ref()),
        origin_kind,
        forwards_suffix
    )
}
