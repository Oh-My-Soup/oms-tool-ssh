//! Pure-Rust OpenSSH `known_hosts` parser and mandatory SHA-256 host-key pinning verifier
//! (Ed25519, ECDSA-nistp256/384/521, RSA) with zero Trust-On-First-Use (MITM fail-closed).

use crate::types::{SshError, DEFAULT_SSH_PORT};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Supported SSH host-key algorithms for `known_hosts` pinning.
pub const SUPPORTED_HOST_KEY_ALGORITHMS: &[&str] = &[
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "ssh-rsa",
    "rsa-sha2-256",
    "rsa-sha2-512",
];

fn canonical_wire_key_type(alg: &str) -> Option<&'static str> {
    match alg {
        "ssh-ed25519" => Some("ssh-ed25519"),
        "ecdsa-sha2-nistp256" => Some("ecdsa-sha2-nistp256"),
        "ecdsa-sha2-nistp384" => Some("ecdsa-sha2-nistp384"),
        "ecdsa-sha2-nistp521" => Some("ecdsa-sha2-nistp521"),
        "ssh-rsa" | "rsa-sha2-256" | "rsa-sha2-512" => Some("ssh-rsa"),
        _ => None,
    }
}

///Compute OpenSSH standard `SHA256:<base64-no-pad>` fingerprint over a raw RFC 4253 key blob.
pub fn compute_openssh_sha256_fingerprint(wire_blob: &[u8]) -> String {
    let digest = Sha256::digest(wire_blob);
    let b64 = base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest);
    format!("SHA256:{b64}")
}

/// Host public key presented by a remote SSH server during connection handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresentedHostKey {
    pub algorithm: String,
    pub wire_blob: Vec<u8>,
    pub sha256_fingerprint: String,
}

impl PresentedHostKey {
    /// Validate an RFC 4253 SSH public key wire blob and compute its `SHA256:...` fingerprint.
    pub fn from_wire_blob(algorithm: &str, wire_blob: Vec<u8>) -> Result<Self, SshError> {
        let expected_wire_type = canonical_wire_key_type(algorithm).ok_or_else(|| {
            SshError::InvalidArgument(format!(
                "unsupported SSH host key algorithm `{algorithm}`"
            ))
        })?;
        if wire_blob.len() < 8 {
            return Err(SshError::InvalidArgument(
                "SSH host key wire blob truncated (< 8 bytes)".to_owned(),
            ));
        }
        let type_len =
            u32::from_be_bytes([wire_blob[0], wire_blob[1], wire_blob[2], wire_blob[3]]) as usize;
        let type_end = 4usize.checked_add(type_len).ok_or_else(|| {
            SshError::InvalidArgument("SSH host key wire type length overflow".to_owned())
        })?;
        let actual_wire_type = wire_blob
            .get(4..type_end)
            .and_then(|s| std::str::from_utf8(s).ok())
            .ok_or_else(|| {
                SshError::InvalidArgument(
                    "SSH host key wire blob has malformed algorithm header".to_owned(),
                )
            })?;
        if actual_wire_type != expected_wire_type {
            return Err(SshError::InvalidArgument(format!(
                "SSH host key blob header `{actual_wire_type}` does not match declared `{expected_wire_type}`"
            )));
        }

        let sha256_fingerprint = compute_openssh_sha256_fingerprint(&wire_blob);
        Ok(Self {
            algorithm: expected_wire_type.to_owned(),
            wire_blob,
            sha256_fingerprint,
        })
    }

    /// Decode an OpenSSH base64 public key field (`<algorithm> <base64>`).
    pub fn from_openssh_base64(algorithm: &str, b64: &str) -> Result<Self, SshError> {
        let wire_blob = base64::engine::general_purpose::STANDARD
            .decode(b64.trim())
            .map_err(|e| {
                SshError::InvalidArgument(format!("invalid base64 SSH host key blob: {e}"))
            })?;
        Self::from_wire_blob(algorithm, wire_blob)
    }

    /// Construct a valid RFC 8709 `ssh-ed25519` public key from a 32-byte Ed25519 public key.
    pub fn ed25519_from_raw_32(pubkey_bytes: [u8; 32]) -> Self {
        let alg = b"ssh-ed25519";
        let mut blob = Vec::with_capacity(4 + alg.len() + 4 + 32);
        blob.extend_from_slice(&(alg.len() as u32).to_be_bytes());
        blob.extend_from_slice(alg);
        blob.extend_from_slice(&32u32.to_be_bytes());
        blob.extend_from_slice(&pubkey_bytes);
        Self::from_wire_blob("ssh-ed25519", blob).expect("valid RFC 8709 ssh-ed25519 wire blob")
    }

    /// Format this key as an OpenSSH `known_hosts` line for `(host, port)`.
    pub fn to_known_hosts_line(&self, host: &str, port: u16) -> String {
        let host_field = if port == DEFAULT_SSH_PORT {
            host.to_owned()
        } else {
            format!("[{host}]:{port}")
        };
        let b64 = base64::engine::general_purpose::STANDARD.encode(&self.wire_blob);
        format!("{host_field} {} {b64}", self.algorithm)
    }
}

/// Verified host-key proof returned on a successful `known_hosts` match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedHostKey {
    pub algorithm: String,
    pub sha256_fingerprint: String,
}

#[derive(Debug, Clone)]
struct KnownHostEntry {
    host_patterns: Vec<String>,
    algorithm: String,
    sha256_fingerprint: String,
    revoked: bool,
}

/// Verified `known_hosts` store enforcing mandatory host-key pinning (`StrictHostKeyChecking=yes`,
/// zero TOFU, fail-closed on `UnknownHostKey`, `RevokedHostKey`, or `HostKeyMismatch`).
#[derive(Debug, Clone, Default)]
pub struct KnownHostsStore {
    entries: Vec<KnownHostEntry>,
}

impl KnownHostsStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Parse standard OpenSSH `known_hosts` file contents.
    pub fn parse_known_hosts(content: &str) -> Result<Self, SshError> {
        let mut store = Self::new();
        for (idx, raw_line) in content.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }

            let mut parts = trimmed.split_whitespace();
            let first = parts.next().unwrap();
            let (revoked, is_ca, hosts_token) = if first.starts_with('@') {
                let marker = first;
                let Some(h) = parts.next() else {
                    return Err(SshError::InvalidArgument(format!(
                        "malformed known_hosts marker on line {line_no}"
                    )));
                };
                (marker == "@revoked", marker == "@cert-authority", h)
            } else {
                (false, false, first)
            };

            if is_ca {
                // CA certificate entries are skipped for direct host-key fingerprint pinning.
                continue;
            }
            if hosts_token.starts_with("|1|") {
                // Hashed HMAC-SHA1 hostnames cannot be matched without plain host pattern or salt HMAC;
                // skip unindexed hashed lines rather than trusting blindly.
                continue;
            }

            let alg = parts.next().ok_or_else(|| {
                SshError::InvalidArgument(format!(
                    "missing key algorithm in known_hosts line {line_no}"
                ))
            })?;
            let b64_key = parts.next().ok_or_else(|| {
                SshError::InvalidArgument(format!(
                    "missing base64 public key in known_hosts line {line_no}"
                ))
            })?;

            let parsed_key = PresentedHostKey::from_openssh_base64(alg, b64_key)?;
            let host_patterns: Vec<String> = hosts_token
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            if host_patterns.is_empty() {
                return Err(SshError::InvalidArgument(format!(
                    "empty host pattern in known_hosts line {line_no}"
                )));
            }

            store.entries.push(KnownHostEntry {
                host_patterns,
                algorithm: parsed_key.algorithm,
                sha256_fingerprint: parsed_key.sha256_fingerprint,
                revoked,
            });
        }
        Ok(store)
    }

    /// Pin a verified [`PresentedHostKey`] directly for `(host, port)`.
    pub fn pin_host_key(&mut self, host: &str, port: u16, key: &PresentedHostKey) {
        let pattern = canonical_known_host_pattern(host, port);
        self.entries.push(KnownHostEntry {
            host_patterns: vec![pattern],
            algorithm: key.algorithm.clone(),
            sha256_fingerprint: key.sha256_fingerprint.clone(),
            revoked: false,
        });
    }

    /// Pin an explicit `SHA256:<base64>` fingerprint for `(host, port)`.
    pub fn pin_fingerprint(
        &mut self,
        host: &str,
        port: u16,
        algorithm: &str,
        sha256_fingerprint: &str,
    ) -> Result<(), SshError> {
        let wire_alg = canonical_wire_key_type(algorithm).ok_or_else(|| {
            SshError::InvalidArgument(format!("unsupported host key algorithm `{algorithm}`"))
        })?;
        let fp = sha256_fingerprint.trim();
        let Some(b64_part) = fp.strip_prefix("SHA256:") else {
            return Err(SshError::InvalidArgument(
                "pinned fingerprint must start with `SHA256:`".to_owned(),
            ));
        };
        let decoded = base64::engine::general_purpose::STANDARD_NO_PAD
            .decode(b64_part.trim_end_matches('='))
            .map_err(|e| SshError::InvalidArgument(format!("invalid SHA256 fingerprint: {e}")))?;
        if decoded.len() != 32 {
            return Err(SshError::InvalidArgument(
                "SHA256 fingerprint must decode to 32 bytes".to_owned(),
            ));
        }

        let pattern = canonical_known_host_pattern(host, port);
        self.entries.push(KnownHostEntry {
            host_patterns: vec![pattern],
            algorithm: wire_alg.to_owned(),
            sha256_fingerprint: format!(
                "SHA256:{}",
                base64::engine::general_purpose::STANDARD_NO_PAD.encode(decoded)
            ),
            revoked: false,
        });
        Ok(())
    }

    /// Verify `presented` against pinned entries for `(host, port)`.
    ///
    /// - Fails closed with [`SshError::RevokedHostKey`] if a matching `@revoked` entry exists.
    /// - Fails closed with [`SshError::UnknownHostKey`] if no pinned entry matches `(host, port)`.
    /// - Fails closed with [`SshError::HostKeyMismatch`] if pinned fingerprints do not match `presented`.
    pub fn verify_host_key(
        &self,
        host: &str,
        port: u16,
        presented: &PresentedHostKey,
    ) -> Result<VerifiedHostKey, SshError> {
        let mut expected_fingerprints = Vec::new();
        let mut matched_valid = false;

        for entry in &self.entries {
            if !known_host_patterns_match(&entry.host_patterns, host, port) {
                continue;
            }
            if entry.revoked {
                if entry.sha256_fingerprint == presented.sha256_fingerprint {
                    return Err(SshError::RevokedHostKey {
                        host: host.to_owned(),
                        port,
                    });
                }
                continue;
            }

            if !expected_fingerprints.contains(&entry.sha256_fingerprint) {
                expected_fingerprints.push(entry.sha256_fingerprint.clone());
            }
            if entry.algorithm == presented.algorithm
                && entry.sha256_fingerprint == presented.sha256_fingerprint
            {
                matched_valid = true;
            }
        }

        if expected_fingerprints.is_empty() {
            return Err(SshError::UnknownHostKey {
                host: host.to_owned(),
                port,
            });
        }

        if !matched_valid {
            return Err(SshError::HostKeyMismatch {
                host: host.to_owned(),
                port,
                expected: expected_fingerprints,
                presented: presented.sha256_fingerprint.clone(),
            });
        }

        Ok(VerifiedHostKey {
            algorithm: presented.algorithm.clone(),
            sha256_fingerprint: presented.sha256_fingerprint.clone(),
        })
    }
}

fn canonical_known_host_pattern(host: &str, port: u16) -> String {
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
        .to_ascii_lowercase();
    if port == DEFAULT_SSH_PORT && !bare.contains(':') {
        bare
    } else {
        format!("[{bare}]:{port}")
    }
}

fn known_host_patterns_match(patterns: &[String], host: &str, port: u16) -> bool {
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
        .to_ascii_lowercase();
    let bracketed_with_port = format!("[{bare}]:{port}");

    let mut positive = false;
    for pat in patterns {
        let neg = pat.starts_with('!');
        let p = pat.strip_prefix('!').unwrap_or(pat).to_ascii_lowercase();

        let is_match = if p.starts_with('[') && p.contains("]:") {
            p == bracketed_with_port
        } else if port == DEFAULT_SSH_PORT {
            simple_host_glob(&p, &bare)
        } else {
            false
        };

        if is_match {
            if neg {
                return false;
            }
            positive = true;
        }
    }
    positive
}

fn simple_host_glob(pattern: &str, text: &str) -> bool {
    if !pattern.contains('*') && !pattern.contains('?') {
        return pattern == text;
    }
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti, mut star_pi, mut star_ti) = (0usize, 0usize, None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}
