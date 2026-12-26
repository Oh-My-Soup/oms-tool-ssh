//! Strict duplicate-key-rejecting JSON parser for `ssh.json` host configurations.

use std::{collections::BTreeMap, fmt};

use serde::{
    Deserialize,
    de::{self, MapAccess, Visitor},
};

use super::{
    MAX_TAGS_PER_HOST, SshConfigWriterError, SshHostConfigFile, SshHostEntry, StrictHostKeyMode,
    validation::{
        is_forbidden_credential_key, normalize_identifier_ascii, reject_dangerous_directives,
        validate_host_alias,
    },
};

/// JSON value wrapper whose object parser rejects duplicate keys fail-closed.
#[derive(Deserialize)]
#[serde(untagged)]
enum StrictJsonValue {
    Null,
    Bool(bool),
    Uint(u64),
    Int(i64),
    Float(f64),
    String(String),
    Array(Vec<Self>),
    Object(UniqueJsonObject),
}

struct UniqueJsonObject(BTreeMap<String, StrictJsonValue>);

impl<'de> Deserialize<'de> for UniqueJsonObject {
    fn deserialize<Deser>(deserializer: Deser) -> Result<Self, Deser::Error>
    where
        Deser: de::Deserializer<'de>,
    {
        struct UniqueObjectVisitor;

        impl<'de> Visitor<'de> for UniqueObjectVisitor {
            type Value = UniqueJsonObject;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object with unique keys")
            }

            fn visit_map<MapAcc>(self, mut map: MapAcc) -> Result<Self::Value, MapAcc::Error>
            where
                MapAcc: MapAccess<'de>,
            {
                let mut entries = BTreeMap::new();
                while let Some((key, value)) = map.next_entry::<String, StrictJsonValue>()? {
                    if entries.contains_key(&key) {
                        return Err(de::Error::custom("duplicate JSON object key"));
                    }
                    entries.insert(key, value);
                }
                Ok(UniqueJsonObject(entries))
            }
        }

        deserializer.deserialize_map(UniqueObjectVisitor)
    }
}

pub(super) fn parse_and_validate_document(
    content: &str,
    max_hosts: usize,
) -> Result<SshHostConfigFile, SshConfigWriterError> {
    let root_obj: UniqueJsonObject =
        serde_json::from_str(content).map_err(|err| SshConfigWriterError::CorruptConfig {
            reason: format!("invalid ssh.json syntax: {err}"),
        })?;

    let mut hosts_value = None;
    for (key, value) in root_obj.0 {
        if is_forbidden_credential_key(&key) {
            return Err(SshConfigWriterError::RawCredentialRejected(format!(
                "top-level credential field `{key}` is forbidden in ssh.json"
            )));
        }
        reject_dangerous_key(&key, "ssh.json top-level key")?;
        if key == "hosts" {
            hosts_value = Some(value);
        } else {
            return Err(SshConfigWriterError::CorruptConfig {
                reason: format!("unknown top-level key `{key}` in ssh.json"),
            });
        }
    }

    let Some(raw_hosts) = hosts_value else {
        return Ok(SshHostConfigFile::default());
    };
    let StrictJsonValue::Object(hosts_map) = raw_hosts else {
        return Err(SshConfigWriterError::CorruptConfig {
            reason: "`hosts` must be a JSON object".to_owned(),
        });
    };

    if hosts_map.0.len() > max_hosts {
        return Err(SshConfigWriterError::HostLimitExceeded { limit: max_hosts });
    }

    let mut hosts = BTreeMap::new();
    for (alias, raw_entry) in hosts_map.0 {
        validate_host_alias(&alias)?;
        let entry = parse_host_entry(&alias, raw_entry)?;
        entry.validate()?;
        hosts.insert(alias, entry);
    }

    Ok(SshHostConfigFile { hosts })
}

fn reject_dangerous_key(key: &str, field: &str) -> Result<(), SshConfigWriterError> {
    reject_dangerous_directives(key, field)?;
    let compact = normalize_identifier_ascii(key);
    if matches!(compact.as_str(), "match" | "include") {
        return Err(SshConfigWriterError::DangerousDirectiveRejected(format!(
            "`{field}` contains forbidden SSH directive `{compact}`"
        )));
    }
    Ok(())
}

fn parse_host_entry(
    alias: &str,
    raw_entry: StrictJsonValue,
) -> Result<SshHostEntry, SshConfigWriterError> {
    let StrictJsonValue::Object(fields) = raw_entry else {
        return Err(SshConfigWriterError::CorruptConfig {
            reason: format!("host entry `{alias}` must be a JSON object"),
        });
    };

    let mut host: Option<String> = None;
    let mut user: Option<String> = None;
    let mut saw_user_field = false;
    let mut port: Option<u16> = None;
    let mut identity_file: Option<String> = None;
    let mut saw_identity_field = false;
    let mut known_hosts_path: Option<String> = None;
    let mut strict_host_key_mode: Option<StrictHostKeyMode> = None;
    let mut host_key_fingerprint: Option<String> = None;
    let mut description: Option<String> = None;
    let mut tags: Vec<String> = Vec::new();
    let mut compat: Option<bool> = None;

    for (key, value) in fields.0 {
        if is_forbidden_credential_key(&key) {
            return Err(SshConfigWriterError::RawCredentialRejected(format!(
                "host `{alias}` contains forbidden plaintext credential field `{key}`"
            )));
        }
        reject_dangerous_key(&key, "ssh.json host key")?;

        match key.as_str() {
            "alias" => {
                let inner_alias = expect_string(value, "alias")?;
                if inner_alias != alias {
                    return Err(SshConfigWriterError::CorruptConfig {
                        reason: format!(
                            "host entry `alias` (`{inner_alias}`) does not match map key `{alias}`"
                        ),
                    });
                }
            }
            "host" => {
                host = Some(expect_string(value, "host")?);
            }
            "user" | "username" => {
                if saw_user_field {
                    return Err(SshConfigWriterError::CorruptConfig {
                        reason: format!(
                            "host `{alias}` specifies both `user` and `username` fields"
                        ),
                    });
                }
                saw_user_field = true;
                user = expect_optional_string(value, "user")?;
            }
            "port" => {
                port = expect_optional_port(&value)?;
            }
            "identity_file" | "keyPath" => {
                if saw_identity_field {
                    return Err(SshConfigWriterError::CorruptConfig {
                        reason: format!(
                            "host `{alias}` specifies both `identity_file` and `keyPath` fields"
                        ),
                    });
                }
                saw_identity_field = true;
                identity_file = expect_optional_string(value, "identity_file")?;
            }
            "known_hosts_path" => {
                known_hosts_path = expect_optional_string(value, "known_hosts_path")?;
            }
            "strict_host_key_mode" => {
                strict_host_key_mode = match expect_optional_string(value, "strict_host_key_mode")?
                {
                    Some(raw_mode) => Some(StrictHostKeyMode::parse_strict(&raw_mode)?),
                    None => None,
                };
            }
            "host_key_fingerprint" => {
                host_key_fingerprint = expect_optional_string(value, "host_key_fingerprint")?;
            }
            "description" => {
                description = expect_optional_string(value, "description")?;
            }
            "tags" => {
                tags = expect_optional_string_list(value, "tags")?;
            }
            "compat" => {
                compat = expect_optional_bool(&value, "compat")?;
            }
            unknown => {
                return Err(SshConfigWriterError::CorruptConfig {
                    reason: format!("unknown field `{unknown}` in host `{alias}`"),
                });
            }
        }
    }

    let Some(host_addr) = host else {
        return Err(SshConfigWriterError::InvalidHost(format!(
            "host `{alias}` is missing required `host` address"
        )));
    };

    Ok(SshHostEntry {
        alias: alias.to_owned(),
        host: host_addr,
        user,
        port,
        identity_file,
        known_hosts_path,
        strict_host_key_mode,
        host_key_fingerprint,
        description,
        tags,
        compat,
    })
}

fn expect_string(
    value: StrictJsonValue,
    field: &'static str,
) -> Result<String, SshConfigWriterError> {
    match value {
        StrictJsonValue::String(text) => Ok(text),
        _ => Err(SshConfigWriterError::CorruptConfig {
            reason: format!("field `{field}` must be a string"),
        }),
    }
}

fn expect_optional_string(
    value: StrictJsonValue,
    field: &'static str,
) -> Result<Option<String>, SshConfigWriterError> {
    match value {
        StrictJsonValue::Null => Ok(None),
        StrictJsonValue::String(text) => Ok(Some(text)),
        _ => Err(SshConfigWriterError::CorruptConfig {
            reason: format!("field `{field}` must be a string or null"),
        }),
    }
}

fn expect_optional_bool(
    value: &StrictJsonValue,
    field: &'static str,
) -> Result<Option<bool>, SshConfigWriterError> {
    match value {
        StrictJsonValue::Null => Ok(None),
        StrictJsonValue::Bool(flag) => Ok(Some(*flag)),
        _ => Err(SshConfigWriterError::CorruptConfig {
            reason: format!("field `{field}` must be a boolean or null"),
        }),
    }
}

fn expect_optional_port(value: &StrictJsonValue) -> Result<Option<u16>, SshConfigWriterError> {
    match value {
        StrictJsonValue::Null => Ok(None),
        StrictJsonValue::Uint(number) => {
            if *number == 0 {
                return Err(SshConfigWriterError::InvalidPort(0));
            }
            let port = u16::try_from(*number).map_err(|_| SshConfigWriterError::CorruptConfig {
                reason: format!("port `{number}` exceeds maximum TCP port 65535"),
            })?;
            Ok(Some(port))
        }
        StrictJsonValue::Int(number) => Err(SshConfigWriterError::CorruptConfig {
            reason: format!("port `{number}` must be between 1 and 65535"),
        }),
        StrictJsonValue::Float(number) => Err(SshConfigWriterError::CorruptConfig {
            reason: format!("port `{number}` must be an integer between 1 and 65535"),
        }),
        _ => Err(SshConfigWriterError::CorruptConfig {
            reason: "field `port` must be an integer or null".to_owned(),
        }),
    }
}

fn expect_optional_string_list(
    value: StrictJsonValue,
    field: &'static str,
) -> Result<Vec<String>, SshConfigWriterError> {
    match value {
        StrictJsonValue::Null => Ok(Vec::new()),
        StrictJsonValue::Array(items) => {
            let mut out = Vec::with_capacity(items.len().min(MAX_TAGS_PER_HOST));
            for item in items {
                out.push(expect_string(item, field)?);
            }
            Ok(out)
        }
        _ => Err(SshConfigWriterError::CorruptConfig {
            reason: format!("field `{field}` must be an array of strings"),
        }),
    }
}
