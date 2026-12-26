//! Streaming, bounded, duplicate-key-rejecting JSON parser for `ssh.json` host configurations.
//!
//! Enforces duplicate-key rejection, `max_hosts`, `MAX_TAGS_PER_HOST`, strict schema keys, and
//! shallow fixed schema depth directly during streaming deserialization without buffering an
//! unbounded generic AST.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};

use super::{
    MAX_TAGS_PER_HOST, SshConfigWriterError, SshHostConfigFile, SshHostEntry, StrictHostKeyMode,
    validation::{
        is_forbidden_credential_key, normalize_identifier_ascii, reject_dangerous_directives,
        validate_host_alias,
    },
};

pub(super) fn parse_and_validate_document(
    content: &str,
    max_hosts: usize,
) -> Result<SshHostConfigFile, SshConfigWriterError> {
    let mut error_slot = None;
    let mut deserializer = serde_json::Deserializer::from_str(content);
    let parsed = RootDocumentSeed {
        max_hosts,
        error: &mut error_slot,
    }
    .deserialize(&mut deserializer);

    if let Some(domain_err) = error_slot {
        return Err(domain_err);
    }

    let doc = parsed.map_err(|err| SshConfigWriterError::CorruptConfig {
        reason: format!("invalid ssh.json syntax: {err}"),
    })?;
    deserializer
        .end()
        .map_err(|err| SshConfigWriterError::CorruptConfig {
            reason: format!("trailing data in ssh.json: {err}"),
        })?;

    Ok(doc)
}

fn fail_domain<ErrTy: de::Error>(
    slot: &mut Option<SshConfigWriterError>,
    error: SshConfigWriterError,
) -> ErrTy {
    if slot.is_none() {
        *slot = Some(error);
    }
    de::Error::custom("ssh.json validation failed")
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

struct RootDocumentSeed<'err> {
    max_hosts: usize,
    error: &'err mut Option<SshConfigWriterError>,
}

impl<'de> DeserializeSeed<'de> for RootDocumentSeed<'_> {
    type Value = SshHostConfigFile;

    fn deserialize<Deser>(self, deserializer: Deser) -> Result<Self::Value, Deser::Error>
    where
        Deser: de::Deserializer<'de>,
    {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for RootDocumentSeed<'_> {
    type Value = SshHostConfigFile;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an ssh.json root object")
    }

    fn visit_map<MapAcc>(self, mut map: MapAcc) -> Result<Self::Value, MapAcc::Error>
    where
        MapAcc: MapAccess<'de>,
    {
        let mut saw_hosts = false;
        let mut hosts = BTreeMap::new();

        while let Some(key) = map.next_key::<String>()? {
            if key == "hosts" {
                if saw_hosts {
                    return Err(fail_domain(
                        self.error,
                        SshConfigWriterError::CorruptConfig {
                            reason: "duplicate JSON object key".to_owned(),
                        },
                    ));
                }
                saw_hosts = true;
                hosts = map.next_value_seed(HostsMapSeed {
                    max_hosts: self.max_hosts,
                    error: self.error,
                })?;
                continue;
            }
            if is_forbidden_credential_key(&key) {
                return Err(fail_domain(
                    self.error,
                    SshConfigWriterError::RawCredentialRejected(format!(
                        "top-level credential field `{key}` is forbidden in ssh.json"
                    )),
                ));
            }
            if let Err(err) = reject_dangerous_key(&key, "ssh.json top-level key") {
                return Err(fail_domain(self.error, err));
            }
            return Err(fail_domain(
                self.error,
                SshConfigWriterError::CorruptConfig {
                    reason: format!("unknown top-level key `{key}` in ssh.json"),
                },
            ));
        }

        Ok(SshHostConfigFile { hosts })
    }
}

struct HostsMapSeed<'err> {
    max_hosts: usize,
    error: &'err mut Option<SshConfigWriterError>,
}

impl<'de> DeserializeSeed<'de> for HostsMapSeed<'_> {
    type Value = BTreeMap<String, SshHostEntry>;

    fn deserialize<Deser>(self, deserializer: Deser) -> Result<Self::Value, Deser::Error>
    where
        Deser: de::Deserializer<'de>,
    {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for HostsMapSeed<'_> {
    type Value = BTreeMap<String, SshHostEntry>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON object mapping host aliases to host entries")
    }

    fn visit_map<MapAcc>(self, mut map: MapAcc) -> Result<Self::Value, MapAcc::Error>
    where
        MapAcc: MapAccess<'de>,
    {
        let mut hosts = BTreeMap::new();

        while let Some(alias) = map.next_key::<String>()? {
            if hosts.contains_key(&alias) {
                return Err(fail_domain(
                    self.error,
                    SshConfigWriterError::CorruptConfig {
                        reason: "duplicate JSON object key".to_owned(),
                    },
                ));
            }
            let next_count = hosts.len().checked_add(1);
            if next_count.is_none_or(|count| count > self.max_hosts) {
                return Err(fail_domain(
                    self.error,
                    SshConfigWriterError::HostLimitExceeded {
                        limit: self.max_hosts,
                    },
                ));
            }
            if let Err(err) = validate_host_alias(&alias) {
                return Err(fail_domain(self.error, err));
            }
            let entry = map.next_value_seed(HostEntrySeed {
                alias: &alias,
                error: self.error,
            })?;
            if let Err(err) = entry.validate() {
                return Err(fail_domain(self.error, err));
            }
            hosts.insert(alias, entry);
        }

        Ok(hosts)
    }
}

struct HostEntrySeed<'alias, 'err> {
    alias: &'alias str,
    error: &'err mut Option<SshConfigWriterError>,
}

impl<'de> DeserializeSeed<'de> for HostEntrySeed<'_, '_> {
    type Value = SshHostEntry;

    fn deserialize<Deser>(self, deserializer: Deser) -> Result<Self::Value, Deser::Error>
    where
        Deser: de::Deserializer<'de>,
    {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for HostEntrySeed<'_, '_> {
    type Value = SshHostEntry;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an SSH host entry JSON object")
    }

    fn visit_map<MapAcc>(self, mut map: MapAcc) -> Result<Self::Value, MapAcc::Error>
    where
        MapAcc: MapAccess<'de>,
    {
        let mut seen_keys = BTreeSet::new();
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

        while let Some(key) = map.next_key::<String>()? {
            if !seen_keys.insert(key.clone()) {
                return Err(fail_domain(
                    self.error,
                    SshConfigWriterError::CorruptConfig {
                        reason: "duplicate JSON object key".to_owned(),
                    },
                ));
            }
            if is_forbidden_credential_key(&key) {
                return Err(fail_domain(
                    self.error,
                    SshConfigWriterError::RawCredentialRejected(format!(
                        "host `{}` contains forbidden plaintext credential field `{key}`",
                        self.alias
                    )),
                ));
            }
            if let Err(err) = reject_dangerous_key(&key, "ssh.json host key") {
                return Err(fail_domain(self.error, err));
            }

            match key.as_str() {
                "alias" => {
                    let inner_alias = map.next_value::<String>()?;
                    if inner_alias != self.alias {
                        return Err(fail_domain(
                            self.error,
                            SshConfigWriterError::CorruptConfig {
                                reason: format!(
                                    "host entry `alias` (`{inner_alias}`) does not match map key `{}`",
                                    self.alias
                                ),
                            },
                        ));
                    }
                }
                "host" => {
                    host = Some(map.next_value::<String>()?);
                }
                "user" | "username" => {
                    if saw_user_field {
                        return Err(fail_domain(
                            self.error,
                            SshConfigWriterError::CorruptConfig {
                                reason: format!(
                                    "host `{}` specifies both `user` and `username` fields",
                                    self.alias
                                ),
                            },
                        ));
                    }
                    saw_user_field = true;
                    user = map.next_value::<Option<String>>()?;
                }
                "port" => {
                    let raw_port = map.next_value::<Option<u64>>()?;
                    port = match raw_port {
                        None => None,
                        Some(0) => {
                            return Err(fail_domain(
                                self.error,
                                SshConfigWriterError::InvalidPort(0),
                            ));
                        }
                        Some(number) => match u16::try_from(number) {
                            Ok(valid_port) => Some(valid_port),
                            Err(_) => {
                                return Err(fail_domain(
                                    self.error,
                                    SshConfigWriterError::CorruptConfig {
                                        reason: format!(
                                            "port `{number}` exceeds maximum TCP port 65535"
                                        ),
                                    },
                                ));
                            }
                        },
                    };
                }
                "identity_file" | "keyPath" => {
                    if saw_identity_field {
                        return Err(fail_domain(
                            self.error,
                            SshConfigWriterError::CorruptConfig {
                                reason: format!(
                                    "host `{}` specifies both `identity_file` and `keyPath` fields",
                                    self.alias
                                ),
                            },
                        ));
                    }
                    saw_identity_field = true;
                    identity_file = map.next_value::<Option<String>>()?;
                }
                "known_hosts_path" => {
                    known_hosts_path = map.next_value::<Option<String>>()?;
                }
                "strict_host_key_mode" => {
                    let raw_mode = map.next_value::<Option<String>>()?;
                    strict_host_key_mode = match raw_mode {
                        None => None,
                        Some(mode_str) => match StrictHostKeyMode::parse_strict(&mode_str) {
                            Ok(mode) => Some(mode),
                            Err(err) => return Err(fail_domain(self.error, err)),
                        },
                    };
                }
                "host_key_fingerprint" => {
                    host_key_fingerprint = map.next_value::<Option<String>>()?;
                }
                "description" => {
                    description = map.next_value::<Option<String>>()?;
                }
                "tags" => {
                    tags = map.next_value_seed(OptionalBoundedTagsSeed { error: self.error })?;
                }
                "compat" => {
                    compat = map.next_value::<Option<bool>>()?;
                }
                unknown => {
                    return Err(fail_domain(
                        self.error,
                        SshConfigWriterError::CorruptConfig {
                            reason: format!("unknown field `{unknown}` in host `{}`", self.alias),
                        },
                    ));
                }
            }
        }

        let Some(host_addr) = host else {
            return Err(fail_domain(
                self.error,
                SshConfigWriterError::InvalidHost(format!(
                    "host `{}` is missing required `host` address",
                    self.alias
                )),
            ));
        };

        Ok(SshHostEntry {
            alias: self.alias.to_owned(),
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
}

struct OptionalBoundedTagsSeed<'err> {
    error: &'err mut Option<SshConfigWriterError>,
}

impl<'de> DeserializeSeed<'de> for OptionalBoundedTagsSeed<'_> {
    type Value = Vec<String>;

    fn deserialize<Deser>(self, deserializer: Deser) -> Result<Self::Value, Deser::Error>
    where
        Deser: de::Deserializer<'de>,
    {
        deserializer.deserialize_option(self)
    }
}

impl<'de> Visitor<'de> for OptionalBoundedTagsSeed<'_> {
    type Value = Vec<String>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("null or a bounded array of tag strings")
    }

    fn visit_none<ErrTy>(self) -> Result<Self::Value, ErrTy>
    where
        ErrTy: de::Error,
    {
        Ok(Vec::new())
    }

    fn visit_some<Deser>(self, deserializer: Deser) -> Result<Self::Value, Deser::Error>
    where
        Deser: de::Deserializer<'de>,
    {
        deserializer.deserialize_seq(BoundedTagsSeqSeed { error: self.error })
    }
}

struct BoundedTagsSeqSeed<'err> {
    error: &'err mut Option<SshConfigWriterError>,
}

impl<'de> Visitor<'de> for BoundedTagsSeqSeed<'_> {
    type Value = Vec<String>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a bounded array of tag strings")
    }

    fn visit_seq<SeqAcc>(self, mut seq: SeqAcc) -> Result<Self::Value, SeqAcc::Error>
    where
        SeqAcc: SeqAccess<'de>,
    {
        let mut tags = Vec::new();
        while let Some(tag) = seq.next_element::<String>()? {
            let next_count = tags.len().checked_add(1);
            if next_count.is_none_or(|count| count > MAX_TAGS_PER_HOST) {
                return Err(fail_domain(
                    self.error,
                    SshConfigWriterError::InvalidMetadata {
                        field: "tags",
                        reason: format!("exceeds maximum of {MAX_TAGS_PER_HOST} tags"),
                    },
                ));
            }
            tags.push(tag);
        }
        Ok(tags)
    }
}
