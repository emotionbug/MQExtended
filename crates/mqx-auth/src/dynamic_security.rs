//! Native implementation of Mosquitto 2.1.4's `plugins/dynamic-security`.

mod acl;
mod control;
mod init;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Value, json};
use sha2::Sha512;

use crate::PasswordHash;
pub use control::{DynsecRequest, DynsecResult};

pub const DYNSEC_CONTROL_TOPIC: &str = "$CONTROL/dynamic-security/v1";
pub const DYNSEC_RESPONSE_TOPIC: &str = "$CONTROL/dynamic-security/v1/response";

const PRIORITY_MAX: i32 = 100_000;
const DEFAULT_ACL_TYPES: [&str; 4] = [
    "publishClientSend",
    "publishClientReceive",
    "subscribe",
    "unsubscribe",
];

/// Plugin state. The journal encoding retains the resolved model; `to_json` writes
/// the Mosquitto file format, including the group-to-client membership lists.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(from = "SavedPolicy")]
pub struct DynamicSecurity {
    clients: BTreeMap<String, Client>,
    groups: BTreeMap<String, Group>,
    roles: BTreeMap<String, Role>,
    anonymous_group: Option<String>,
    defaults: [bool; 4],
    change_index: i64,
}

// Same field names and positions as the snapshot. The reverse links depend on
// both owner and target maps and must be rebuilt after all fields are loaded.
#[derive(Deserialize)]
struct SavedPolicy {
    clients: BTreeMap<String, Client>,
    groups: BTreeMap<String, Group>,
    roles: BTreeMap<String, Role>,
    anonymous_group: Option<String>,
    defaults: [bool; 4],
    change_index: i64,
}

impl From<SavedPolicy> for DynamicSecurity {
    fn from(policy: SavedPolicy) -> Self {
        Self {
            clients: policy.clients,
            groups: policy.groups,
            roles: policy.roles,
            anonymous_group: policy.anonymous_group,
            defaults: policy.defaults,
            change_index: policy.change_index,
        }
        .indexed()
    }
}

impl fmt::Debug for DynamicSecurity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DynamicSecurity")
            .field("clients", &self.clients.len())
            .field("groups", &self.groups.len())
            .field("roles", &self.roles.len())
            .field("change_index", &self.change_index)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct Client {
    text: Text,
    client_id: Option<String>,
    disabled: bool,
    password: Option<EncodedPassword>,
    roles: Vec<Membership>,
    groups: Vec<Membership>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct Group {
    text: Text,
    roles: Vec<Membership>,
    #[serde(skip)]
    members: BTreeMap<String, i32>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct Role {
    text: Text,
    allow_wildcards: bool,
    acls: RoleAcls,
    #[serde(skip)]
    clients: BTreeSet<String>,
    #[serde(skip)]
    groups: BTreeSet<String>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct Text {
    name: Option<String>,
    description: Option<String>,
}

impl Text {
    fn load(value: &Value) -> Self {
        Self {
            name: string(value, "textname").map(str::to_owned),
            description: string(value, "textdescription").map(str::to_owned),
        }
    }

    fn update(&mut self, value: &Value) {
        if let Some(name) = string(value, "textname") {
            self.name = Some(name.to_owned());
        }
        if let Some(description) = string(value, "textdescription") {
            self.description = Some(description.to_owned());
        }
    }

    fn write(&self, value: &mut Value) {
        if let Some(name) = &self.name {
            value["textname"] = json!(name);
        }
        if let Some(description) = &self.description {
            value["textdescription"] = json!(description);
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Membership {
    name: String,
    priority: i32,
}

impl Membership {
    fn json(&self, key: &str) -> Value {
        let mut value = json!({ key: self.name });
        if self.priority != -1 {
            value["priority"] = json!(self.priority);
        }
        value
    }
}

fn insert_membership(memberships: &mut Vec<Membership>, name: &str, priority: i32) -> bool {
    if memberships.iter().any(|m| m.name == name) {
        return false;
    }
    // rolelist.c: rolelist_cmp; grouplist.c: dynsec_grouplist__cmp.
    let index = memberships.partition_point(|m| {
        m.priority > priority || (m.priority == priority && m.name.as_str() < name)
    });
    memberships.insert(
        index,
        Membership {
            name: name.into(),
            priority,
        },
    );
    true
}

// rolelist.c: rolelist_cmp; grouplist.c: dynsec_grouplist__cmp.
// Batch callers deduplicate before sorting to keep the first priority.
fn sort_memberships(memberships: &mut [Membership]) {
    memberships.sort_unstable_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| a.name.cmp(&b.name))
    });
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
enum AclType {
    Send,
    Receive,
    SubLiteral,
    SubPattern,
    UnsubLiteral,
    UnsubPattern,
}

impl AclType {
    fn is_literal(self) -> bool {
        matches!(self, Self::SubLiteral | Self::UnsubLiteral)
    }

    const ALL: [Self; 6] = [
        Self::Send,
        Self::Receive,
        Self::SubLiteral,
        Self::SubPattern,
        Self::UnsubLiteral,
        Self::UnsubPattern,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::Send => "publishClientSend",
            Self::Receive => "publishClientReceive",
            Self::SubLiteral => "subscribeLiteral",
            Self::SubPattern => "subscribePattern",
            Self::UnsubLiteral => "unsubscribeLiteral",
            Self::UnsubPattern => "unsubscribePattern",
        }
    }

    fn parse(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|kind| kind.name().eq_ignore_ascii_case(name))
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Acl {
    kind: AclType,
    topic: String,
    priority: i32,
    allow: bool,
}

// Keep the snapshot field a plain list in priority/wire order; only the two
// exact-match ACL types have a separate search order.
#[derive(Clone, Default, Serialize)]
#[serde(transparent)]
struct RoleAcls {
    entries: Vec<Acl>,
    #[serde(skip)]
    literal_indices: Vec<usize>,
}

impl<'de> Deserialize<'de> for RoleAcls {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        Vec::deserialize(de).map(Self::new)
    }
}

impl RoleAcls {
    fn new(entries: Vec<Acl>) -> Self {
        let mut literal_indices: Vec<_> = entries
            .iter()
            .enumerate()
            .filter_map(|(index, acl)| acl.kind.is_literal().then_some(index))
            .collect();
        literal_indices.sort_unstable_by(|&left, &right| {
            let a = &entries[left];
            let b = &entries[right];
            (a.kind, a.topic.as_str(), left).cmp(&(b.kind, b.topic.as_str(), right))
        });
        Self {
            entries,
            literal_indices,
        }
    }

    fn literal_position(&self, kind: AclType, topic: &str) -> usize {
        self.literal_indices.partition_point(|&index| {
            let acl = &self.entries[index];
            (acl.kind, acl.topic.as_str()) < (kind, topic)
        })
    }

    fn literal(&self, kind: AclType, topic: &str) -> Option<bool> {
        let acl = &self.entries[*self
            .literal_indices
            .get(self.literal_position(kind, topic))?];
        (acl.kind == kind && acl.topic == topic).then_some(acl.allow)
    }

    fn insert(&mut self, index: usize, acl: Acl) {
        let literal_position = acl
            .kind
            .is_literal()
            .then(|| self.literal_position(acl.kind, &acl.topic));
        for at in &mut self.literal_indices {
            if *at >= index {
                *at += 1;
            }
        }
        if let Some(position) = literal_position {
            self.literal_indices.insert(position, index);
        }
        self.entries.insert(index, acl);
    }

    fn remove(&mut self, index: usize) {
        self.entries.remove(index);
        self.literal_indices.retain_mut(|at| {
            if *at == index {
                return false;
            }
            if *at > index {
                *at -= 1;
            }
            true
        });
        reclaim_after_removal(&mut self.entries);
        reclaim_after_removal(&mut self.literal_indices);
    }
}

fn reclaim_after_removal<T>(entries: &mut Vec<T>) {
    // The C role and ACL lists free removed nodes. Keep spare room for
    // small edits without retaining the largest past version of the policy.
    if entries.capacity() > entries.len().saturating_mul(4).max(16) {
        entries.shrink_to(2 * entries.len());
    }
}

impl Acl {
    fn from_json(kind: AclType, topic: &str, value: &Value) -> Self {
        Self {
            kind,
            topic: topic.to_owned(),
            priority: integer(value, "priority", 0).clamp(-PRIORITY_MAX, PRIORITY_MAX),
            allow: item(value, "allow")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        }
    }
}

impl Role {
    // roles.c: dynsec_roles__acl_load, insert_acl_cmp.
    fn load_acls(value: &Value) -> Option<RoleAcls> {
        let mut seen = BTreeSet::new();
        let mut entries = Vec::new();
        for acl in item(value, "acls")?.as_array()? {
            if let Some(topic) = string(acl, "topic").filter(|s| !s.is_empty())
                && let Some(kind) = string(acl, "acltype").and_then(AclType::parse)
                && seen.insert((kind, topic))
            {
                entries.push(Acl::from_json(kind, topic, acl));
            }
        }
        // First occurrence wins for duplicate topics; equal priorities keep
        // input order within the ACL type, as with successive insertions.
        entries.sort_by_key(|acl| (acl.kind, std::cmp::Reverse(acl.priority)));
        Some(RoleAcls::new(entries))
    }

    fn insert_acl(&mut self, kind: AclType, topic: &str, value: &Value) -> bool {
        if self
            .acls
            .entries
            .iter()
            .any(|entry| entry.kind == kind && entry.topic == topic)
        {
            return false;
        }
        let acl = Acl::from_json(kind, topic, value);
        let index = self
            .acls
            .entries
            .partition_point(|a| a.kind < kind || (a.kind == kind && a.priority >= acl.priority));
        self.acls.insert(index, acl);
        true
    }

    fn json(&self, name: &str) -> Value {
        let mut value = json!({ "rolename": name });
        self.text.write(&mut value);
        value["allowwildcardsubs"] = json!(self.allow_wildcards);
        value["acls"] = Value::Array(self.acls.entries.iter().map(|acl| {
            json!({"acltype": acl.kind.name(), "topic": acl.topic, "priority": acl.priority, "allow": acl.allow})
        }).collect());
        value
    }
}

impl Group {
    fn json(&self, name: &str, file: bool) -> Value {
        let mut value = json!({ "groupname": name });
        self.text.write(&mut value);
        value["clients"] = Value::Array(
            self.members
                .iter()
                .map(|(username, &priority)| {
                    let mut value = json!({ "username": username });
                    if file && priority != -1 {
                        value["priority"] = json!(priority);
                    }
                    value
                })
                .collect(),
        );
        value["roles"] = memberships_json(&self.roles, "rolename");
        value
    }
}

fn index_client_groups(
    groups: &mut BTreeMap<String, Group>,
    username: &str,
    old: &[Membership],
    new: &[Membership],
) {
    for membership in old {
        if let Some(group) = groups.get_mut(&membership.name) {
            group.members.remove(username);
        }
    }
    for membership in new {
        if let Some(group) = groups.get_mut(&membership.name) {
            group
                .members
                .insert(username.to_owned(), membership.priority);
        }
    }
}

fn index_role_owners(
    roles: &mut BTreeMap<String, Role>,
    owner: &str,
    old: &[Membership],
    new: &[Membership],
    group: bool,
) {
    for membership in old {
        if let Some(role) = roles.get_mut(&membership.name) {
            let owners = if group {
                &mut role.groups
            } else {
                &mut role.clients
            };
            owners.remove(owner);
        }
    }
    for membership in new {
        if let Some(role) = roles.get_mut(&membership.name) {
            let owners = if group {
                &mut role.groups
            } else {
                &mut role.clients
            };
            owners.insert(owner.to_owned());
        }
    }
}

#[derive(Clone)]
struct EncodedPassword {
    encoded: String,
    decoded: PasswordHash,
}

impl Serialize for EncodedPassword {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.encoded)
    }
}

impl<'de> Deserialize<'de> for EncodedPassword {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let encoded = String::deserialize(deserializer)?;
        let decoded = encoded.parse().map_err(serde::de::Error::custom)?;
        Ok(Self { encoded, decoded })
    }
}

impl EncodedPassword {
    fn load(client: &Value) -> Option<Self> {
        let encoded = match string(client, "encoded_password") {
            Some(encoded) => encoded.to_owned(),
            None => {
                let iterations = integer(client, "iterations", 0);
                if iterations <= 0 {
                    return None;
                }
                let salt = string(client, "salt")?;
                let hash = string(client, "password")?;
                format!("$7${iterations}${salt}${hash}")
            }
        };
        let decoded = encoded.parse().ok()?;
        Some(Self { encoded, decoded })
    }

    // libcommon/password_common.c: pw__create_sha512_pbkdf2.
    fn hash(password: &[u8]) -> Result<Self, getrandom::Error> {
        const ITERATIONS: u32 = 20_000;
        let mut salt = vec![0u8; 64];
        let mut hash = [0u8; 64];
        getrandom::fill(&mut salt)?;
        let password = password.split(|&byte| byte == 0).next().unwrap_or_default();
        pbkdf2::pbkdf2_hmac::<Sha512>(password, &salt, ITERATIONS, &mut hash);
        let encoded = format!(
            "$7${ITERATIONS}${}${}",
            BASE64.encode(&salt),
            BASE64.encode(hash)
        );
        Ok(Self {
            encoded,
            decoded: PasswordHash::Sha512Pbkdf2 {
                iterations: ITERATIONS,
                salt,
                hash,
            },
        })
    }
}

// common/json_help.c: cJSON_GetObjectItem looks up ASCII keys case-insensitively.
fn item<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    value
        .as_object()?
        .iter()
        .find_map(|(name, value)| name.eq_ignore_ascii_case(key).then_some(value))
}

fn c_string(text: &str) -> &str {
    text.split_once('\0').map_or(text, |(prefix, _)| prefix)
}

fn string<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    item(value, key)?.as_str().map(c_string)
}

fn integer(value: &Value, key: &str, default: i32) -> i32 {
    item(value, key)
        .and_then(Value::as_f64)
        .map_or(default, |n| n as i32)
}

fn array<'a>(value: &'a Value, key: &str) -> Option<&'a [Value]> {
    item(value, key)?.as_array().map(Vec::as_slice)
}

fn parse_json(bytes: &[u8]) -> Result<Value, serde_json::Error> {
    // cJSON_Parse(WithLength) accepts one value followed by extra bytes.
    let mut decoder =
        serde_json::Deserializer::from_slice(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes));
    serde::de::DeserializeSeed::deserialize(FirstKeyWins, &mut decoder)
}

/// Builds a `Value` keeping only the first member of each object whose name
/// matches an earlier one case-insensitively. cJSON keeps every member and
/// `cJSON_GetObjectItem` returns the first match, so later duplicates are
/// never read; `serde_json` would otherwise keep the last one.
struct FirstKeyWins;

impl<'de> serde::de::DeserializeSeed<'de> for FirstKeyWins {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for FirstKeyWins {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Value, E> {
        Ok(Value::String(value))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(value) = seq.next_element_seed(FirstKeyWins)? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut object = serde_json::Map::new();
        let mut seen = BTreeSet::new();
        while let Some(key) = map.next_key::<String>()? {
            let value = map.next_value_seed(FirstKeyWins)?;
            if seen.insert(key.to_ascii_lowercase()) {
                object.insert(key, value);
            }
        }
        Ok(Value::Object(object))
    }
}

fn memberships_json(memberships: &[Membership], key: &str) -> Value {
    Value::Array(memberships.iter().map(|member| member.json(key)).collect())
}

impl DynamicSecurity {
    fn indexed(mut self) -> Self {
        for (username, client) in &self.clients {
            index_client_groups(&mut self.groups, username, &[], &client.groups);
            index_role_owners(&mut self.roles, username, &[], &client.roles, false);
        }
        for (groupname, group) in &self.groups {
            index_role_owners(&mut self.roles, groupname, &[], &group.roles, true);
        }
        self
    }

    /// `config.c: dynsec__config_from_json` loads roles first, then clients,
    /// then groups. Unknown references and invalid individual entries are ignored.
    pub fn parse(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        if bytes.is_empty() {
            return Ok(Self::default());
        }
        let value = parse_json(bytes)?;
        let mut state = Self {
            change_index: item(&value, "changeIndex")
                .and_then(Value::as_f64)
                .unwrap_or(0.0) as i64,
            ..Self::default()
        };
        if let Some(defaults) = item(&value, "defaultACLAccess") {
            for (key, allow) in DEFAULT_ACL_TYPES.into_iter().zip(&mut state.defaults) {
                *allow = item(defaults, key)
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
            }
        }
        if let Some(roles) = item(&value, "roles") {
            let Some(roles) = roles.as_array() else {
                return Ok(state);
            };
            for role in roles {
                if let Some(name) = string(role, "rolename").filter(|s| !s.is_empty()) {
                    state.roles.entry(name.to_owned()).or_insert_with(|| Role {
                        text: Text::load(role),
                        allow_wildcards: item(role, "allowwildcardsubs")
                            .and_then(Value::as_bool)
                            .unwrap_or(true),
                        acls: Role::load_acls(role).unwrap_or_default(),
                        ..Role::default()
                    });
                }
            }
        }
        if let Some(clients) = item(&value, "clients") {
            let Some(clients) = clients.as_array() else {
                return Ok(state);
            };
            for client in clients {
                if let Some(name) = string(client, "username").filter(|s| !s.is_empty()) {
                    state
                        .clients
                        .entry(name.to_owned())
                        .or_insert_with(|| Client {
                            text: Text::load(client),
                            client_id: string(client, "clientid").map(str::to_owned),
                            disabled: item(client, "disabled")
                                .and_then(Value::as_bool)
                                .unwrap_or(false),
                            password: EncodedPassword::load(client),
                            roles: Self::config_roles(&state.roles, client),
                            groups: Vec::new(),
                        });
                }
            }
        }
        if let Some(groups) = item(&value, "groups") {
            let Some(groups) = groups.as_array() else {
                return Ok(state.indexed());
            };
            for group in groups {
                let Some(name) = string(group, "groupname").filter(|s| !s.is_empty()) else {
                    continue;
                };
                if state.groups.contains_key(name) {
                    continue;
                }
                state.groups.insert(
                    name.into(),
                    Group {
                        text: Text::load(group),
                        roles: Self::config_roles(&state.roles, group),
                        ..Group::default()
                    },
                );
                let mut seen = BTreeSet::new();
                for member in array(group, "clients").unwrap_or_default() {
                    if let Some(username) = string(member, "username")
                        && seen.insert(username)
                        && let Some(client) = state.clients.get_mut(username)
                    {
                        client.groups.push(Membership {
                            name: name.to_owned(),
                            priority: integer(member, "priority", -1)
                                .clamp(-PRIORITY_MAX, PRIORITY_MAX),
                        });
                    }
                }
            }
            for client in state.clients.values_mut() {
                sort_memberships(&mut client.groups);
            }
        }
        state.anonymous_group = string(&value, "anonymousGroup")
            .filter(|name| state.groups.contains_key(*name))
            .map(str::to_owned);
        Ok(state.indexed())
    }

    fn config_roles(roles: &BTreeMap<String, Role>, owner: &Value) -> Vec<Membership> {
        let mut memberships = Vec::new();
        let mut seen = BTreeSet::new();
        for member in array(owner, "roles").unwrap_or_default() {
            if let Some(name) = string(member, "rolename").filter(|name| roles.contains_key(*name))
                && seen.insert(name)
            {
                memberships.push(Membership {
                    name: name.to_owned(),
                    priority: integer(member, "priority", -1).clamp(-PRIORITY_MAX, PRIORITY_MAX),
                });
            }
        }
        sort_memberships(&mut memberships);
        memberships
    }

    /// `config.c: dynsec__config_to_json`. Passwords are saved as the 2.1
    /// `encoded_password` even if they were imported from 2.0 split fields.
    pub fn to_json(&self) -> Result<Vec<u8>, serde_json::Error> {
        let mut value = json!({
            "changeIndex": self.change_index,
            "defaultACLAccess": DEFAULT_ACL_TYPES.into_iter().zip(self.defaults).map(|(key, allow)| (key.to_owned(), json!(allow))).collect::<serde_json::Map<_, _>>(),
            "clients": self.clients.iter().map(|(name, client)| {
                let mut value = client.json(name);
                if let Some(password) = &client.password {
                    value["encoded_password"] = json!(password.encoded);
                }
                value
            }).collect::<Vec<_>>(),
            "groups": self.groups.iter().map(|(name, group)| group.json(name, true)).collect::<Vec<_>>(),
        });
        if let Some(group) = &self.anonymous_group {
            value["anonymousGroup"] = json!(group);
        }
        value["roles"] = Value::Array(
            self.roles
                .iter()
                .map(|(name, role)| role.json(name))
                .collect(),
        );
        serde_json::to_vec_pretty(&value)
    }

    /// `auth.c: dynsec_auth__basic_auth_callback`; `None` defers to the next plugin.
    pub fn authenticate(
        &self,
        client_id: &str,
        username: Option<&str>,
        password: Option<&[u8]>,
    ) -> Option<bool> {
        let password = password?;
        let client = self.clients.get(username?)?;
        Some(
            !client.disabled
                && client
                    .client_id
                    .as_deref()
                    .is_none_or(|expected| expected == client_id)
                && client
                    .password
                    .as_ref()
                    .is_some_and(|hash| hash.decoded.verify(password)),
        )
    }
}

impl Client {
    fn json(&self, name: &str) -> Value {
        let mut value = json!({ "username": name });
        if let Some(client_id) = &self.client_id {
            value["clientid"] = json!(client_id);
        }
        self.text.write(&mut value);
        if self.disabled {
            value["disabled"] = json!(true);
        }
        value["roles"] = memberships_json(&self.roles, "rolename");
        value
    }
}
