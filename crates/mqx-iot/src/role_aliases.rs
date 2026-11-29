//! Role alias metadata and the local authorization decision for a TLS peer.

use std::collections::BTreeMap;
use std::ops::Bound::{Excluded, Unbounded};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use ring::digest::{Context, SHA256};
use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned};
use serde_json::json;

use crate::{Request, Response, policy};

const ASSUME: &str = "iot:AssumeRoleWithCertificate";
const DEFAULT_DURATION: u32 = 3600;
const MAX_ALIASES: usize = 1000;
const MAX_PAGE: usize = 250;
const MARKER_HASH: usize = 32;

#[cfg(test)]
mod tests;

pub(super) fn action(method: &str, path: &[String]) -> Option<&'static str> {
    match (method, path) {
        ("GET", [root]) if root == "role-aliases" => Some("ListRoleAliases"),
        ("POST", [root, _]) if root == "role-aliases" => Some("CreateRoleAlias"),
        ("PUT", [root, _]) if root == "role-aliases" => Some("UpdateRoleAlias"),
        ("GET", [root, _]) if root == "role-aliases" => Some("DescribeRoleAlias"),
        ("DELETE", [root, _]) if root == "role-aliases" => Some("DeleteRoleAlias"),
        _ => None,
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct Store(BTreeMap<String, Alias>);

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Alias {
    role_arn: String,
    duration_seconds: u32,
    created: u64,
    modified: u64,
    tags: BTreeMap<String, String>,
}

/// Local approval for the selected role alias. Not an STS response or a credential.
pub struct Grant {
    pub role_arn: String,
    pub duration_seconds: u32,
}

pub fn valid_name(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_=,@-".contains(&b))
}

pub fn valid_thing(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b":_-".contains(&b))
}

pub fn valid_role_arn(arn: &str) -> bool {
    let parse = || {
        let (partition, rest) = arn.strip_prefix("arn:")?.split_once(":iam::")?;
        let (account, path) = rest.split_once(":role/")?;
        let (prefix, name) = path.rsplit_once('/').unwrap_or(("", path));
        let valid_segment = |s: &str| {
            !s.is_empty()
                && !matches!(s, "." | "..")
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_+=,.@-".contains(&b))
        };
        (matches!(
            partition,
            "aws"
                | "aws-cn"
                | "aws-us-gov"
                | "aws-iso"
                | "aws-iso-b"
                | "aws-iso-e"
                | "aws-iso-f"
                | "aws-eusc"
        ) && account.len() == 12
            && account.bytes().all(|b| b.is_ascii_digit())
            && !path.starts_with('/')
            && name.len() <= 64
            && valid_segment(name)
            && prefix.len() <= 510
            && (prefix.is_empty() || prefix.split('/').all(valid_segment)))
        .then_some(())
    };
    (20..=2048).contains(&arn.len()) && parse().is_some()
}

/// A static PassRole grant can name only a role in this endpoint's account and partition.
pub fn valid_local_role_arn(arn: &str, region: &str, account: &str) -> bool {
    let partition = if region.starts_with("cn-") {
        "aws-cn"
    } else if region.starts_with("us-gov-") {
        "aws-us-gov"
    } else if region.starts_with("us-isob-") {
        "aws-iso-b"
    } else if region.starts_with("us-iso-") {
        "aws-iso"
    } else if region.starts_with("eu-isoe-") {
        "aws-iso-e"
    } else if region.starts_with("us-isof-") {
        "aws-iso-f"
    } else if region.starts_with("eusc-") {
        "aws-eusc"
    } else {
        "aws"
    };
    valid_role_arn(arn)
        && arn
            .strip_prefix("arn:")
            .and_then(|s| s.split_once(":iam::"))
            .is_some_and(|(p, rest)| {
                p == partition && rest.split_once(":role/").is_some_and(|(a, _)| a == account)
            })
}

pub fn valid_duration(seconds: u32) -> bool {
    (900..=43_200).contains(&seconds)
}

/// Run in one broker state read, with the current time and the verified TLS leaf.
#[allow(clippy::too_many_arguments)] // The caller supplies the trusted namespace and TLS facts.
pub(super) fn authorize(
    store: &crate::Store,
    der: &[u8],
    thing: Option<&str>,
    alias: &str,
    now: u64,
    region: &str,
    account: &str,
    sni: bool,
) -> Option<Grant> {
    if !store.accepts_namespace(region, account) || !valid_name(alias) {
        return None;
    }
    let entry = store.role_aliases.0.get(alias)?;
    let id = store.active_certificate_id(der, now)?;
    if store.certificates.requires_sni(id) && !sni {
        return None;
    }
    let target = store.certificates.certificate_arn(id)?;
    let resource = arn(region, account, alias);
    let deny_thing = if let Some(thing) = thing {
        if !valid_thing(thing) || store.attached_thing(target, thing) != Some(thing) {
            return None;
        }
        Some(thing)
    } else {
        let mut attached = store.attachments.things(target);
        let single = attached.next();
        // Require an explicit context when it cannot be inferred for deny checks.
        if attached.next().is_some() {
            return None;
        }
        single
    };
    // This is not an MQTT connection: a header never defines iot:ClientId, and
    // a group cannot confer authority to assume a role on its own.
    if !store.policy.allows(target, ASSUME, &resource, thing, None) {
        return None;
    }
    if let Some(deny_thing) = deny_thing {
        store.registry.thing_id(deny_thing)?;
        let groups = store
            .registry
            .thing_groups(deny_thing)
            .into_iter()
            .map(|group| format!("arn:aws:iot:{region}:{account}:thinggroup/{group}"))
            .collect::<Vec<_>>();
        if store.policy.denies_targets(
            std::iter::once(target).chain(groups.iter().map(String::as_str)),
            ASSUME,
            &resource,
            Some(deny_thing),
        ) {
            return None;
        }
    }
    Some(Grant {
        role_arn: entry.role_arn.clone(),
        duration_seconds: entry.duration_seconds,
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Create {
    role_arn: String,
    #[serde(default, deserialize_with = "present")]
    credential_duration_seconds: Option<u32>,
    #[serde(default)]
    tags: Vec<policy::Tag>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Update {
    #[serde(default, deserialize_with = "present")]
    role_arn: Option<String>,
    #[serde(default, deserialize_with = "present")]
    credential_duration_seconds: Option<u32>,
}

/// The role this mutation would pass to IoT, if it names a new role.
pub fn passing_role(r: &Request) -> Result<Option<String>, Response> {
    match r.action.as_str() {
        "CreateRoleAlias" => Ok(Some(body::<Create>(r)?.role_arn)),
        "UpdateRoleAlias" => Ok(body::<Update>(r)?.role_arn),
        _ => Ok(None),
    }
}

fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

impl Store {
    pub(super) fn apply(&mut self, r: &Request) -> Response {
        self.control(r).unwrap_or_else(|response| response)
    }

    fn control(&mut self, r: &Request) -> Result<Response, Response> {
        if r.action == "ListRoleAliases" {
            return self.list(r);
        }
        if !r.query.is_empty() {
            return Err(invalid("Unexpected query parameters"));
        }
        let name = r
            .path
            .get(1)
            .filter(|s| valid_name(s))
            .ok_or_else(|| invalid("Invalid role alias name"))?;
        let alias_arn = arn(&r.region, &r.account, name);
        match r.action.as_str() {
            "CreateRoleAlias" => {
                let input: Create = body(r)?;
                let seconds = input
                    .credential_duration_seconds
                    .unwrap_or(DEFAULT_DURATION);
                check_role(&input.role_arn, seconds)?;
                let tags = policy::validate_tags(input.tags)?;
                if self.0.contains_key(name) {
                    let mut response = Response::json(
                        409,
                        json!({
                            "message": "Role alias already exists",
                            "resourceId": name,
                            "resourceArn": alias_arn,
                        }),
                    );
                    response.headers.insert(
                        "x-amzn-errortype".into(),
                        "ResourceAlreadyExistsException".into(),
                    );
                    return Err(response);
                }
                if self.0.len() >= MAX_ALIASES {
                    return Err(Response::error(
                        410,
                        "LimitExceededException",
                        "Role alias limit reached",
                    ));
                }
                self.0.insert(
                    name.clone(),
                    Alias {
                        role_arn: input.role_arn,
                        duration_seconds: seconds,
                        created: r.now,
                        modified: r.now,
                        tags,
                    },
                );
                Ok(Response::json(
                    200,
                    json!({"roleAlias":name, "roleAliasArn":alias_arn}),
                ))
            }
            "UpdateRoleAlias" => {
                let input: Update = body(r)?;
                let alias = self.0.get_mut(name).ok_or_else(missing)?;
                let seconds = input
                    .credential_duration_seconds
                    .unwrap_or(alias.duration_seconds);
                check_role(
                    input.role_arn.as_deref().unwrap_or(&alias.role_arn),
                    seconds,
                )?;
                if let Some(role) = input.role_arn {
                    alias.role_arn = role;
                }
                alias.duration_seconds = seconds;
                alias.modified = alias.modified.max(r.now);
                Ok(Response::json(
                    200,
                    json!({"roleAlias":name, "roleAliasArn":alias_arn}),
                ))
            }
            "DescribeRoleAlias" => {
                no_body(r)?;
                let alias = self.0.get(name).ok_or_else(missing)?;
                Ok(Response::json(
                    200,
                    json!({"roleAliasDescription": {
                        "roleAlias": name,
                        "roleAliasArn": alias_arn,
                        "roleArn": alias.role_arn,
                        "owner": r.account,
                        "credentialDurationSeconds": alias.duration_seconds,
                        "creationDate": alias.created,
                        "lastModifiedDate": alias.modified,
                    }}),
                ))
            }
            "DeleteRoleAlias" => {
                no_body(r)?;
                self.0.remove(name).ok_or_else(missing)?;
                Ok(Response::json(200, json!({})))
            }
            _ => Err(invalid("Unknown role alias operation")),
        }
    }

    fn list(&self, r: &Request) -> Result<Response, Response> {
        no_body(r)?;
        if r.query
            .keys()
            .any(|key| !matches!(key.as_str(), "pageSize" | "isAscendingOrder" | "marker"))
        {
            return Err(invalid("Unexpected query parameters"));
        }
        let limit = match r.query.get("pageSize") {
            None => MAX_PAGE,
            Some(n) => n
                .parse()
                .ok()
                .filter(|n| (1..=MAX_PAGE).contains(n))
                .ok_or_else(|| invalid("Invalid pageSize"))?,
        };
        let ascending = match r.query.get("isAscendingOrder").map(String::as_str) {
            None | Some("true") => true,
            Some("false") => false,
            _ => return Err(invalid("Invalid isAscendingOrder")),
        };
        let after = r
            .query
            .get("marker")
            .map(|marker| {
                decode_marker(r, ascending, marker).ok_or_else(|| invalid("Invalid marker"))
            })
            .transpose()?;
        let bound = after.as_deref().map_or(Unbounded, Excluded);
        if ascending {
            Ok(list_page(
                r,
                ascending,
                limit,
                self.0.range::<str, _>((bound, Unbounded)),
            ))
        } else {
            Ok(list_page(
                r,
                ascending,
                limit,
                self.0.range::<str, _>((Unbounded, bound)).rev(),
            ))
        }
    }

    pub(super) fn tags(&mut self, r: &Request, arn: &str) -> Response {
        self.apply_tags(r, arn).unwrap_or_else(|response| response)
    }

    fn apply_tags(&mut self, r: &Request, arn: &str) -> Result<Response, Response> {
        let prefix = format!("arn:aws:iot:{}:{}:rolealias/", r.region, r.account);
        let name = arn
            .strip_prefix(&prefix)
            .filter(|s| valid_name(s))
            .ok_or_else(|| invalid("Invalid role alias ARN"))?;
        let alias = self.0.get_mut(name).ok_or_else(missing)?;
        Ok(policy::apply_tags(r, arn, &mut alias.tags))
    }
}

fn arn(region: &str, account: &str, name: &str) -> String {
    format!("arn:aws:iot:{region}:{account}:rolealias/{name}")
}

fn check_role(role: &str, seconds: u32) -> Result<(), Response> {
    if !valid_role_arn(role) || !valid_duration(seconds) {
        return Err(invalid(
            "Expected an exact IAM role ARN and credentialDurationSeconds between 900 and 43200",
        ));
    }
    Ok(())
}

fn invalid(message: &str) -> Response {
    Response::error(400, "InvalidRequestException", message)
}

fn missing() -> Response {
    Response::error(
        404,
        "ResourceNotFoundException",
        "Role alias does not exist",
    )
}

fn body<T: DeserializeOwned>(r: &Request) -> Result<T, Response> {
    if r.body.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(invalid("Expected a JSON object"));
    }
    serde_json::from_slice(&r.body).map_err(|_| invalid("Invalid role alias request body"))
}

fn no_body(r: &Request) -> Result<(), Response> {
    if !r.body.is_empty() {
        return Err(invalid("Unexpected request body"));
    }
    Ok(())
}

fn list_page<'a>(
    r: &Request,
    ascending: bool,
    limit: usize,
    mut rows: impl Iterator<Item = (&'a String, &'a Alias)>,
) -> Response {
    let aliases = rows
        .by_ref()
        .take(limit)
        .map(|(name, _)| name)
        .collect::<Vec<_>>();
    let mut body = json!({"roleAliases": aliases});
    if let Some(last) = aliases.last().filter(|_| rows.next().is_some()) {
        let mut raw = [0; MARKER_HASH + 128];
        raw[..MARKER_HASH].copy_from_slice(marker_hash(r, ascending, last).as_ref());
        raw[MARKER_HASH..MARKER_HASH + last.len()].copy_from_slice(last.as_bytes());
        body["nextMarker"] = json!(STANDARD.encode(&raw[..MARKER_HASH + last.len()]));
    }
    Response::json(200, body)
}

fn decode_marker(r: &Request, ascending: bool, marker: &str) -> Option<String> {
    let mut raw = [0; MARKER_HASH + 128];
    let len = STANDARD.decode_slice(marker, &mut raw).ok()?;
    let key = std::str::from_utf8(raw.get(MARKER_HASH..len)?).ok()?;
    (valid_name(key) && marker_hash(r, ascending, key).as_ref() == &raw[..MARKER_HASH])
        .then(|| key.to_owned())
}

fn marker_hash(r: &Request, ascending: bool, key: &str) -> ring::digest::Digest {
    let mut hash = Context::new(&SHA256);
    hash.update(b"mqx-role-alias-list-v1");
    hash.update(&[u8::from(ascending)]);
    for part in [&r.region, &r.account, key] {
        hash.update(&(part.len() as u64).to_be_bytes());
        hash.update(part.as_bytes());
    }
    hash.finish()
}
