use std::ops::Bound::{Excluded, Unbounded};

use ring::digest::{Context, SHA256};
use serde::{
    Deserializer,
    de::{MapAccess, Visitor},
};
use serde_json::json;

use super::*;
use crate::{Request, Response, policy};

const MAX_AUTHORIZERS: usize = 1000;

pub(crate) fn action(method: &str, path: &[String]) -> Option<&'static str> {
    match (method, path) {
        ("GET", [root]) if root == "authorizers" => Some("ListAuthorizers"),
        ("POST", [root, _]) if root == "authorizer" => Some("CreateAuthorizer"),
        ("PUT", [root, _]) if root == "authorizer" => Some("UpdateAuthorizer"),
        ("GET", [root, _]) if root == "authorizer" => Some("DescribeAuthorizer"),
        ("DELETE", [root, _]) if root == "authorizer" => Some("DeleteAuthorizer"),
        ("POST", [root, _, tail]) if root == "authorizer" && tail == "test" => {
            Some("TestInvokeAuthorizer")
        }
        ("GET", [root]) if root == "default-authorizer" => Some("DescribeDefaultAuthorizer"),
        ("POST", [root]) if root == "default-authorizer" => Some("SetDefaultAuthorizer"),
        ("DELETE", [root]) if root == "default-authorizer" => Some("ClearDefaultAuthorizer"),
        _ => None,
    }
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub(crate) struct Store {
    entries: BTreeMap<String, Entry>,
    default: Option<String>,
    revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Entry {
    definition: Definition,
    status: Status,
    created: u64,
    modified: u64,
    tags: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
enum Status {
    #[default]
    Active,
    Inactive,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Create {
    authorizer_function_arn: String,
    token_key_name: Option<String>,
    #[serde(default, deserialize_with = "key_map")]
    token_signing_public_keys: BTreeMap<String, SigningKey>,
    #[serde(default)]
    status: Status,
    #[serde(default)]
    signing_disabled: bool,
    #[serde(default)]
    enable_caching_for_http: bool,
    #[serde(default)]
    tags: Vec<policy::Tag>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Update {
    authorizer_function_arn: Option<String>,
    token_key_name: Option<String>,
    #[serde(default, deserialize_with = "optional_key_map")]
    token_signing_public_keys: Option<BTreeMap<String, SigningKey>>,
    status: Option<Status>,
    enable_caching_for_http: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SetDefault {
    authorizer_name: String,
}

impl SetDefault {
    fn parse(r: &Request) -> Result<Self, Response> {
        let input: Self = body(r)?;
        if !valid_name(&input.authorizer_name) {
            return Err(invalid("Invalid authorizer name"));
        }
        Ok(input)
    }
}

pub(crate) fn set_default_resource(r: &Request) -> Result<String, Response> {
    Ok(arn(r, &SetDefault::parse(r)?.authorizer_name))
}

fn optional_key_map<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<BTreeMap<String, SigningKey>>, D::Error> {
    key_map(d).map(Some)
}

fn key_map<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<String, SigningKey>, D::Error> {
    struct Keys;
    impl<'de> Visitor<'de> for Keys {
        type Value = BTreeMap<String, SigningKey>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("up to two uniquely named RSA public keys")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut keys = BTreeMap::new();
            while let Some((name, key)) = map.next_entry::<String, String>()? {
                if keys.len() >= 2
                    || !(1..=128).contains(&name.len())
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b":_-".contains(&b))
                    || keys.contains_key(&name)
                {
                    return Err(serde::de::Error::custom(
                        "invalid or duplicate token signing public key",
                    ));
                }
                let key = public_key(key)
                    .ok_or_else(|| serde::de::Error::custom("invalid RSA public key"))?;
                keys.insert(name, key);
            }
            Ok(keys)
        }
    }
    d.deserialize_map(Keys)
}

impl Store {
    pub(super) fn active(&self, name: Option<&str>) -> Option<&Definition> {
        let entry = self.entries.get(name.or(self.default.as_deref())?)?;
        (entry.status == Status::Active).then_some(&entry.definition)
    }

    pub(crate) fn apply(&mut self, r: &Request) -> Response {
        self.operation(r).unwrap_or_else(|response| response)
    }

    fn operation(&mut self, r: &Request) -> Result<Response, Response> {
        if r.mqtt || (r.action != "ListAuthorizers" && !r.query.is_empty()) {
            return Err(invalid("Invalid authorizer request"));
        }
        if !matches!(
            r.action.as_str(),
            "CreateAuthorizer" | "UpdateAuthorizer" | "SetDefaultAuthorizer"
        ) && !r.body.is_empty()
        {
            return Err(invalid("Unexpected authorizer body"));
        }
        let name = || {
            r.path
                .get(1)
                .map(String::as_str)
                .filter(|name| valid_name(name))
                .ok_or_else(|| invalid("Invalid authorizer name"))
        };
        let identity = |name: &str| {
            Response::json(
                200,
                json!({"authorizerArn": arn(r, name), "authorizerName": name}),
            )
        };
        match r.action.as_str() {
            "CreateAuthorizer" => {
                let name = name()?;
                let input: Create = body(r)?;
                if self.entries.contains_key(name) {
                    return Err(Response::error(
                        409,
                        "ResourceAlreadyExistsException",
                        "Authorizer already exists",
                    ));
                }
                if self.entries.len() >= MAX_AUTHORIZERS {
                    return Err(Response::error(
                        410,
                        "LimitExceededException",
                        "Authorizer quota reached",
                    ));
                }
                let tags = policy::validate_tags(input.tags)?;
                let revision = self.next_revision()?;
                let definition = Definition {
                    name: name.to_owned(),
                    function_arn: input.authorizer_function_arn,
                    revision,
                    incarnation: revision,
                    token_key: input.token_key_name,
                    signing_disabled: input.signing_disabled,
                    cache_http: input.enable_caching_for_http,
                    keys: input.token_signing_public_keys,
                };
                validate(&definition)?;
                self.revision = revision;
                self.entries.insert(
                    name.to_owned(),
                    Entry {
                        definition,
                        status: input.status,
                        created: r.now,
                        modified: r.now,
                        tags,
                    },
                );
                Ok(identity(name))
            }
            "UpdateAuthorizer" => {
                let name = name()?;
                let input: Update = body(r)?;
                let revision = self.next_revision()?;
                let entry = self.entries.get_mut(name).ok_or_else(not_found)?;
                let mut definition = entry.definition.clone();
                if let Some(function) = input.authorizer_function_arn {
                    definition.function_arn = function;
                }
                if let Some(key) = input.token_key_name {
                    definition.token_key = Some(key);
                }
                if let Some(keys) = input.token_signing_public_keys {
                    definition.keys = keys;
                }
                if let Some(cache) = input.enable_caching_for_http {
                    definition.cache_http = cache;
                }
                validate(&definition)?;
                if self.default.as_deref() == Some(name) && input.status == Some(Status::Inactive) {
                    return Err(Response::error(
                        409,
                        "ConflictException",
                        "Clear the default authorizer before deactivating it",
                    ));
                }
                definition.revision = revision;
                self.revision = revision;
                entry.definition = definition;
                entry.status = input.status.unwrap_or(entry.status);
                entry.modified = r.now;
                Ok(identity(name))
            }
            "DescribeAuthorizer" => self.describe(r, name()?),
            "DeleteAuthorizer" => {
                let name = name()?;
                if self.default.as_deref() == Some(name) {
                    return Err(Response::error(
                        409,
                        "DeleteConflictException",
                        "Clear the default authorizer before deleting it",
                    ));
                }
                self.entries.remove(name).ok_or_else(not_found)?;
                Ok(Response::empty(200))
            }
            "ListAuthorizers" => self.list(r),
            "DescribeDefaultAuthorizer" => {
                self.describe(r, self.default.as_deref().ok_or_else(not_found)?)
            }
            "ClearDefaultAuthorizer" => {
                self.default = None;
                Ok(Response::empty(200))
            }
            "SetDefaultAuthorizer" => {
                let input = SetDefault::parse(r)?;
                let entry = self
                    .entries
                    .get(&input.authorizer_name)
                    .ok_or_else(not_found)?;
                if entry.status != Status::Active {
                    return Err(invalid("The default authorizer must be active"));
                }
                let response = identity(&input.authorizer_name);
                self.default = Some(input.authorizer_name);
                Ok(response)
            }
            _ => Err(invalid("Unsupported authorizer operation")),
        }
    }

    fn next_revision(&self) -> Result<u64, Response> {
        self.revision.checked_add(1).ok_or_else(|| {
            Response::error(
                500,
                "InternalFailureException",
                "Authorizer revision exhausted",
            )
        })
    }

    fn describe(&self, r: &Request, name: &str) -> Result<Response, Response> {
        let entry = self.entries.get(name).ok_or_else(not_found)?;
        let d = &entry.definition;
        let keys: BTreeMap<_, _> = d.keys.iter().map(|(name, key)| (name, &key.pem)).collect();
        let mut description = json!({
            "authorizerName": name, "authorizerArn": arn(r, name), "authorizerFunctionArn": d.function_arn,
            "tokenSigningPublicKeys": keys, "status": entry.status, "creationDate": entry.created,
            "lastModifiedDate": entry.modified, "signingDisabled": d.signing_disabled,
            "enableCachingForHttp": d.cache_http,
        });
        if let Some(key) = &d.token_key {
            description["tokenKeyName"] = json!(key);
        }
        Ok(Response::json(
            200,
            json!({"authorizerDescription": description}),
        ))
    }

    fn list(&self, r: &Request) -> Result<Response, Response> {
        let bad = || invalid("Invalid authorizer listing parameters");
        if r.query.keys().any(|k| {
            !matches!(
                k.as_str(),
                "marker" | "pageSize" | "status" | "isAscendingOrder"
            )
        }) {
            return Err(bad());
        }
        let size = r
            .query
            .get("pageSize")
            .map_or(Some(250), |s| {
                s.parse::<usize>().ok().filter(|n| (1..=250).contains(n))
            })
            .ok_or_else(bad)?;
        let ascending = match r.query.get("isAscendingOrder").map(String::as_str) {
            None | Some("true") => true,
            Some("false") => false,
            _ => return Err(bad()),
        };
        let status = match r.query.get("status").map(String::as_str) {
            None => None,
            Some("ACTIVE") => Some(Status::Active),
            Some("INACTIVE") => Some(Status::Inactive),
            _ => return Err(bad()),
        };
        let checksum = |name: &str| {
            let mut ctx = Context::new(&SHA256);
            for value in [&r.region, &r.account] {
                ctx.update(value.as_bytes());
                ctx.update(&[0]);
            }
            ctx.update(&[
                u8::from(ascending),
                status.map_or(0, |s| if s == Status::Active { 1 } else { 2 }),
            ]);
            ctx.update(name.as_bytes());
            ctx.finish()
        };
        let raw_marker = r
            .query
            .get("marker")
            .map(|marker| {
                if marker.len() > 256 {
                    return Err(bad());
                }
                STANDARD.decode(marker).map_err(|_| bad())
            })
            .transpose()?;
        let after = raw_marker
            .as_deref()
            .map(|raw| {
                let (claim, name) = raw.split_at_checked(32).ok_or_else(bad)?;
                let name = std::str::from_utf8(name)
                    .ok()
                    .filter(|n| valid_name(n))
                    .ok_or_else(bad)?;
                (claim == checksum(name).as_ref())
                    .then_some(name)
                    .ok_or_else(bad)
            })
            .transpose()?;
        let bounds = if ascending {
            (after.map_or(Unbounded, Excluded), Unbounded)
        } else {
            (Unbounded, after.map_or(Unbounded, Excluded))
        };
        let mut range = self.entries.range::<str, _>(bounds);
        let iter = std::iter::from_fn(|| {
            if ascending {
                range.next()
            } else {
                range.next_back()
            }
        });
        let mut found = iter.filter(|(_, entry)| status.is_none_or(|value| value == entry.status));
        let mut values = Vec::new();
        let mut last = None;
        for (name, _) in found.by_ref().take(size) {
            last = Some(name.as_str());
            values.push(json!({"authorizerArn": arn(r, name), "authorizerName": name}));
        }
        let mut response = json!({"authorizers": values});
        if let Some(name) = last.filter(|_| found.next().is_some()) {
            let marker = [checksum(name).as_ref(), name.as_bytes()].concat();
            response["nextMarker"] = json!(STANDARD.encode(marker));
        }
        Ok(Response::json(200, response))
    }

    pub(crate) fn tags(&mut self, r: &Request, arn: &str) -> Response {
        let prefix = format!("arn:aws:iot:{}:{}:authorizer/", r.region, r.account);
        let Some(entry) = arn
            .strip_prefix(&prefix)
            .and_then(|name| self.entries.get_mut(name))
        else {
            return not_found();
        };
        policy::apply_tags(r, arn, &mut entry.tags)
    }
}

fn validate(definition: &Definition) -> Result<(), Response> {
    if function_region(&definition.function_arn).is_none() {
        return Err(invalid("Expected a Lambda function ARN"));
    }
    if definition
        .token_key
        .as_deref()
        .is_some_and(|name| !valid_key_name(name))
        || (!definition.signing_disabled
            && (definition.token_key.is_none() || definition.keys.is_empty()))
        || (definition.signing_disabled && !definition.keys.is_empty())
    {
        return Err(invalid("Invalid token key configuration"));
    }
    Ok(())
}

fn body<T: serde::de::DeserializeOwned>(r: &Request) -> Result<T, Response> {
    if r.body.len() > 65_536
        || !r.body.starts_with(b"{")
            && !r
                .body
                .iter()
                .find(|b| !b.is_ascii_whitespace())
                .is_some_and(|b| *b == b'{')
    {
        return Err(invalid("Invalid authorizer JSON"));
    }
    serde_json::from_slice(&r.body).map_err(|_| invalid("Invalid authorizer JSON"))
}

fn arn(r: &Request, name: &str) -> String {
    format!("arn:aws:iot:{}:{}:authorizer/{name}", r.region, r.account)
}

fn invalid(message: &str) -> Response {
    Response::error(400, "InvalidRequestException", message)
}
fn not_found() -> Response {
    Response::error(404, "ResourceNotFoundException", "Authorizer not found")
}
