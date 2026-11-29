pub(super) mod document;
pub(super) mod effective;
mod tags;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};

use base64::{Engine, engine::general_purpose::STANDARD};
use ring::digest::{Context as Digest, SHA256};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

use crate::{Event, Request, Response};
use document::{Arn, Context, Document, Effect};

pub(super) use tags::{Tag, apply_tags, tag_arn, validate as validate_tags};

const MAX_VERSIONS: usize = 5;
const MAX_CERT_POLICIES: usize = 10;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct Store {
    policies: BTreeMap<String, Policy>,
    attachments: BTreeMap<String, BTreeSet<String>>,
    generation: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Policy {
    generation: u64,
    created: u64,
    modified: u64,
    default: u64,
    last_version: u64,
    versions: BTreeMap<u64, Version>,
    tags: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Version {
    raw: String,
    document: Document,
    created: u64,
    modified: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CreatePolicy {
    policy_document: String,
    #[serde(default)]
    tags: Vec<tags::Tag>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CreateVersion {
    policy_document: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Attachment {
    target: String,
}

pub(super) fn action(method: &str, path: &[String]) -> Option<&'static str> {
    let root = path.first()?.as_str();
    Some(
        match (method, root, path.len(), path.get(2).map(String::as_str)) {
            ("GET", "policies", 1, _) => "ListPolicies",
            ("POST", "policies", 2, _) => "CreatePolicy",
            ("GET", "policies", 2, _) => "GetPolicy",
            ("DELETE", "policies", 2, _) => "DeletePolicy",
            ("POST", "policies", 3, Some("version")) => "CreatePolicyVersion",
            ("GET", "policies", 3, Some("version")) => "ListPolicyVersions",
            ("GET", "policies", 4, Some("version")) => "GetPolicyVersion",
            ("DELETE", "policies", 4, Some("version")) => "DeletePolicyVersion",
            ("PATCH", "policies", 4, Some("version")) => "SetDefaultPolicyVersion",
            ("PUT", "target-policies", 2, _) => "AttachPolicy",
            ("POST", "target-policies", 2, _) => "DetachPolicy",
            ("POST", "attached-policies", 2, _) => "ListAttachedPolicies",
            ("POST", "policy-targets", 2, _) => "ListTargetsForPolicy",
            ("POST", "effective-policies", 1, _) => "GetEffectivePolicies",
            ("POST", "test-authorization", 1, _) => "TestAuthorization",
            _ => return None,
        },
    )
}

// Account and region come from the trusted endpoint configuration, not the ARN supplied by a caller.
fn in_scope(arn: &Arn<'_>, r: &Request) -> bool {
    arn.partition == "aws" && arn.region == r.region && arn.account == r.account
}

pub(super) fn target(r: &Request) -> Result<String, Response> {
    let target = match r.action.as_str() {
        "AttachPolicy" | "DetachPolicy" => decode::<Attachment>(r)?.target,
        "ListAttachedPolicies" => r
            .path
            .get(1)
            .ok_or_else(|| invalid("Missing target ARN"))?
            .clone(),
        _ => return Err(invalid("Expected a policy attachment operation")),
    };
    let arn = Arn::parse(&target).filter(|arn| in_scope(arn, r));
    if !arn.is_some_and(|arn| is_certificate(arn.name) || is_group(arn.name)) {
        return Err(invalid(
            "Target must be a certificate or thing group ARN in this account and region",
        ));
    }
    Ok(target)
}

fn is_certificate(resource: &str) -> bool {
    resource.strip_prefix("cert/").is_some_and(|id| {
        id.len() == 64
            && id
                .strip_prefix("0x")
                .unwrap_or(id)
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
    })
}

fn is_group(resource: &str) -> bool {
    resource.strip_prefix("thinggroup/").is_some_and(|name| {
        (1..=128).contains(&name.len())
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-'))
    })
}

pub(super) fn policy_name(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_+=,.@-".contains(&b))
}

impl Store {
    pub(super) fn apply(&mut self, r: &Request, _events: &mut Vec<Event>) -> Response {
        self.apply_request(r).unwrap_or_else(|error| error)
    }

    fn apply_request(&mut self, r: &Request) -> Result<Response, Response> {
        match r.action.as_str() {
            "ListPolicies" => return self.list(r),
            "ListAttachedPolicies" => return Ok(self.list_attached(r, None)),
            _ => {}
        }
        let name = r
            .path
            .get(1)
            .filter(|name| policy_name(name))
            .ok_or_else(|| invalid("Invalid policy name"))?;
        let arn = format!("arn:aws:iot:{}:{}:policy/{name}", r.region, r.account);
        match r.action.as_str() {
            "CreatePolicy" => self.create(r, name, arn),
            "GetPolicy" => self.get(name, &arn),
            "DeletePolicy" => self.delete(&arn),
            "CreatePolicyVersion" => self.create_version(r, &arn),
            "ListPolicyVersions" => self.list_versions(&arn),
            "GetPolicyVersion" | "SetDefaultPolicyVersion" | "DeletePolicyVersion" => {
                self.version_operation(r, name, &arn)
            }
            "AttachPolicy" | "DetachPolicy" => self.change_attachment(r, arn),
            "ListTargetsForPolicy" => self.list_targets(r, &arn),
            _ => Err(invalid("Unknown policy operation")),
        }
    }

    /// Targets and thing association are supplied by authenticated broker context, never from the
    /// MQTT topic or an HTTP request parameter. A client ID is a literal, not a glob expression.
    pub(super) fn allows(
        &self,
        target: &str,
        action: &str,
        resource: &str,
        thing: Option<&str>,
        client_id: Option<&str>,
    ) -> bool {
        self.allows_targets([target], action, resource, thing, client_id)
    }

    pub(super) fn allows_get_connection(
        &self,
        target: &str,
        resource: &str,
        include_socket_information: bool,
    ) -> bool {
        self.decision(
            [target],
            "iot:GetConnection",
            resource,
            Context::get_connection(include_socket_information),
            false,
        ) == Some(Effect::Allow)
    }

    /// Evaluate the union of trusted certificate and group targets, giving any explicit deny priority.
    pub(super) fn allows_targets<'a>(
        &self,
        targets: impl IntoIterator<Item = &'a str>,
        action: &str,
        resource: &str,
        thing: Option<&str>,
        client_id: Option<&str>,
    ) -> bool {
        let context = if client_id.is_some() {
            Context::native(thing, client_id, None)
        } else {
            Context::certificate_api(thing)
        };
        self.decision(
            targets,
            action,
            resource,
            context,
            action.eq_ignore_ascii_case("iot:AssumeRoleWithCertificate"),
        ) == Some(Effect::Allow)
    }

    pub(super) fn denies_targets<'a>(
        &self,
        targets: impl IntoIterator<Item = &'a str>,
        action: &str,
        resource: &str,
        thing: Option<&str>,
    ) -> bool {
        self.decision(
            targets,
            action,
            resource,
            Context::certificate_api(thing),
            true,
        ) == Some(Effect::Deny)
    }

    fn decision<'a>(
        &self,
        targets: impl IntoIterator<Item = &'a str>,
        action: &str,
        resource: &str,
        context: Context<'_>,
        conservative_denies: bool,
    ) -> Option<Effect> {
        let Some((service, name)) = action.split_once(':') else {
            return Some(Effect::Deny);
        };
        if !service.eq_ignore_ascii_case("iot")
            || name.is_empty()
            || !name.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return Some(Effect::Deny);
        }
        let resource_arn = Arn::parse(resource);
        if resource_arn.is_none() && resource != "*" {
            return Some(Effect::Deny);
        }
        let mut allowed = false;
        for target in targets {
            let Some(attached) = self.attachments.get(target) else {
                continue;
            };
            if resource_arn.is_some_and(|resource| {
                Arn::parse(target).is_none_or(|target| !target.same_scope(&resource))
            }) {
                return Some(Effect::Deny);
            }
            for policy_arn in attached {
                let Some(policy) = self.policies.get(policy_arn) else {
                    return Some(Effect::Deny);
                };
                let Some(version) = policy.versions.get(&policy.default) else {
                    return Some(Effect::Deny);
                };
                let decision = if conservative_denies {
                    version.document.decision_with_conservative_denies(
                        action,
                        resource_arn.as_ref(),
                        context,
                    )
                } else {
                    version
                        .document
                        .decision(action, resource_arn.as_ref(), context)
                };
                match decision {
                    Some(Effect::Allow) => allowed = true,
                    Some(Effect::Deny) => return Some(Effect::Deny),
                    None => {}
                }
            }
        }
        allowed.then_some(Effect::Allow)
    }

    pub(super) fn has_attachments(&self, target: &str) -> bool {
        self.attachments.contains_key(target)
    }

    pub(super) fn attached_policy_arns(&self, target: &str) -> impl Iterator<Item = &str> {
        self.attachments
            .get(target)
            .into_iter()
            .flatten()
            .map(String::as_str)
    }

    pub(super) fn has_policy(&self, arn: &str) -> bool {
        self.policies.contains_key(arn)
    }

    pub(super) fn attach_provisioned(&mut self, target: String, approved: Vec<String>) {
        if !approved.is_empty() {
            self.attachments
                .insert(target, approved.into_iter().collect());
        }
    }

    pub(super) fn remove_target(&mut self, target: &str) {
        self.attachments.remove(target);
    }

    fn create(&mut self, r: &Request, name: &str, arn: String) -> Result<Response, Response> {
        if self.policies.contains_key(&arn) {
            let mut error = Response::json(
                409,
                json!({
                    "message": "Policy already exists", "resourceId": name, "resourceArn": arn,
                }),
            );
            error.headers.insert(
                "x-amzn-errortype".into(),
                "ResourceAlreadyExistsException".into(),
            );
            return Err(error);
        }
        let body: CreatePolicy = decode(r)?;
        let tags = tags::validate(body.tags)?;
        let version = Version::new(body.policy_document, r.now)?;
        let generation = self
            .generation
            .checked_add(1)
            .ok_or_else(|| exhausted("Policy generations exhausted"))?;
        let response = Response::json(
            200,
            json!({
                "policyName": name, "policyArn": arn, "policyDocument": version.raw, "policyVersionId": "1",
            }),
        );
        self.generation = generation;
        self.policies.insert(
            arn,
            Policy {
                generation,
                created: r.now,
                modified: r.now,
                default: 1,
                last_version: 1,
                versions: BTreeMap::from([(1, version)]),
                tags,
            },
        );
        Ok(response)
    }

    fn get(&self, name: &str, arn: &str) -> Result<Response, Response> {
        let policy = self.policies.get(arn).ok_or_else(policy_missing)?;
        let version = policy
            .versions
            .get(&policy.default)
            .ok_or_else(version_missing)?;
        Ok(Response::json(
            200,
            json!({
                "policyName": name, "policyArn": arn, "policyDocument": version.raw,
                "defaultVersionId": policy.default.to_string(), "creationDate": policy.created,
                "lastModifiedDate": policy.modified, "generationId": policy.generation.to_string(),
            }),
        ))
    }

    fn delete(&mut self, arn: &str) -> Result<Response, Response> {
        let policy = self.policies.get(arn).ok_or_else(policy_missing)?;
        if policy.versions.len() != 1 || self.attachments.values().any(|p| p.contains(arn)) {
            return Err(conflict(
                "Detach the policy and delete non-default versions before deleting it",
            ));
        }
        self.policies.remove(arn);
        Ok(Response::empty(200))
    }

    fn create_version(&mut self, r: &Request, arn: &str) -> Result<Response, Response> {
        let default = query_bool(r, "setAsDefault")?;
        let policy = self.policies.get_mut(arn).ok_or_else(policy_missing)?;
        if policy.versions.len() >= MAX_VERSIONS {
            return Err(Response::error(
                409,
                "VersionsLimitExceededException",
                "A policy can have at most five versions",
            ));
        }
        let version = Version::new(decode::<CreateVersion>(r)?.policy_document, r.now)?;
        let id = policy
            .last_version
            .checked_add(1)
            .ok_or_else(|| exhausted("Policy version IDs exhausted"))?;
        let response = Response::json(
            200,
            json!({
                "policyArn": arn, "policyDocument": version.raw, "policyVersionId": id.to_string(),
                "isDefaultVersion": default,
            }),
        );
        policy.versions.insert(id, version);
        policy.last_version = id;
        if default {
            policy.set_default(id, r.now);
        } else {
            policy.modified = policy.modified.max(r.now);
        }
        Ok(response)
    }

    fn version_operation(
        &mut self,
        r: &Request,
        name: &str,
        arn: &str,
    ) -> Result<Response, Response> {
        let id = r
            .path
            .get(3)
            .filter(|id| !id.is_empty() && id.bytes().all(|c| c.is_ascii_digit()))
            .ok_or_else(|| invalid("Invalid policy version ID"))?;
        let id_num = id.parse::<u64>().map_err(|_| version_missing())?;
        if id.starts_with('0') {
            return Err(version_missing());
        }
        let policy = self.policies.get_mut(arn).ok_or_else(policy_missing)?;
        let version = policy.versions.get(&id_num).ok_or_else(version_missing)?;
        let default = policy.default == id_num;
        match r.action.as_str() {
            "GetPolicyVersion" => Ok(Response::json(
                200,
                json!({
                    "policyName": name, "policyArn": arn, "policyDocument": version.raw,
                    "policyVersionId": id, "isDefaultVersion": default, "creationDate": version.created,
                    "lastModifiedDate": version.modified, "generationId": format!("{}:{id}", policy.generation),
                }),
            )),
            "SetDefaultPolicyVersion" => {
                policy.set_default(id_num, r.now);
                Ok(Response::empty(200))
            }
            "DeletePolicyVersion" => {
                if default {
                    return Err(conflict("Cannot delete the default policy version"));
                }
                policy.versions.remove(&id_num);
                policy.modified = policy.modified.max(r.now);
                Ok(Response::empty(200))
            }
            _ => Err(invalid("Unknown policy version operation")),
        }
    }

    fn list_versions(&self, arn: &str) -> Result<Response, Response> {
        let policy = self.policies.get(arn).ok_or_else(policy_missing)?;
        let versions: Vec<_> = policy.versions.iter().map(|(id, version)| json!({
            "versionId": id.to_string(), "isDefaultVersion": *id == policy.default, "createDate": version.created,
        })).collect();
        Ok(Response::json(200, json!({"policyVersions": versions})))
    }

    fn change_attachment(&mut self, r: &Request, arn: String) -> Result<Response, Response> {
        let target = target(r)?;
        if r.action == "AttachPolicy" {
            if !self.policies.contains_key(&arn) {
                return Err(policy_missing());
            }
            let certificate = Arn::parse(&target).is_some_and(|arn| is_certificate(arn.name));
            let policies = self.attachments.entry(target).or_default();
            if certificate && policies.len() >= MAX_CERT_POLICIES && !policies.contains(&arn) {
                return Err(exhausted(
                    "A certificate can have at most ten policies attached",
                ));
            }
            policies.insert(arn);
        } else if let Some(policies) = self.attachments.get_mut(&target) {
            policies.remove(&arn);
            if policies.is_empty() {
                self.remove_target(&target);
            }
        }
        Ok(Response::empty(200))
    }

    fn list(&self, r: &Request) -> Result<Response, Response> {
        let ascending = query_bool(r, "isAscendingOrder")?;
        let page = Page::parse(r, "marker", ascending)?;
        let prefix = format!("arn:aws:iot:{}:{}:policy/", r.region, r.account);
        let mut policies: Vec<_> = self
            .policies
            .range(prefix.clone()..)
            .take_while(|(arn, _)| arn.starts_with(&prefix))
            .collect();
        policies.sort_unstable_by_key(|(_, policy)| policy.generation);
        if !ascending {
            policies.reverse();
        }
        Ok(page.response(
            "policies",
            "nextMarker",
            policies.into_iter().map(|(arn, _)| descriptor(arn)),
        ))
    }

    pub(super) fn list_attached(&self, r: &Request, ancestors: Option<&[&str]>) -> Response {
        self.attached(r, ancestors).unwrap_or_else(|error| error)
    }

    fn attached(&self, r: &Request, ancestors: Option<&[&str]>) -> Result<Response, Response> {
        let target = target(r)?;
        let recursive = query_bool(r, "recursive")?;
        let ancestors = if recursive && Arn::parse(&target).is_some_and(|arn| is_group(arn.name)) {
            ancestors.ok_or_else(|| {
                invalid("Recursive group policy listing requires registry ancestry")
            })?
        } else {
            &[]
        };
        let page = Page::parse(r, "marker", recursive)?;
        let mut policies = BTreeSet::new();
        for target in std::iter::once(target.as_str()).chain(ancestors.iter().copied()) {
            if let Some(arns) = self.attachments.get(target) {
                policies.extend(arns.iter());
            }
        }
        Ok(page.response(
            "policies",
            "nextMarker",
            policies.into_iter().map(|arn| descriptor(arn)),
        ))
    }

    fn list_targets(&self, r: &Request, arn: &str) -> Result<Response, Response> {
        if !self.policies.contains_key(arn) {
            return Err(policy_missing());
        }
        let page = Page::parse(r, "marker", false)?;
        let targets = self
            .attachments
            .iter()
            .filter_map(|(target, policies)| policies.contains(arn).then_some(target));
        Ok(page.response("targets", "nextMarker", targets))
    }
}

impl Policy {
    fn set_default(&mut self, id: u64, now: u64) {
        if self.default != id {
            let modified = self.modified.max(now);
            for changed in [self.default, id] {
                if let Some(version) = self.versions.get_mut(&changed) {
                    version.modified = version.modified.max(modified);
                }
            }
            self.default = id;
            self.modified = modified;
        }
    }
}

impl Version {
    fn new(raw: String, now: u64) -> Result<Self, Response> {
        let document = Document::compile(&raw)
            .map_err(|message| Response::error(400, "MalformedPolicyException", message))?;
        Ok(Self {
            raw,
            document,
            created: now,
            modified: now,
        })
    }
}

fn descriptor(arn: &str) -> Value {
    let name = arn.rsplit_once('/').map_or(arn, |(_, name)| name);
    json!({"policyName": name, "policyArn": arn})
}

fn decode<T: DeserializeOwned>(r: &Request) -> Result<T, Response> {
    serde_json::from_slice(&r.body).map_err(|_| invalid("Invalid JSON request body"))
}

fn query_bool(r: &Request, key: &str) -> Result<bool, Response> {
    match r.query.get(key).map(String::as_str) {
        None | Some("false") => Ok(false),
        Some("true") => Ok(true),
        _ => Err(invalid("Invalid boolean query parameter")),
    }
}

fn invalid(message: &str) -> Response {
    Response::error(400, "InvalidRequestException", message)
}

fn policy_missing() -> Response {
    Response::error(404, "ResourceNotFoundException", "Policy does not exist")
}

fn version_missing() -> Response {
    Response::error(
        404,
        "ResourceNotFoundException",
        "Policy version does not exist",
    )
}

fn conflict(message: &str) -> Response {
    Response::error(409, "DeleteConflictException", message)
}

fn exhausted(message: &str) -> Response {
    Response::error(410, "LimitExceededException", message)
}

struct Page {
    scope: [u8; 8],
    start: usize,
    size: usize,
}

impl Page {
    fn parse(r: &Request, token_name: &str, flag: bool) -> Result<Self, Response> {
        let size = match r.query.get("pageSize") {
            None => 250,
            Some(s) => s
                .parse::<usize>()
                .ok()
                .filter(|n| (1..=250).contains(n))
                .ok_or_else(|| invalid("Page size must be between 1 and 250"))?,
        };
        let mut digest = Digest::new(&SHA256);
        for value in [&r.action, &r.region, &r.account]
            .into_iter()
            .chain(r.path.iter())
        {
            digest.update(value.as_bytes());
            digest.update(&[0]);
        }
        // Tags use a query-string ARN, so a marker from one policy cannot paginate another.
        if let Some(arn) = r.query.get("resourceArn") {
            digest.update(arn.as_bytes());
        }
        digest.update(&[u8::from(flag)]);
        let mut scope = [0; 8];
        scope.copy_from_slice(&digest.finish().as_ref()[..8]);
        let start = if let Some(token) = r.query.get(token_name) {
            let mut bytes = [0; 18];
            if token.len() != 24
                || STANDARD.decode_slice(token, &mut bytes).ok() != Some(16)
                || bytes[..8] != scope
            {
                return Err(invalid("Invalid pagination token"));
            }
            let mut offset = [0; 8];
            offset.copy_from_slice(&bytes[8..16]);
            usize::try_from(u64::from_be_bytes(offset))
                .map_err(|_| invalid("Invalid pagination token"))?
        } else {
            0
        };
        Ok(Self { scope, start, size })
    }

    fn response<T: Serialize>(
        self,
        list_name: &str,
        token_name: &str,
        entries: impl Iterator<Item = T>,
    ) -> Response {
        let mut entries = entries.skip(self.start);
        let list: Vec<_> = entries.by_ref().take(self.size).collect();
        let mut result = json!({(list_name): list});
        if entries.next().is_some() {
            let mut token = [0; 16];
            token[..8].copy_from_slice(&self.scope);
            token[8..].copy_from_slice(&((self.start + self.size) as u64).to_be_bytes());
            result[token_name] = json!(STANDARD.encode(token));
        }
        Response::json(200, result)
    }
}
