pub(super) mod document;
pub(super) mod effective;
mod tags;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound::{self, Excluded, Unbounded};

use base64::{Engine, engine::general_purpose::STANDARD};
use ring::digest::{Context as Digest, SHA256};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

use crate::{Event, Request, Response};
use document::{Arn, Context, Document, Effect};

pub(super) use tags::{Tag, apply_tags, tag_arn, validate as validate_tags};

const MAX_VERSIONS: usize = 5;
const MAX_TARGET_POLICIES: usize = 10;
const MAX_POLICIES: usize = 4_096;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(from = "StoredPolicies")]
pub(super) struct Store {
    policies: BTreeMap<String, Policy>,
    attachments: BTreeMap<String, BTreeSet<String>>,
    generation: u64,
    #[serde(skip)]
    targets_by_policy: BTreeMap<String, BTreeSet<String>>,
    #[serde(skip)]
    group_targets: BTreeMap<String, BTreeMap<String, String>>,
    #[serde(skip)]
    creation_order: BTreeMap<String, BTreeMap<u64, String>>,
}

// Snapshot payload; derived indexes are reconstructed from these records.
#[derive(Deserialize)]
struct StoredPolicies {
    policies: BTreeMap<String, Policy>,
    attachments: BTreeMap<String, BTreeSet<String>>,
    generation: u64,
}

impl From<StoredPolicies> for Store {
    fn from(stored: StoredPolicies) -> Self {
        let mut targets_by_policy = BTreeMap::<String, BTreeSet<String>>::new();
        let mut group_targets = BTreeMap::new();
        let mut creation_order = BTreeMap::<String, BTreeMap<u64, String>>::new();
        for (arn, policy) in &stored.policies {
            creation_order
                .entry(policy_prefix(arn).to_owned())
                .or_default()
                .insert(policy.generation, arn.clone());
        }
        for (target, policies) in &stored.attachments {
            index_group_target(&mut group_targets, target);
            for arn in policies {
                targets_by_policy
                    .entry(arn.clone())
                    .or_default()
                    .insert(target.clone());
            }
        }
        Self {
            policies: stored.policies,
            attachments: stored.attachments,
            generation: stored.generation,
            targets_by_policy,
            group_targets,
            creation_order,
        }
    }
}

fn policy_prefix(arn: &str) -> &str {
    arn.rfind('/').map_or(arn, |i| &arn[..=i])
}

fn group_target(arn: &str) -> Option<(&str, &str)> {
    let resource = Arn::parse(arn)?.name;
    Some((
        arn.strip_suffix(resource)?,
        resource.strip_prefix("thinggroup/")?,
    ))
}

fn index_group_target(index: &mut BTreeMap<String, BTreeMap<String, String>>, target: &str) {
    if let Some((scope, name)) = group_target(target) {
        index
            .entry(scope.to_owned())
            .or_default()
            .insert(name.to_owned(), target.to_owned());
    }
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
            None,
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
            None,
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
            None,
        ) == Some(Effect::Deny)
    }

    fn decision<'a>(
        &self,
        targets: impl IntoIterator<Item = &'a str>,
        action: &str,
        resource: &str,
        context: Context<'_>,
        conservative_denies: bool,
        target_scope: Option<Arn<'_>>,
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
                target_scope
                    .or_else(|| Arn::parse(target))
                    .is_none_or(|target| !target.same_scope(&resource))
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
        if approved.is_empty() {
            return;
        }
        self.remove_target(&target);
        for arn in approved {
            self.attach_one(&target, arn);
        }
    }

    pub(super) fn remove_target(&mut self, target: &str) {
        if let Some(policies) = self.attachments.remove(target) {
            for arn in policies {
                self.unindex_attachment(target, &arn);
            }
            self.unindex_group_target(target);
        }
    }

    fn attach_one(&mut self, target: &str, arn: String) {
        if !self.attachments.contains_key(target) {
            index_group_target(&mut self.group_targets, target);
        }
        let attached = self.attachments.entry(target.to_owned()).or_default();
        if !attached.contains(&arn) {
            self.targets_by_policy
                .entry(arn.clone())
                .or_default()
                .insert(target.to_owned());
            attached.insert(arn);
        }
    }

    fn unindex_attachment(&mut self, target: &str, arn: &str) {
        if let Some(targets) = self.targets_by_policy.get_mut(arn) {
            targets.remove(target);
            if targets.is_empty() {
                self.targets_by_policy.remove(arn);
            }
        }
    }

    fn unindex_group_target(&mut self, target: &str) {
        if let Some((scope, group)) = group_target(target)
            && let Some(groups) = self.group_targets.get_mut(scope)
        {
            groups.remove(group);
            if groups.is_empty() {
                self.group_targets.remove(scope);
            }
        }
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
        if self.policies.len() >= MAX_POLICIES {
            return Err(exhausted("The policy quota is exhausted"));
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
        self.creation_order
            .entry(policy_prefix(&arn).to_owned())
            .or_default()
            .insert(generation, arn.clone());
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
        if policy.versions.len() != 1 || self.targets_by_policy.contains_key(arn) {
            return Err(conflict(
                "Detach the policy and delete non-default versions before deleting it",
            ));
        }
        let scope = policy_prefix(arn);
        if let Some(ordered) = self.creation_order.get_mut(scope) {
            ordered.remove(&policy.generation);
            if ordered.is_empty() {
                self.creation_order.remove(scope);
            }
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
            if self.attachments.get(&target).is_some_and(|policies| {
                policies.len() >= MAX_TARGET_POLICIES && !policies.contains(&arn)
            }) {
                return Err(exhausted(if certificate {
                    "A certificate can have at most ten policies attached"
                } else {
                    "A thing group can have at most ten policies attached"
                }));
            }
            self.attach_one(&target, arn);
        } else if let Some(policies) = self.attachments.get_mut(&target)
            && policies.remove(&arn)
        {
            if policies.is_empty() {
                self.remove_target(&target);
            }
            self.unindex_attachment(&target, &arn);
        }
        Ok(Response::empty(200))
    }

    fn list(&self, r: &Request) -> Result<Response, Response> {
        let ascending = query_bool(r, "isAscendingOrder")?;
        let page = Page::parse(r, "marker", ascending)?;
        let prefix = format!("arn:aws:iot:{}:{}:policy/", r.region, r.account);
        let cursor = page
            .after
            .as_deref()
            .map(|key| {
                key.try_into()
                    .map(u64::from_be_bytes)
                    .map_err(|_| invalid("Invalid pagination token"))
            })
            .transpose()?;
        let cursor = cursor.map_or(Unbounded, Excluded);
        let rows = self
            .creation_order
            .get(&prefix)
            .into_iter()
            .flat_map(|ordered| {
                ordered.range(if ascending {
                    (cursor, Unbounded)
                } else {
                    (Unbounded, cursor)
                })
            });
        let render =
            |(generation, arn): (&u64, &String)| (generation.to_be_bytes(), descriptor(arn));
        Ok(if ascending {
            page.response("policies", "nextMarker", rows.map(render))
        } else {
            page.response("policies", "nextMarker", rows.rev().map(render))
        })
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
        let start = page.start()?;
        let sources = std::iter::once(target.as_str())
            .chain(ancestors.iter().copied())
            .filter_map(|target| self.attachments.get(target))
            .map(|arns| arns.range::<str, _>((start, Unbounded)));
        if ancestors.is_empty() {
            return Ok(page.response(
                "policies",
                "nextMarker",
                sources.flatten().map(|arn| (arn.as_str(), descriptor(arn))),
            ));
        }
        // A hierarchy has at most seven groups. Merge cursor-positioned ranges
        // lazily and emit each policy only once even when several groups attach it.
        let mut sources: Vec<_> = sources.map(Iterator::peekable).collect();
        let merged = std::iter::from_fn(|| {
            let next = sources
                .iter_mut()
                .filter_map(|rows| rows.peek().copied())
                .min()?;
            for rows in &mut sources {
                if rows.peek().copied() == Some(next) {
                    rows.next();
                }
            }
            Some(next)
        });
        Ok(page.response(
            "policies",
            "nextMarker",
            merged.map(|arn| (arn.as_str(), descriptor(arn))),
        ))
    }

    fn list_targets(&self, r: &Request, arn: &str) -> Result<Response, Response> {
        if !self.policies.contains_key(arn) {
            return Err(policy_missing());
        }
        let page = Page::parse(r, "marker", false)?;
        let start = page.start()?;
        let targets = self
            .targets_by_policy
            .get(arn)
            .into_iter()
            .flat_map(|rows| rows.range::<str, _>((start, Unbounded)))
            .map(|target| (target.as_str(), target));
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
    after: Option<Vec<u8>>,
    size: usize,
}

impl Page {
    const MAX_KEY_BYTES: usize = 1024;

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
        digest.update(b"mqx-iot-policy-page-v2\0");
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
        let after = r
            .query
            .get(token_name)
            .map(|token| {
                if token.len() > (Self::MAX_KEY_BYTES + 8).div_ceil(3) * 4 {
                    return Err(invalid("Invalid pagination token"));
                }
                let mut bytes = STANDARD
                    .decode(token)
                    .map_err(|_| invalid("Invalid pagination token"))?;
                if bytes.len() <= 8 || bytes[..8] != scope {
                    return Err(invalid("Invalid pagination token"));
                }
                bytes.drain(..8);
                Ok(bytes)
            })
            .transpose()?;
        Ok(Self { scope, after, size })
    }

    fn start(&self) -> Result<Bound<&str>, Response> {
        self.after
            .as_deref()
            .map(|key| {
                std::str::from_utf8(key)
                    .map(Excluded)
                    .map_err(|_| invalid("Invalid pagination token"))
            })
            .unwrap_or(Ok(Unbounded))
    }

    fn response<T: Serialize, K: AsRef<[u8]>>(
        &self,
        list_name: &str,
        token_name: &str,
        mut entries: impl Iterator<Item = (K, T)>,
    ) -> Response {
        let mut last = None;
        let list: Vec<_> = entries
            .by_ref()
            .take(self.size)
            .map(|(key, entry)| {
                last = Some(key);
                entry
            })
            .collect();
        let mut result = json!({(list_name): list});
        if let Some(last) = last.filter(|_| entries.next().is_some()) {
            let key = last.as_ref();
            let mut token = Vec::with_capacity(self.scope.len() + key.len());
            token.extend_from_slice(&self.scope);
            token.extend_from_slice(key);
            result[token_name] = json!(STANDARD.encode(token));
        }
        Response::json(200, result)
    }
}
