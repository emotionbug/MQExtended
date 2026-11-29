use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{Request, Response, Store};

use super::{
    Arn, Context, Effect, Version, decode, descriptor, in_scope, invalid, is_certificate, is_group,
    policy_missing, policy_name,
};

#[cfg(test)]
mod tests;

pub(crate) fn query(state: &Store, r: &Request) -> Response {
    match r.action.as_str() {
        "GetEffectivePolicies" => effective_policies(state, r),
        "TestAuthorization" => test_authorization(state, r),
        _ => Err(invalid("Unknown policy query")),
    }
    .unwrap_or_else(|error| error)
}

/// The caller must already have checked the persisted namespace and active certificate.
/// This is the same thing/group context resolution used by TestAuthorization.
pub(crate) fn allows_device(
    state: &Store,
    target: &str,
    client_id: &str,
    action: &str,
    resource: &str,
    region: &str,
    account: &str,
) -> bool {
    let device = device(state, target, Some(client_id));
    let scoped = Arn::parse(target)
        .filter(|arn| arn.partition == "aws" && arn.region == region && arn.account == account);
    let scope = match scoped {
        Some(arn) => Cow::Borrowed(&target[..target.len() - arn.name.len()]),
        None => Cow::Owned(format!("arn:aws:iot:{region}:{account}:")),
    };
    let group_targets = state.policy.group_targets.get(scope.as_ref());
    let groups = device
        .group_thing
        .zip(group_targets)
        .into_iter()
        .flat_map(|(name, targets)| {
            state
                .registry
                .thing_groups(name)
                .filter_map(move |group| targets.get(group).map(String::as_str))
        });
    state.policy.decision(
        std::iter::once(target).chain(groups),
        action,
        resource,
        device.context,
        false,
        scoped,
    ) == Some(Effect::Allow)
}

struct Device<'a> {
    certificate: &'a str,
    group_thing: Option<&'a str>,
    context: Context<'a>,
}

impl Device<'_> {
    fn targets<'a>(&'a self, groups: &'a [String]) -> impl Iterator<Item = &'a str> {
        std::iter::once(self.certificate).chain(groups.iter().map(String::as_str))
    }

    fn group_arns(&self, state: &Store, region: &str, account: &str) -> Vec<String> {
        self.group_thing
            .map(|name| group_arns(state, name, region, account))
            .unwrap_or_default()
    }
}

fn device<'a>(state: &'a Store, target: &'a str, client_id: Option<&'a str>) -> Device<'a> {
    let thing = client_id.and_then(|id| state.attached_thing(target, id));
    let metadata = thing.and_then(|name| state.registry.thing_policy_context(name));
    // Registry membership and identity must both still exist. Group policy requires
    // the MQTT ID to equal the attached thing name even for exclusive certificates.
    let thing = thing.filter(|_| metadata.is_some());
    Device {
        certificate: target,
        group_thing: thing.filter(|name| Some(*name) == client_id),
        context: Context::native(thing, client_id, metadata),
    }
}

fn group_arns(state: &Store, thing: &str, region: &str, account: &str) -> Vec<String> {
    state
        .registry
        .thing_groups(thing)
        .map(|group| format!("arn:aws:iot:{region}:{account}:thinggroup/{group}"))
        .collect()
}

fn not_found(message: &str) -> Response {
    Response::error(404, "ResourceNotFoundException", message)
}

fn principal<'a>(
    state: &Store,
    r: &Request,
    value: &'a str,
    allow_group: bool,
) -> Result<Arn<'a>, Response> {
    let arn = Arn::parse(value)
        .filter(|arn| in_scope(arn, r))
        .ok_or_else(|| invalid("Principal must be a local AWS IoT ARN"))?;
    if is_certificate(arn.name) {
        if !state.certificates.contains_arn(value) {
            return Err(not_found("Certificate principal not found"));
        }
    } else if allow_group && is_group(arn.name) {
        let name = arn
            .name
            .strip_prefix("thinggroup/")
            .expect("validated thing group");
        if !state.registry.has_group(name) {
            return Err(not_found("Thing group principal not found"));
        }
    } else {
        return Err(invalid("Unsupported policy principal for this operation"));
    }
    Ok(arn)
}

fn named_policy<'a>(
    store: &'a super::Store,
    arn: &str,
) -> Result<(&'a str, &'a Version), Response> {
    let (key, policy) = store
        .policies
        .get_key_value(arn)
        .ok_or_else(policy_missing)?;
    let version = policy.versions.get(&policy.default).ok_or_else(|| {
        Response::error(
            500,
            "InternalFailureException",
            "Policy default version is missing",
        )
    })?;
    Ok((key.as_str(), version))
}

fn policies<'a, 'b>(
    store: &'a super::Store,
    targets: impl Iterator<Item = &'b str>,
) -> Result<BTreeMap<&'a str, &'a Version>, Response> {
    let mut result = BTreeMap::new();
    for target in targets {
        if let Some(attachments) = store.attachments.get(target) {
            for arn in attachments {
                let (key, version) = named_policy(store, arn)?;
                result.insert(key, version);
            }
        }
    }
    Ok(result)
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Effective {
    principal: Option<String>,
    cognito_identity_pool_id: Option<String>,
}

fn effective_policies(state: &Store, r: &Request) -> Result<Response, Response> {
    let input: Effective = if r.body.is_empty() {
        Effective::default()
    } else {
        decode(r)?
    };
    if input.cognito_identity_pool_id.is_some() {
        return Err(invalid("Cognito policy context is not supported"));
    }
    let thing = r.query.get("thingName").map(String::as_str);
    if let Some(thing) = thing {
        if !(1..=128).contains(&thing.len())
            || !thing
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b":_-".contains(&b))
        {
            return Err(invalid("Invalid thingName"));
        }
        if !state.registry.has_thing(thing) {
            return Err(not_found("Thing not found"));
        }
    }
    let mut groups = thing
        .map(|name| group_arns(state, name, &r.region, &r.account))
        .unwrap_or_default();
    if let Some(target) = input.principal.as_deref() {
        let arn = principal(state, r, target, true)?;
        if let Some(group) = arn.name.strip_prefix("thinggroup/") {
            if thing.is_some() {
                if !groups.iter().any(|candidate| candidate == target) {
                    return Err(invalid("Thing is not a member of the specified group"));
                }
            } else if let Some(ancestors) = state.registry.group_ancestors(group) {
                groups.extend(ancestors.into_iter().map(|group| {
                    format!("arn:aws:iot:{}:{}:thinggroup/{group}", r.region, r.account)
                }));
            }
        } else if let Some(thing) = thing
            && state.attached_thing(target, thing) != Some(thing)
        {
            return Err(invalid(
                "Certificate principal is not attached to the specified thing",
            ));
        }
    } else if thing.is_none() {
        return Err(invalid("A local principal or thingName is required"));
    }
    let policies = policies(
        &state.policy,
        input
            .principal
            .as_deref()
            .into_iter()
            .chain(groups.iter().map(String::as_str)),
    )?;
    let effective: Vec<_> = policies
        .into_iter()
        .map(|(arn, version)| {
            let mut result = descriptor(arn);
            result["policyDocument"] = json!(version.raw);
            result
        })
        .collect();
    Ok(Response::json(200, json!({"effectivePolicies": effective})))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Simulation {
    principal: Option<String>,
    cognito_identity_pool_id: Option<String>,
    auth_infos: Vec<AuthInfo>,
    #[serde(default)]
    policy_names_to_add: Vec<String>,
    #[serde(default)]
    policy_names_to_skip: Vec<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AuthInfo {
    action_type: Action,
    resources: Vec<String>,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "UPPERCASE")]
enum Action {
    Connect,
    Publish,
    Receive,
    Subscribe,
}

impl Action {
    fn iot_name(self) -> &'static str {
        match self {
            Self::Connect => "iot:Connect",
            Self::Publish => "iot:Publish",
            Self::Receive => "iot:Receive",
            Self::Subscribe => "iot:Subscribe",
        }
    }

    fn arn_prefix(self) -> &'static str {
        match self {
            Self::Connect => "client/",
            Self::Publish | Self::Receive => "topic/",
            Self::Subscribe => "topicfilter/",
        }
    }
}

fn test_authorization(state: &Store, r: &Request) -> Result<Response, Response> {
    let input: Simulation = decode(r)?;
    if input.cognito_identity_pool_id.is_some() {
        return Err(invalid("Cognito policy context is not supported"));
    }
    if !(1..=10).contains(&input.auth_infos.len()) {
        return Err(invalid("authInfos must contain one to ten entries"));
    }
    let client_id = r.query.get("clientId").map(String::as_str);
    if client_id.is_some_and(|id| id.is_empty() || id.len() > 128 || id.contains('\0')) {
        return Err(invalid("Invalid MQTT clientId"));
    }
    let device = input
        .principal
        .as_deref()
        .map(|target| {
            principal(state, r, target, false)?;
            Ok::<_, Response>(device(state, target, client_id))
        })
        .transpose()?;
    let mut candidates = if let Some(device) = &device {
        let groups = device.group_arns(state, &r.region, &r.account);
        policies(&state.policy, device.targets(&groups))?
    } else {
        if input.policy_names_to_add.is_empty() {
            return Err(invalid(
                "A certificate principal or policyNamesToAdd is required",
            ));
        }
        BTreeMap::new()
    };
    let policy_arn = |name: &str| format!("arn:aws:iot:{}:{}:policy/{name}", r.region, r.account);
    let skip: BTreeSet<_> = input
        .policy_names_to_skip
        .iter()
        .map(String::as_str)
        .collect();
    for name in &skip {
        if !policy_name(name) {
            return Err(invalid("Invalid policy name in policyNamesToSkip"));
        }
        candidates.remove(policy_arn(name).as_str());
    }
    for name in &input.policy_names_to_add {
        if !policy_name(name) || skip.contains(name.as_str()) {
            return Err(invalid(
                "Invalid or conflicting policy name in policyNamesToAdd",
            ));
        }
        let (arn, version) = named_policy(&state.policy, &policy_arn(name))?;
        candidates.insert(arn, version);
    }
    let context = device.map_or_else(|| Context::custom(client_id), |device| device.context);
    let results = input
        .auth_infos
        .iter()
        .map(|info| inspect(r, info, context, &candidates))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Response::json(200, json!({"authResults": results})))
}

fn inspect(
    r: &Request,
    info: &AuthInfo,
    context: Context<'_>,
    candidates: &BTreeMap<&str, &Version>,
) -> Result<serde_json::Value, Response> {
    if info.resources.is_empty() {
        return Err(invalid("Each authInfo must have at least one resource ARN"));
    }
    let mut missing = BTreeSet::new();
    let mut allowed = BTreeSet::new();
    let mut denied = BTreeSet::new();
    let mut unmatched = BTreeSet::new();
    let mut all_allowed = true;
    // Validate concrete MQTT resources without ever expanding a topic filter.
    for resource in &info.resources {
        let arn = Arn::parse(resource)
            .filter(|arn| {
                resource.len() <= 2048
                    && !resource.contains('\0')
                    && in_scope(arn, r)
                    && arn
                        .name
                        .strip_prefix(info.action_type.arn_prefix())
                        .is_some_and(|name| match info.action_type {
                            Action::Publish | Action::Receive => {
                                mqx_topic::validate_topic_name(name).is_ok()
                            }
                            Action::Subscribe => mqx_topic::validate_topic_filter(name).is_ok(),
                            Action::Connect => !name.is_empty() && name.len() <= 128,
                        })
            })
            .ok_or_else(|| {
                invalid("Resource must be a local IoT ARN of the type required by actionType")
            })?;
        let mut has_allow = false;
        for (&policy, version) in candidates {
            let (allow, deny) = version.document.inspect(
                info.action_type.iot_name(),
                Some(&arn),
                context,
                &mut missing,
            );
            if allow {
                has_allow = true;
                allowed.insert(policy);
            }
            if deny {
                denied.insert(policy);
            }
            if !allow && !deny {
                unmatched.insert(policy);
            }
        }
        all_allowed &= has_allow;
    }
    let decision = if !denied.is_empty() {
        "EXPLICIT_DENY"
    } else if all_allowed {
        "ALLOWED"
    } else {
        "IMPLICIT_DENY"
    };
    let descriptors = |set: BTreeSet<&str>| set.into_iter().map(descriptor).collect::<Vec<_>>();
    Ok(json!({
        "authInfo": info,
        "authDecision": decision,
        "allowed": {"policies": descriptors(allowed)},
        "denied": {
            "explicitDeny": {"policies": descriptors(denied)},
            "implicitDeny": {"policies": descriptors(unmatched)},
        },
        "missingContextValues": missing,
    }))
}
