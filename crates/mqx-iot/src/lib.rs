//! AWS IoT wire operations evaluated against the broker's replicated state.
//! This crate does not open sockets or obtain credentials from the host.

pub mod authorizers;
pub mod certificate_provider;
pub mod certificates;
pub mod destinations;
pub mod domains;
mod events;
pub use events::{job_event_topic, registry_event_topic};
pub mod jobs;
pub mod logging;
mod policy;
mod principals;
pub mod provisioning;
mod registry;
pub mod role_aliases;
mod rules;
pub use rules::action::extended as rule_actions;
mod shadow;
pub mod sigv4;
mod tagging;
pub use tagging::tagging_resource;

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub action: String,
    pub path: Vec<String>,
    pub query: BTreeMap<String, String>,
    pub body: Vec<u8>,
    pub region: String,
    pub account: String,
    pub now: u64,
    pub nonce: [u8; 16],
    pub mqtt: bool,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
    pub headers: BTreeMap<String, String>,
}

impl Response {
    pub fn empty(status: u16) -> Self {
        Self {
            status,
            ..Self::default()
        }
    }

    pub fn json(status: u16, value: Value) -> Self {
        Self {
            status,
            body: serde_json::to_vec(&value).expect("JSON Value can be serialized"),
            headers: BTreeMap::from([("content-type".into(), "application/json".into())]),
        }
    }

    pub fn error(status: u16, kind: &str, message: &str) -> Self {
        let mut reply = Self::json(status, json!({"message": message}));
        reply.headers.insert("x-amzn-errortype".into(), kind.into());
        reply
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub topic: String,
    pub payload: Vec<u8>,
    pub qos: u8,
    pub retain: bool,
}

/// A materialized external rule action. Holds no signing key or other operator credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dispatch {
    pub rule: String,
    pub action: Value,
    pub payload: Vec<u8>,
    #[serde(default)]
    pub processed_at_ms: i64,
    /// Stamps a managed HTTP dispatch with the activation that admitted it.
    #[serde(default)]
    pub destination_generation: Option<[u8; 16]>,
}

/// The two Jobs APIs share procedure names and paths; the signature authenticates
/// the service used here to disambiguate them before any request is committed.
pub fn route_for_service(method: &str, path: &[String], service: &str) -> Option<&'static str> {
    match (method, path) {
        ("GET", [p]) if p == "endpoint" => Some("DescribeEndpoint"),
        ("POST", [p, ..]) if p == "topics" && path.len() >= 2 => Some("Publish"),
        ("GET", [p]) if p == "retainedMessage" => Some("ListRetainedMessages"),
        ("GET", [p, ..]) if p == "retainedMessage" && path.len() >= 2 => Some("GetRetainedMessage"),
        ("GET", [p, _]) if p == "connections" => Some("GetConnection"),
        ("DELETE", [p, _]) if p == "connections" => Some("DeleteConnection"),
        ("GET", [p, _, tail]) if p == "connections" && tail == "subscriptions" => {
            Some("ListSubscriptions")
        }
        ("POST", [p, _, tail]) if p == "connections" && tail == "messages" => {
            Some("SendDirectMessage")
        }
        _ => shadow::action(method, path)
            .or_else(|| authorizers::action(method, path))
            .or_else(|| certificate_provider::action(method, path))
            .or_else(|| provisioning::action(method, path))
            .or_else(|| events::action(method, path))
            .or_else(|| logging::action(method, path))
            .or_else(|| domains::action(method, path))
            .or_else(|| destinations::action(method, path))
            .or_else(|| principals::action(method, path))
            .or_else(|| certificates::action(method, path))
            .or_else(|| registry::action(method, path))
            .or_else(|| policy::action(method, path))
            .or_else(|| rules::action(method, path))
            .or_else(|| role_aliases::action(method, path))
            .or_else(|| jobs::action(method, path, service)),
    }
}

/// The control and Jobs Data services model different responses under the same IAM action.
pub fn iam_operation(action: &str) -> &str {
    match action {
        "DescribeJobExecutionData" => "DescribeJobExecution",
        other => other,
    }
}

/// The request context for `iot:IncludeSocketInformation` on `iot:GetConnection`.
pub fn get_connection_socket_information(request: &Request) -> Result<bool, Response> {
    match request
        .query
        .get("includeSocketInformation")
        .map(String::as_str)
    {
        None | Some("false") => Ok(false),
        Some("true") => Ok(true),
        _ => Err(Response::error(
            400,
            "InvalidRequestException",
            "Expected true or false for includeSocketInformation",
        )),
    }
}

/// Signing scope emitted by botocore for custom REST endpoints (distinct from MQTT/WSS).
pub fn signing_service(action: &str) -> &'static str {
    match action {
        "Publish"
        | "GetConnection"
        | "DeleteConnection"
        | "ListSubscriptions"
        | "SendDirectMessage"
        | "ListRetainedMessages"
        | "GetRetainedMessage"
        | "GetThingShadow"
        | "DeleteThingShadow"
        | "UpdateThingShadow"
        | "ListNamedShadowsForThing" => "iotdata",
        _ => jobs::signing_service(action).unwrap_or("iot"),
    }
}

/// Resolve a URI-scoped resource from the trusted namespace, or use account-wide
/// permission for operations without a modeled URI resource.
pub fn resource(action: &str, path: &[String], region: &str, account: &str) -> String {
    if let Some(arn) = jobs::resource(action, path, region, account)
        .or_else(|| provisioning::resource(action, path, region, account))
        .or_else(|| destinations::resource(action, path, region, account))
    {
        return arn;
    }
    let kind = match action {
        "GetConnection" | "DeleteConnection" | "ListSubscriptions" | "SendDirectMessage" => {
            "client"
        }
        "CreateThing"
        | "DescribeThing"
        | "UpdateThing"
        | "DeleteThing"
        | "GetThingShadow"
        | "UpdateThingShadow"
        | "DeleteThingShadow"
        | "ListThingPrincipals"
        | "ListThingPrincipalsV2" => "thing",
        "CreateThingType" | "UpdateThingType" | "DescribeThingType" | "DeprecateThingType"
        | "DeleteThingType" => "thingtype",
        "CreateThingGroup" | "DescribeThingGroup" | "DeleteThingGroup" | "UpdateThingGroup" => {
            "thinggroup"
        }
        "CreateBillingGroup"
        | "DescribeBillingGroup"
        | "DeleteBillingGroup"
        | "UpdateBillingGroup"
        | "ListThingsInBillingGroup" => "billinggroup",
        "GetPolicy"
        | "CreatePolicy"
        | "DeletePolicy"
        | "GetPolicyVersion"
        | "DeletePolicyVersion"
        | "SetDefaultPolicyVersion"
        | "CreatePolicyVersion"
        | "ListPolicyVersions" => "policy",
        "CreateTopicRule" | "ReplaceTopicRule" | "GetTopicRule" | "DisableTopicRule"
        | "EnableTopicRule" | "DeleteTopicRule" => "rule",
        "DeleteCertificate" | "UpdateCertificate" | "DescribeCertificate" => "cert",
        "DeleteCACertificate" | "UpdateCACertificate" | "DescribeCACertificate" => "cacert",
        "CreateCertificateProvider"
        | "DescribeCertificateProvider"
        | "UpdateCertificateProvider"
        | "DeleteCertificateProvider" => "certificateprovider",
        "CreateDomainConfiguration"
        | "DescribeDomainConfiguration"
        | "UpdateDomainConfiguration"
        | "DeleteDomainConfiguration" => {
            return domains::resource(region, account, path.get(1).map_or("", String::as_str));
        }
        "CreateAuthorizer"
        | "DescribeAuthorizer"
        | "UpdateAuthorizer"
        | "DeleteAuthorizer"
        | "TestInvokeAuthorizer" => "authorizer",
        "CreateRoleAlias" | "UpdateRoleAlias" | "DescribeRoleAlias" | "DeleteRoleAlias" => {
            "rolealias"
        }
        "Publish" | "GetRetainedMessage" => {
            return format!(
                "arn:aws:iot:{region}:{account}:topic/{}",
                path.get(1..).unwrap_or_default().join("/")
            );
        }
        "ListNamedShadowsForThing" => {
            return format!(
                "arn:aws:iot:{region}:{account}:thing/{}",
                path.last().map(String::as_str).unwrap_or("")
            );
        }
        _ => return "*".into(),
    };
    format!(
        "arn:aws:iot:{region}:{account}:{kind}/{}",
        path.get(1).map(String::as_str).unwrap_or("")
    )
}

pub struct RequestResources {
    primary: String,
    additional: Option<String>,
}

impl RequestResources {
    pub fn all_allowed(&self, mut allows: impl FnMut(&str) -> bool) -> bool {
        allows(&self.primary) && self.additional.as_deref().is_none_or(allows)
    }
}

/// Resolve all required resources from the same modeled fields used during apply.
pub fn request_resources(request: &Request) -> Result<RequestResources, Response> {
    if let Some([primary, additional]) = registry::request_billing_resources(request)? {
        return Ok(RequestResources {
            primary,
            additional: Some(additional),
        });
    }
    Ok(RequestResources {
        primary: request_resource(request)?,
        additional: None,
    })
}

fn request_resource(request: &Request) -> Result<String, Response> {
    if request.action == "SetDefaultAuthorizer" {
        return authorizers::set_default_resource(request);
    }
    if matches!(
        request.action.as_str(),
        "AttachThingPrincipal"
            | "DetachThingPrincipal"
            | "ListPrincipalThings"
            | "ListPrincipalThingsV2"
    ) {
        let prefix = format!("arn:aws:iot:{}:{}:cert/", request.region, request.account);
        let arn = request
            .query
            .get("x-amzn-principal")
            .filter(|arn| {
                arn.strip_prefix(&prefix)
                    .is_some_and(certificates::valid_id)
            })
            .ok_or_else(|| {
                Response::error(
                    400,
                    "InvalidRequestException",
                    "Expected a local certificate ARN in x-amzn-principal",
                )
            })?;
        return Ok(arn.clone());
    }
    if matches!(
        request.action.as_str(),
        "TagResource" | "UntagResource" | "ListTagsForResource"
    ) {
        let arn = policy::tag_arn(request)?;
        let prefix = format!("arn:aws:iot:{}:{}:", request.region, request.account);
        if !arn.strip_prefix(&prefix).is_some_and(|s| {
            s.split_once('/').is_some_and(|(kind, name)| {
                !kind.is_empty()
                    && !name.is_empty()
                    && !s.chars().any(|c| c.is_control() || matches!(c, '*' | '?'))
            })
        }) {
            return Err(Response::error(
                400,
                "InvalidRequestException",
                "Invalid local tag resource ARN",
            ));
        }
        return Ok(arn);
    }
    Ok(resource(
        &request.action,
        &request.path,
        &request.region,
        &request.account,
    ))
}

pub fn mqtt_request(
    topic: &str,
    body: &[u8],
    region: &str,
    account: &str,
    now: u64,
    nonce: [u8; 16],
) -> Option<Request> {
    let (action, path, query) = shadow::mqtt(topic).or_else(|| jobs::mqtt(topic))?;
    Some(Request {
        action: action.into(),
        path,
        query,
        body: body.to_vec(),
        region: region.into(),
        account: account.into(),
        now,
        nonce,
        mqtt: true,
    })
}

const MAX_PENDING_ACTIONS: usize = 1024;
const MAX_PENDING_PAYLOAD: usize = 8 * 1024 * 1024;

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Store {
    namespace: Option<(String, String)>,
    registry: registry::Store,
    shadow: shadow::Store,
    policy: policy::Store,
    rules: rules::Store,
    certificates: certificates::Store,
    attachments: principals::Attachments,
    #[serde(default)]
    role_aliases: role_aliases::Store,
    #[serde(default)]
    jobs: jobs::Store,
    queue: VecDeque<(u64, Dispatch)>,
    sequence: u64,
    pending_payload: usize,
    #[serde(default)]
    event_configurations: events::Store,
    #[serde(default)]
    authorizers: authorizers::Store,
    #[serde(default)]
    provisioning: provisioning::Store,
    #[serde(default)]
    domains: domains::Store,
    #[serde(default)]
    destinations: destinations::Store,
    #[serde(default)]
    certificate_provider: certificate_provider::Store,
    #[serde(default)]
    logging: Option<Box<logging::Store>>,
}

impl Store {
    pub fn apply_logging(
        &mut self,
        control: logging::Control,
        binding: Option<&logging::Sink>,
    ) -> Response {
        let (region, account) = control.namespace();
        if !self.accepts_namespace(region, account) {
            return Response::error(
                403,
                "UnauthorizedException",
                "The persisted IoT namespace does not match this endpoint",
            );
        }
        if let Some(logging) = &mut self.logging {
            return logging.apply(control, binding, |group| self.registry.has_group(group));
        }
        let initial_namespace = (self.namespace.is_none() && binding.is_some())
            .then(|| (region.to_owned(), account.to_owned()));
        let mut logging = logging::Store::default();
        let response = logging.apply(control, binding, |group| self.registry.has_group(group));
        if logging.configured() {
            // Only a successful initial SetV2LoggingOptions establishes the namespace.
            if let Some(namespace) = initial_namespace {
                self.namespace = Some(namespace);
            }
            self.logging = Some(Box::new(logging));
        }
        response
    }

    pub fn logging_enabled(&self) -> bool {
        self.logging.as_deref().is_some_and(logging::Store::enabled)
    }

    pub fn logging_configured(&self) -> bool {
        self.logging.is_some()
    }

    /// Observe committed device operations without letting log traffic saturate
    /// the shared rule outbox or change the MQTT outcome.
    pub fn record_logging(&mut self, target: &str, event: logging::Event<'_>) -> bool {
        if self.queue.len() >= MAX_PENDING_ACTIONS / 2
            || self.pending_payload >= MAX_PENDING_PAYLOAD / 2
            || self.sequence == u64::MAX
        {
            return false;
        }
        let Some((_, account)) = self.namespace.as_ref() else {
            return false;
        };
        let Some(logging) = self.logging.as_deref() else {
            return false;
        };
        let Some(record) = logging.record(account, event, |levels| {
            let thing = self.attachments.thing(target, event.client_id)?;
            self.registry
                .nearest_group_setting(thing, |group| levels.get(group).copied())
        }) else {
            return false;
        };
        self.sequence += 1;
        self.pending_payload += record.payload.len();
        self.queue.push_back((self.sequence, record));
        true
    }

    pub fn domain_enabled(&self, binding: &domains::Binding) -> bool {
        self.domains.enabled(binding)
    }

    pub fn domain_binding(&self, name: &str) -> Option<&domains::Binding> {
        self.domains.binding(name)
    }

    pub fn jitr_admission(
        &self,
        ca_id: &str,
        der: &[u8],
        now: u64,
        region: &str,
        account: &str,
    ) -> certificates::jitr::Admission {
        if self.accepts_namespace(region, account) {
            self.certificates
                .jitr_admission(ca_id, der, now, region, account)
        } else {
            certificates::jitr::Admission::Denied
        }
    }

    pub fn apply_jitr(
        &mut self,
        attempt: certificates::jitr::Attempt,
        domain: Option<&domains::Binding>,
        now: u64,
        scope @ (region, account): (&str, &str),
        events: &mut Vec<Event>,
    ) -> bool {
        if !self.accepts_namespace(region, account)
            || domain.is_some_and(|binding| {
                binding.protocol != domains::Protocol::SecureMqtt || !self.domain_enabled(binding)
            })
        {
            return false;
        }
        self.enroll_jitr(attempt, now, scope, events)
    }

    pub fn certificate_provider(
        &self,
        region: &str,
        account: &str,
    ) -> Option<&certificate_provider::Definition> {
        self.accepts_namespace(region, account)
            .then(|| self.certificate_provider.selected())
            .flatten()
    }

    pub fn accepts_namespace(&self, region: &str, account: &str) -> bool {
        self.namespace
            .as_ref()
            .is_none_or(|(r, a)| r == region && a == account)
    }

    /// Bind a persisted state to the authenticated local namespace. Never reinterpret
    /// resource names, attachments or queued actions using a different account.
    pub fn pin_namespace(&mut self, region: &str, account: &str) -> bool {
        if self.namespace.is_none() {
            self.namespace = Some((region.into(), account.into()));
            true
        } else {
            self.accepts_namespace(region, account)
        }
    }

    pub fn apply(&mut self, r: &Request, events: &mut Vec<Event>) -> Response {
        if !self.pin_namespace(&r.region, &r.account) {
            return Response::error(
                403,
                "UnauthorizedException",
                "The persisted IoT namespace does not match this endpoint",
            );
        }
        if destinations::handles(&r.action) {
            return self.destinations.apply(r);
        }
        if jobs::signing_service(&r.action).is_some() {
            return self
                .jobs
                .apply(
                    r,
                    &self.event_configurations,
                    events,
                    |target, name| match target {
                        jobs::Target::Thing => {
                            self.registry.thing_id(name).map(jobs::Snapshot::Thing)
                        }
                        jobs::Target::Group => self
                            .registry
                            .recursive_group_members(name, jobs::MAX_TARGET_THINGS)
                            .map(jobs::Snapshot::Group),
                    },
                );
        }
        let name = || r.path.get(1).map_or("", String::as_str);
        match r.action.as_str() {
            "GetEffectivePolicies" | "TestAuthorization" => policy::effective::query(self, r),
            "GetThingShadow"
            | "UpdateThingShadow"
            | "DeleteThingShadow"
            | "ListNamedShadowsForThing" => self.shadow.apply(r, events),
            "AttachThingPrincipal"
            | "DetachThingPrincipal"
            | "ListThingPrincipals"
            | "ListPrincipalThings"
            | "ListThingPrincipalsV2"
            | "ListPrincipalThingsV2" => {
                self.attachments
                    .apply(r, &self.registry, &self.certificates)
            }
            "TagResource" | "UntagResource" | "ListTagsForResource" => {
                let arn = match policy::tag_arn(r) {
                    Ok(a) => a,
                    Err(response) => return response,
                };
                let scope = format!("arn:aws:iot:{}:{}:", r.region, r.account);
                match arn
                    .strip_prefix(&scope)
                    .and_then(|s| s.split_once('/'))
                    .map(|(kind, _)| kind)
                {
                    Some("policy") => self.policy.tags(r, &arn),
                    Some("rolealias") => self.role_aliases.tags(r, &arn),
                    Some("authorizer") => self.authorizers.tags(r, &arn),
                    Some("certificateprovider") => self.certificate_provider.tags(r, &arn),
                    Some("rule") => self.rules.tags(r, &arn),
                    Some("job") => self.jobs.tags(r, &arn),
                    Some("domainconfiguration") => self.domains.tags(r, &arn),
                    Some("cert" | "cacert") => self.certificates.tags(r, &arn),
                    Some("thinggroup" | "thingtype" | "billinggroup") => {
                        self.registry.apply(r, &self.event_configurations, events)
                    }
                    _ => Response::error(
                        400,
                        "InvalidRequestException",
                        "Expected a taggable local resource ARN",
                    ),
                }
            }
            "AttachPolicy" | "ListAttachedPolicies" => {
                let target = match policy::target(r) {
                    Ok(s) => s,
                    Err(e) => return e,
                };
                if r.action == "AttachPolicy" && self.certificates.pending_arn(&target) {
                    return Response::error(
                        409,
                        "ConflictException",
                        "Claim the pending certificate before attaching a policy",
                    );
                }
                let prefix = format!("arn:aws:iot:{}:{}:thinggroup/", r.region, r.account);
                if let Some(group) = target.strip_prefix(&prefix) {
                    let Some(parents) = self.registry.group_ancestors(group) else {
                        return Response::error(
                            404,
                            "ResourceNotFoundException",
                            "Thing group not found",
                        );
                    };
                    if r.action == "ListAttachedPolicies" {
                        let arns = parents
                            .into_iter()
                            .map(|p| format!("{prefix}{p}"))
                            .collect::<Vec<_>>();
                        return self.policy.list_attached(
                            r,
                            Some(&arns.iter().map(String::as_str).collect::<Vec<_>>()),
                        );
                    }
                } else if !self.certificates.contains_arn(&target) {
                    return Response::error(
                        404,
                        "ResourceNotFoundException",
                        "Principal not found",
                    );
                }
                self.policy.apply(r, events)
            }
            "DeleteCertificate" => {
                let Some(arn) = self.certificates.certificate_arn(name()) else {
                    return self.certificates.apply(r, events);
                };
                if self.attachments.attached(arn)
                    || self.policy.has_attachments(arn)
                        && r.query.get("forceDelete").map(String::as_str) != Some("true")
                {
                    return Response::error(
                        409,
                        "DeleteConflictException",
                        "Detach the certificate before deleting it",
                    );
                }
                let arn = arn.to_owned();
                let fleet_pending = self.certificates.pending_arn(&arn);
                let response = self.certificates.apply(r, events);
                if response.status == 200 {
                    self.policy.remove_target(&arn);
                    if fleet_pending {
                        self.provisioning.remove_pending_certificate(name());
                    }
                }
                response
            }
            "DeleteThing" | "DeleteThingGroup" => {
                let thing_id = if r.action == "DeleteThing" {
                    self.registry.thing_id(name()).map(str::to_owned)
                } else {
                    None
                };
                let response = self.registry.apply(r, &self.event_configurations, events);
                if response.status == 200 {
                    if r.action == "DeleteThing" {
                        self.attachments.remove_thing(name());
                        if let Some(id) = thing_id {
                            self.jobs.remove_thing(
                                r,
                                name(),
                                &id,
                                &self.event_configurations,
                                events,
                            );
                        }
                    } else {
                        self.policy.remove_target(&resource(
                            "DeleteThingGroup",
                            &r.path,
                            &r.region,
                            &r.account,
                        ));
                    }
                }
                response
            }
            _ => match r.path.first().map(String::as_str) {
                Some("rules") => self.rules.apply(r, events),
                Some("event-configurations") => self.event_configurations.apply(r),
                Some("domainConfigurations") => self.domains.apply(r),
                Some("certificate-providers") => self.certificate_provider.apply(r),
                Some("authorizer" | "authorizers" | "default-authorizer") => {
                    self.authorizers.apply(r)
                }
                Some("role-aliases") => self.role_aliases.apply(r),
                Some("policies" | "target-policies" | "attached-policies" | "policy-targets") => {
                    self.policy.apply(r, events)
                }
                Some(
                    "certificates"
                    | "certificate"
                    | "keys-and-certificate"
                    | "cacertificate"
                    | "cacertificates"
                    | "registrationcode"
                    | "certificates-by-ca",
                ) => self.certificates.apply(r, events),
                _ => self.registry.apply(r, &self.event_configurations, events),
            },
        }
    }

    pub fn active_certificate_id(&self, der: &[u8], now: u64) -> Option<&str> {
        self.certificates.active_certificate_id(der, now)
    }

    /// Check whether this enrolled device requires SNI on its verified TLS connection.
    pub fn device_requires_sni(&self, id: &str) -> bool {
        self.certificates.requires_sni(id)
    }

    #[allow(clippy::too_many_arguments)] // All inputs are bound to the verified TLS connection or the local namespace.
    pub fn role_alias_grant(
        &self,
        der: &[u8],
        thing: Option<&str>,
        alias: &str,
        now: u64,
        region: &str,
        account: &str,
        sni: bool,
    ) -> Option<role_aliases::Grant> {
        if !self.accepts_namespace(region, account) {
            return None;
        }
        role_aliases::authorize(self, der, thing, alias, now, region, account, sni)
    }

    pub fn device_active(&self, target: &str, now: u64) -> bool {
        target.rsplit_once('/').is_some_and(|(_, id)| {
            self.certificates.certificate_arn(id) == Some(target)
                && self.certificates.active(id, now)
        })
    }

    pub fn attached_thing(&self, target: &str, client_id: &str) -> Option<&str> {
        self.attachments.thing(target, client_id)
    }

    pub fn exclusive_thing(&self, target: &str) -> Option<&str> {
        self.attachments.exclusive_thing(target)
    }

    #[allow(clippy::too_many_arguments)] // All inputs are trusted fields of the current authenticated MQTT session.
    pub fn allows_device(
        &self,
        target: &str,
        client_id: &str,
        action: &str,
        resource: &str,
        now: u64,
        region: &str,
        account: &str,
    ) -> bool {
        if !self.accepts_namespace(region, account) {
            return false;
        }
        if let Some(allowed) =
            self.fleet_device_allows(target, client_id, action, resource, now, region, account)
        {
            return allowed;
        }
        if !self.device_active(target, now) {
            return false;
        }
        policy::effective::allows_device(self, target, client_id, action, resource, region, account)
    }

    pub fn allows(&self, target: &str, action: &str, resource: &str) -> bool {
        self.policy.allows(target, action, resource, None, None)
    }

    pub fn allows_get_connection(
        &self,
        target: &str,
        resource: &str,
        include_socket_information: bool,
    ) -> bool {
        self.policy
            .allows_get_connection(target, resource, include_socket_information)
    }

    pub fn has_rules(&self) -> bool {
        !self.rules.is_empty()
    }

    /// Admission is atomic across the matching rules: no republish if the outbox cannot fit the batch.
    pub fn ingest(
        &mut self,
        topic: &str,
        payload: &[u8],
        client_id: &str,
        now: u64,
        events: &mut Vec<Event>,
    ) -> bool {
        if !self.has_rules() {
            return true;
        }
        let Some((_, account)) = &self.namespace else {
            return false;
        };
        let context = rules::Context {
            account,
            client_id,
            now,
        };
        let before = events.len();
        let mut work = Vec::new();
        if !self
            .rules
            .evaluate(topic, payload, context, events, &mut work)
        {
            return false;
        }
        work.retain_mut(|dispatch| self.destinations.stamp(dispatch));
        let bytes = work.iter().fold(self.pending_payload, |n, d| {
            n.saturating_add(d.payload.len())
        });
        if self.queue.len().saturating_add(work.len()) > MAX_PENDING_ACTIONS
            || bytes > MAX_PENDING_PAYLOAD
            || self.sequence.checked_add(work.len() as u64).is_none()
        {
            events.truncate(before);
            return false;
        }
        for action in work {
            self.sequence += 1;
            self.queue.push_back((self.sequence, action));
        }
        self.pending_payload = bytes;
        true
    }

    pub fn pending(&self) -> Option<(u64, &Dispatch)> {
        self.queue.front().map(|(id, work)| (*id, work))
    }

    /// Re-check the committed outbox head against the current destination activation.
    pub fn dispatch_allowed(&self, id: u64, binding: Option<[u8; 32]>) -> Option<bool> {
        let (head, dispatch) = self.pending()?;
        (head == id).then(|| {
            if logging::is_dispatch(dispatch) {
                self.logging
                    .as_deref()
                    .is_some_and(|logging| logging.dispatch_allowed(dispatch, binding))
            } else {
                self.destinations.dispatch_allowed(dispatch, binding)
            }
        })
    }

    pub fn destination(&self, arn: &str) -> Option<destinations::Snapshot> {
        self.destinations.snapshot(arn)
    }

    pub fn destination_by_challenge(&self, digest: [u8; 32]) -> Option<String> {
        self.destinations.by_challenge(digest)
    }

    pub fn complete(&mut self, id: u64) -> bool {
        if self.queue.front().is_none_or(|(head, _)| *head != id) {
            return false;
        }
        let (_, item) = self.queue.pop_front().expect("checked head");
        self.pending_payload -= item.payload.len();
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restored_registry_cannot_be_read_or_mutated_under_another_account_or_region() {
        let mut store = Store::default();
        let mut request = Request {
            action: "CreateThing".into(),
            path: vec!["things".into(), "pump".into()],
            query: BTreeMap::new(),
            body: b"{}".to_vec(),
            region: "us-east-1".into(),
            account: "111111111111".into(),
            now: 10,
            nonce: [1; 16],
            mqtt: false,
        };
        let mut events = Vec::new();
        assert_eq!(store.apply(&request, &mut events).status, 200);
        let mut restored: Store =
            rmp_serde::from_slice(&rmp_serde::to_vec_named(&store).unwrap()).unwrap();
        request.account = "222222222222".into();
        for operation in ["DescribeThing", "DeleteThing"] {
            request.action = operation.into();
            assert_eq!(restored.apply(&request, &mut events).status, 403);
        }
        request.account = "111111111111".into();
        request.region = "eu-west-1".into();
        assert_eq!(restored.apply(&request, &mut events).status, 403);
        request.region = "us-east-1".into();
        request.action = "DescribeThing".into();
        let result = restored.apply(&request, &mut events);
        assert_eq!(result.status, 200);
        assert_eq!(
            serde_json::from_slice::<Value>(&result.body).unwrap()["thingArn"],
            "arn:aws:iot:us-east-1:111111111111:thing/pump"
        );
    }
}
