//! Control-plane state for operator-bound local TLS domains.

use std::collections::BTreeMap;
use std::ops::Bound::{Excluded, Unbounded};

use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

use crate::{Request, Response, policy};

/// The supported AWS policy: TLS 1.3 and its three standard AEAD cipher suites.
pub const TLS_POLICY: &str = "IoTSecurityPolicy_TLS13_1_3_2022_10";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Protocol {
    SecureMqtt,
    MqttWss,
    Https,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Authentication {
    AwsX509,
    AwsSigv4,
}

/// Public, non-secret parameters that must match the concrete listener.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Binding {
    pub configuration_name: String,
    pub domain_name: String,
    pub server_certificate_arn: String,
    pub protocol: Protocol,
    pub authentication: Authentication,
    pub security_policy: String,
}

impl Binding {
    /// Validate against the local account and region, never an account from the client.
    pub fn validate(&self, region: &str, account: &str) -> Result<(), &'static str> {
        if !configuration_name(&self.configuration_name) || !domain_name(&self.domain_name) {
            return Err("Expected a domain configuration name and a concrete DNS hostname");
        }
        let prefix = format!("arn:aws:acm:{region}:{account}:certificate/");
        if !self
            .server_certificate_arn
            .strip_prefix(&prefix)
            .is_some_and(|id| {
                !id.is_empty()
                    && self.server_certificate_arn.len() <= 2048
                    && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err("Expected one local ACM server certificate ARN");
        }
        if self.security_policy != TLS_POLICY {
            return Err("Unsupported domain TLS security policy (TLS 1.3 only)");
        }
        if !matches!(
            (self.protocol, self.authentication),
            (Protocol::SecureMqtt, Authentication::AwsX509)
                | (
                    Protocol::MqttWss | Protocol::Https,
                    Authentication::AwsSigv4
                )
        ) {
            return Err("Domain authentication type is incompatible with its application protocol");
        }
        Ok(())
    }
}

fn configuration_name(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

fn domain_name(name: &str) -> bool {
    name.len() <= 253
        && name.contains('.')
        && name.parse::<std::net::IpAddr>().is_err()
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && name
            .rsplit('.')
            .next()
            .is_some_and(|label| label.bytes().any(|b| b.is_ascii_alphabetic()))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct Store {
    domains: BTreeMap<String, Domain>,
}

const MAX_DOMAINS: usize = 256;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Domain {
    binding: Binding,
    status: Status,
    changed_at: u64,
    tags: BTreeMap<String, String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum Status {
    Enabled,
    Disabled,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TlsConfig {
    security_policy: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Create {
    domain_name: String,
    server_certificate_arns: [String; 1],
    #[serde(default)]
    service_type: Service,
    tls_config: TlsConfig,
    authentication_type: Authentication,
    application_protocol: Protocol,
    #[serde(default)]
    tags: Vec<policy::Tag>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Update {
    #[serde(default, deserialize_with = "present")]
    domain_configuration_status: Option<Status>,
    #[serde(default, deserialize_with = "present")]
    tls_config: Option<TlsConfig>,
    #[serde(default, deserialize_with = "present")]
    authentication_type: Option<Authentication>,
    #[serde(default, deserialize_with = "present")]
    application_protocol: Option<Protocol>,
}

// Accept omission, but not JSON null as an implicit no-op for an explicit option.
fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum Service {
    #[default]
    Data,
}

pub(super) fn action(method: &str, path: &[String]) -> Option<&'static str> {
    match (method, path) {
        ("GET", [root]) if root == "domainConfigurations" => Some("ListDomainConfigurations"),
        (method, [root, _]) if root == "domainConfigurations" => match method {
            "POST" => Some("CreateDomainConfiguration"),
            "GET" => Some("DescribeDomainConfiguration"),
            "PUT" => Some("UpdateDomainConfiguration"),
            "DELETE" => Some("DeleteDomainConfiguration"),
            _ => None,
        },
        _ => None,
    }
}

/// Reject requests that could advertise an endpoint outside the operator's local
/// TLS catalog. The committed store also validates all data, and the live TLS gate
/// compares the *entire* applied binding rather than trusting a status/name alone.
pub fn validate_request(
    r: &Request,
    bindings: &[Binding],
    current: impl FnOnce(&str) -> Option<Binding>,
) -> Result<(), Response> {
    let candidate = match r.action.as_str() {
        "CreateDomainConfiguration" => create(r)?.binding,
        "UpdateDomainConfiguration" => {
            let name = name(r)?;
            let change = update(r)?;
            if change.only_disables() {
                return Ok(());
            }
            change.apply(current(name).ok_or_else(missing)?, r)?
        }
        _ => return Ok(()),
    };
    if bindings.contains(&candidate) {
        Ok(())
    } else {
        Err(invalid(
            "Domain configuration does not match an installed local TLS binding",
        ))
    }
}

impl Store {
    pub(super) fn enabled(&self, binding: &Binding) -> bool {
        self.domains
            .get(&binding.configuration_name)
            .is_some_and(|domain| domain.status == Status::Enabled && &domain.binding == binding)
    }

    pub(super) fn binding(&self, name: &str) -> Option<&Binding> {
        self.domains.get(name).map(|domain| &domain.binding)
    }

    pub(super) fn apply(&mut self, r: &Request) -> Response {
        self.dispatch(r).unwrap_or_else(|response| response)
    }

    pub(super) fn tags(&mut self, r: &Request, arn: &str) -> Response {
        let Some(name) = arn
            .split_once(":domainconfiguration/")
            .and_then(|(_, suffix)| suffix.split_once('/'))
            .map(|(name, _)| name)
            .filter(|name| {
                configuration_name(name) && resource(&r.region, &r.account, name) == arn
            })
        else {
            return invalid("Invalid local domain configuration ARN");
        };
        match self.domains.get_mut(name) {
            Some(domain) => policy::apply_tags(r, arn, &mut domain.tags),
            None => missing(),
        }
    }

    fn dispatch(&mut self, r: &Request) -> Result<Response, Response> {
        if r.action == "ListDomainConfigurations" {
            return self.list(r);
        }
        let name = name(r)?;
        let arn = arn(r, name);
        match r.action.as_str() {
            "CreateDomainConfiguration" => {
                let domain = create(r)?;
                if self.domains.contains_key(name)
                    || self.domains.values().any(|entry| {
                        entry
                            .binding
                            .domain_name
                            .eq_ignore_ascii_case(&domain.binding.domain_name)
                    })
                {
                    return Err(Response::error(
                        409,
                        "ResourceAlreadyExistsException",
                        "Domain or configuration name already exists",
                    ));
                }
                if self.domains.len() >= MAX_DOMAINS {
                    return Err(Response::error(
                        410,
                        "LimitExceededException",
                        "The domain configuration quota is exhausted",
                    ));
                }
                self.domains.insert(name.into(), domain);
                Ok(Response::json(200, identified(name, &arn)))
            }
            "DescribeDomainConfiguration" => {
                empty(r)?;
                let domain = self.domains.get(name).ok_or_else(missing)?;
                Ok(Response::json(
                    200,
                    json!({
                        "domainConfigurationName": name,
                        "domainConfigurationArn": arn,
                        "domainName": domain.binding.domain_name,
                        "serverCertificates": [{"serverCertificateArn": domain.binding.server_certificate_arn}],
                        "domainConfigurationStatus": domain.status,
                        "serviceType": "DATA",
                        "domainType": "CUSTOMER_MANAGED",
                        "lastStatusChangeDate": domain.changed_at,
                        "tlsConfig": {"securityPolicy": domain.binding.security_policy},
                        "authenticationType": domain.binding.authentication,
                        "applicationProtocol": domain.binding.protocol,
                    }),
                ))
            }
            "UpdateDomainConfiguration" => {
                let change = update(r)?;
                let domain = self.domains.get_mut(name).ok_or_else(missing)?;
                domain.binding = change.apply(domain.binding.clone(), r)?;
                if let Some(status) = change.domain_configuration_status
                    && status != domain.status
                {
                    domain.status = status;
                    domain.changed_at = r.now;
                }
                Ok(Response::json(200, identified(name, &arn)))
            }
            "DeleteDomainConfiguration" => {
                empty(r)?;
                if self.domains.get(name).ok_or_else(missing)?.status != Status::Disabled {
                    return Err(invalid(
                        "Disable the domain configuration before deleting it",
                    ));
                }
                self.domains.remove(name);
                Ok(Response::empty(200))
            }
            _ => Err(invalid("Unsupported domain configuration action")),
        }
    }

    fn list(&self, r: &Request) -> Result<Response, Response> {
        if !r.body.is_empty()
            || r.query
                .keys()
                .any(|key| !matches!(key.as_str(), "marker" | "pageSize" | "serviceType"))
        {
            return Err(invalid(
                "Unexpected body or query for domain configuration listing",
            ));
        }
        let page_size = r
            .query
            .get("pageSize")
            .map_or(Some(25), |value| {
                if value.bytes().all(|b| b.is_ascii_digit()) {
                    value.parse::<usize>().ok()
                } else {
                    None
                }
            })
            .filter(|size| (1..=250).contains(size))
            .ok_or_else(|| invalid("Invalid pageSize"))?;
        let marker = r
            .query
            .get("marker")
            .map(|marker| {
                if marker.len() > 1024 {
                    return Err(invalid("Invalid domain configuration marker"));
                }
                STANDARD
                    .decode(marker)
                    .ok()
                    .and_then(|bytes| String::from_utf8(bytes).ok())
                    .filter(|name| configuration_name(name))
                    .ok_or_else(|| invalid("Invalid domain configuration marker"))
            })
            .transpose()?;
        if let Some(service) = r.query.get("serviceType") {
            match service.as_str() {
                "DATA" => (),
                "CREDENTIAL_PROVIDER" | "JOBS" => {
                    return Ok(Response::json(200, json!({"domainConfigurations": []})));
                }
                _ => return Err(invalid("Invalid serviceType")),
            }
        }
        let start = marker.as_deref().map_or(Unbounded, Excluded);
        let mut keys = self
            .domains
            .range::<str, _>((start, Unbounded))
            .map(|(name, _)| name);
        let mut last = None;
        let domain_configurations: Vec<_> = keys
            .by_ref()
            .take(page_size)
            .map(|name| {
                last = Some(name);
                json!({
                    "domainConfigurationName": name,
                    "domainConfigurationArn": arn(r, name),
                    "serviceType": "DATA"
                })
            })
            .collect();
        let mut body = json!({"domainConfigurations": domain_configurations});
        if keys.next().is_some()
            && let Some(last) = last
        {
            body["nextMarker"] = json!(STANDARD.encode(last));
        }
        Ok(Response::json(200, body))
    }
}

fn create(r: &Request) -> Result<Domain, Response> {
    let input: Create = body(r)?;
    let [server_certificate_arn] = input.server_certificate_arns;
    let Service::Data = input.service_type;
    let binding = Binding {
        configuration_name: name(r)?.into(),
        domain_name: input.domain_name.to_ascii_lowercase(),
        server_certificate_arn,
        protocol: input.application_protocol,
        authentication: input.authentication_type,
        security_policy: input.tls_config.security_policy,
    };
    binding.validate(&r.region, &r.account).map_err(invalid)?;
    Ok(Domain {
        binding,
        status: Status::Enabled,
        changed_at: r.now,
        tags: policy::validate_tags(input.tags)?,
    })
}

fn update(r: &Request) -> Result<Update, Response> {
    let change: Update = body(r)?;
    if change.domain_configuration_status.is_none() && change.options_unchanged() {
        return Err(invalid("No domain configuration changes requested"));
    }
    Ok(change)
}

impl Update {
    fn options_unchanged(&self) -> bool {
        self.tls_config.is_none()
            && self.authentication_type.is_none()
            && self.application_protocol.is_none()
    }

    fn only_disables(&self) -> bool {
        self.domain_configuration_status == Some(Status::Disabled) && self.options_unchanged()
    }

    fn apply(&self, mut binding: Binding, r: &Request) -> Result<Binding, Response> {
        if let Some(protocol) = self.application_protocol {
            binding.protocol = protocol;
        }
        if let Some(auth) = self.authentication_type {
            binding.authentication = auth;
        }
        if let Some(tls) = &self.tls_config {
            binding.security_policy.clone_from(&tls.security_policy);
        }
        binding.validate(&r.region, &r.account).map_err(invalid)?;
        Ok(binding)
    }
}

fn name(r: &Request) -> Result<&str, Response> {
    r.path
        .get(1)
        .map(String::as_str)
        .filter(|name| configuration_name(name))
        .ok_or_else(|| invalid("Invalid domain configuration name"))
}

fn empty(r: &Request) -> Result<(), Response> {
    if r.body.is_empty() && r.query.is_empty() {
        Ok(())
    } else {
        Err(invalid(
            "Unexpected body or query for domain configuration operation",
        ))
    }
}

fn body<T: DeserializeOwned>(r: &Request) -> Result<T, Response> {
    if !r.query.is_empty() {
        return Err(invalid(
            "Unexpected query for domain configuration operation",
        ));
    }
    serde_json::from_slice(&r.body)
        .map_err(|_| invalid("Invalid or unsupported domain configuration option"))
}

fn arn(r: &Request, name: &str) -> String {
    resource(&r.region, &r.account, name)
}

pub(super) fn resource(region: &str, account: &str, name: &str) -> String {
    // Keep the SDK ARN shape and a stable local ID for predeclared least-privilege grants.
    let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
    for part in [region, account, name] {
        digest.update(part.as_bytes());
        digest.update(b"\0");
    }
    let hash = digest.finish();
    let mut id = [0; 16];
    hex::encode_to_slice(&hash.as_ref()[..8], &mut id).expect("fixed domain id buffer");
    let id = std::str::from_utf8(&id).expect("ASCII hex domain id");
    format!("arn:aws:iot:{region}:{account}:domainconfiguration/{name}/{id}")
}

fn identified(name: &str, arn: &str) -> Value {
    json!({"domainConfigurationName": name, "domainConfigurationArn": arn})
}

fn invalid(message: &str) -> Response {
    Response::error(400, "InvalidRequestException", message)
}

fn missing() -> Response {
    Response::error(
        404,
        "ResourceNotFoundException",
        "Domain configuration not found",
    )
}

#[cfg(test)]
mod tests;
