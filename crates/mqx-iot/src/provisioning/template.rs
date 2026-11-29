use std::collections::{BTreeMap, BTreeSet};

use openssl::{nid::Nid, x509::X509Ref};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{
    Result, Role, arn, conflict, denied, internal, invalid, missing, valid_id, valid_name,
};
use crate::{
    Event, Request, Response,
    certificates::{Issued, jitr::Verified},
};

const CERTIFICATE_ID: &str = "AWS::IoT::Certificate::Id";
const MAX_DOCUMENT: usize = 10240;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(super) enum Kind {
    #[default]
    FleetProvisioning,
    Jitp,
}

fn subject_field(name: &str) -> Option<Nid> {
    Some(match name.strip_prefix("AWS::IoT::Certificate::")? {
        "Country" => Nid::COUNTRYNAME,
        "Organization" => Nid::ORGANIZATIONNAME,
        "OrganizationalUnit" => Nid::ORGANIZATIONALUNITNAME,
        "DistinguishedNameQualifier" => Nid::DNQUALIFIER,
        "StateName" => Nid::STATEORPROVINCENAME,
        "CommonName" => Nid::COMMONNAME,
        "SerialNumber" => Nid::SERIALNUMBER,
        _ => return None,
    })
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(super) struct Document {
    #[serde(default)]
    parameters: BTreeMap<String, Parameter>,
    resources: BTreeMap<String, Resource>,
    #[serde(default)]
    device_configuration: BTreeMap<String, Text>,
    #[serde(default)]
    mappings: BTreeMap<String, BTreeMap<String, BTreeMap<String, String>>>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Parameter {
    #[serde(rename = "Type")]
    kind: ParameterType,
    default: Option<String>,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
enum ParameterType {
    String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "Type", content = "Properties", deny_unknown_fields)]
enum Resource {
    #[serde(rename = "AWS::IoT::Thing")]
    Thing(Thing),
    #[serde(rename = "AWS::IoT::Certificate")]
    Certificate(Certificate),
    #[serde(rename = "AWS::IoT::Policy")]
    Policy(Policy),
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Thing {
    thing_name: Text,
    #[serde(default)]
    attribute_payload: BTreeMap<String, Text>,
    thing_type_name: Option<String>,
    #[serde(default)]
    thing_groups: BTreeSet<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Policy {
    policy_name: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Certificate {
    certificate_id: Option<Text>,
    certificate_signing_request: Option<Text>,
    #[serde(default = "active")]
    status: String,
    #[serde(default)]
    thing_principal_type: PrincipalType,
}

fn active() -> String {
    "ACTIVE".into()
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum PrincipalType {
    #[default]
    NonExclusiveThing,
    ExclusiveThing,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
enum Text {
    Literal(String),
    Expression(Expression),
}

#[derive(Debug, Clone, Deserialize, Serialize)]
enum Expression {
    Ref(String),
    #[serde(rename = "Fn::Join")]
    Join((String, Vec<Text>)),
    #[serde(rename = "Fn::FindInMap")]
    FindInMap((String, Box<Text>, Box<Text>)),
}

pub(super) struct Plan {
    pub(super) name: String,
    pub(super) configuration: BTreeMap<String, String>,
    kind: Option<String>,
    attributes: BTreeMap<String, String>,
    groups: BTreeSet<String>,
    policy: BTreeSet<String>,
    resources: BTreeMap<String, (&'static str, Option<String>)>,
    active: bool,
    exclusive: bool,
    pub(super) certificate: SelectedCertificate,
}

pub(super) enum SelectedCertificate {
    Id(String),
    Csr(String),
}

pub(super) enum Source<'a> {
    Pending(&'a str),
    Existing(&'a str),
    Issued(Issued),
    Jitp(Verified),
}

pub(super) fn check_parameters(values: &BTreeMap<String, String>) -> Result<()> {
    if values.len() > 48
        || values.iter().any(|(key, val)| {
            !valid_name(key, 64) && key != CERTIFICATE_ID && subject_field(key).is_none()
                || val.len() > 16 * 1024
                || val.contains('\0')
        })
    {
        return Err(invalid("Invalid provisioning parameters"));
    }
    Ok(())
}

impl Document {
    pub(super) fn parse(body: &str, kind: Option<Kind>) -> Result<Self> {
        if body.len() > MAX_DOCUMENT {
            return Err(invalid("Provisioning template exceeds 10240 bytes"));
        }
        let doc: Self = serde_json::from_str(body)
            .map_err(|_| invalid("Malformed or unsupported provisioning template"))?;
        if doc.parameters.len() > 48
            || doc.resources.len() > 12
            || doc.device_configuration.len() > 32
            || !doc.resources.keys().all(|s| valid_name(s, 64))
            || !doc.parameters.iter().all(|(name, param)| match kind {
                Some(Kind::Jitp) => {
                    (name == CERTIFICATE_ID || subject_field(name).is_some())
                        && param.default.is_none()
                }
                Some(Kind::FleetProvisioning) if name == CERTIFICATE_ID => param.default.is_none(),
                _ => valid_name(name, 64),
            })
            || kind == Some(Kind::Jitp) && !doc.device_configuration.is_empty()
            || doc.device_configuration.keys().any(|k| !valid_name(k, 64))
        {
            return Err(invalid(
                "Provisioning template has invalid resource or parameter names or limits",
            ));
        }
        let (thing, certificate) = doc.resources()?;
        if thing.thing_groups.len() > 10 || thing.attribute_payload.len() > 50 {
            return Err(invalid(
                "Provisioning template exceeds thing group or attribute limits",
            ));
        }
        match (
            &certificate.certificate_id,
            &certificate.certificate_signing_request,
            kind,
        ) {
            (Some(Text::Expression(Expression::Ref(r))), None, Some(kind))
                if r == CERTIFICATE_ID
                    && (kind != Kind::Jitp || doc.parameters.contains_key(CERTIFICATE_ID)) => {}
            (Some(_), None, None) | (None, Some(_), None) => {}
            _ => {
                return Err(invalid(
                    "Device enrollment templates require a certificate ID reference; RegisterThing requires one CertificateId or CertificateSigningRequest",
                ));
            }
        }
        if !(certificate.status.eq_ignore_ascii_case("ACTIVE")
            || kind != Some(Kind::Jitp) && certificate.status.eq_ignore_ascii_case("INACTIVE"))
        {
            if kind == Some(Kind::Jitp) {
                return Err(invalid("JITP requires an ACTIVE certificate"));
            }
            return Err(invalid("Certificate status must be ACTIVE or INACTIVE"));
        }
        doc.visit_text(thing, certificate, |text| doc.check_text(text, 0))?;
        Ok(doc)
    }

    pub(super) fn jitp_parameters(&self, leaf: &X509Ref) -> Result<BTreeMap<String, String>> {
        let subject = leaf.subject_name();
        let mut values = BTreeMap::new();
        for name in self
            .parameters
            .keys()
            .filter(|name| *name != CERTIFICATE_ID)
        {
            let field = subject_field(name).ok_or_else(internal)?;
            let mut entries = subject.entries_by_nid(field);
            let value = entries
                .next()
                .and_then(|entry| entry.data().to_string().ok())
                .filter(|value| !value.is_empty() && !value.chars().any(char::is_control))
                .ok_or_else(|| invalid("Missing or invalid JITP certificate subject field"))?;
            if entries.next().is_some() {
                return Err(invalid("Ambiguous JITP certificate subject field"));
            }
            values.insert(name.clone(), value);
        }
        Ok(values)
    }

    fn resources(&self) -> Result<(&Thing, &Certificate)> {
        let mut thing = None;
        let mut cert = None;
        for resource in self.resources.values() {
            match resource {
                Resource::Thing(value) if thing.is_none() => thing = Some(value),
                Resource::Certificate(value) if cert.is_none() => cert = Some(value),
                Resource::Policy(_) => (),
                _ => {
                    return Err(invalid(
                        "Only one thing and one certificate are supported per provisioning template",
                    ));
                }
            }
        }
        thing
            .zip(cert)
            .ok_or_else(|| invalid("Template must declare a thing and a certificate"))
    }

    fn visit_text(
        &self,
        thing: &Thing,
        cert: &Certificate,
        mut check: impl FnMut(&Text) -> Result<()>,
    ) -> Result<()> {
        check(&thing.thing_name)?;
        for text in thing
            .attribute_payload
            .values()
            .chain(self.device_configuration.values())
            .chain(cert.certificate_id.iter())
            .chain(cert.certificate_signing_request.iter())
        {
            check(text)?;
        }
        Ok(())
    }

    fn check_text(&self, expr: &Text, depth: u8) -> Result<()> {
        if depth > 12 {
            return Err(invalid(
                "Provisioning template expression nesting is too deep",
            ));
        }
        match expr {
            Text::Literal(_) => Ok(()),
            Text::Expression(Expression::Ref(r))
                if r == CERTIFICATE_ID || self.parameters.contains_key(r) =>
            {
                Ok(())
            }
            Text::Expression(Expression::Ref(_)) => Err(invalid(
                "Provisioning template references an unknown parameter",
            )),
            Text::Expression(Expression::Join((delimiter, parts)))
                if delimiter.len() <= 16 && parts.len() <= 32 =>
            {
                for part in parts {
                    self.check_text(part, depth + 1)?;
                }
                Ok(())
            }
            Text::Expression(Expression::FindInMap((map, key, field)))
                if self.mappings.contains_key(map) =>
            {
                self.check_text(key, depth + 1)?;
                self.check_text(field, depth + 1)
            }
            _ => Err(invalid("Unsupported provisioning template expression")),
        }
    }

    fn evaluate(
        &self,
        text: &Text,
        parameters: &BTreeMap<String, String>,
        certificate: Option<&str>,
        limit: usize,
    ) -> Result<String> {
        let mut output = String::new();
        self.render(text, parameters, certificate, limit, &mut output)?;
        Ok(output)
    }

    fn render(
        &self,
        text: &Text,
        values: &BTreeMap<String, String>,
        certificate: Option<&str>,
        limit: usize,
        out: &mut String,
    ) -> Result<()> {
        let value = match text {
            Text::Literal(s) => s.as_str(),
            Text::Expression(Expression::Ref(r)) if r == CERTIFICATE_ID => certificate
                .ok_or_else(|| invalid("Reserved MQTT certificate ID cannot be set by a caller"))?,
            Text::Expression(Expression::Ref(r)) => values
                .get(r)
                .or_else(|| self.parameters.get(r).and_then(|p| p.default.as_ref()))
                .map(String::as_str)
                .ok_or_else(|| invalid("Required provisioning parameter was not provided"))?,
            Text::Expression(Expression::FindInMap((name, key, field))) => {
                let key = self.evaluate(key, values, certificate, 256)?;
                let field = self.evaluate(field, values, certificate, 256)?;
                self.mappings
                    .get(name)
                    .and_then(|m| m.get(&key))
                    .and_then(|m| m.get(&field))
                    .map(String::as_str)
                    .ok_or_else(|| invalid("Provisioning mapping did not resolve"))?
            }
            Text::Expression(Expression::Join((delimiter, parts))) => {
                for (index, part) in parts.iter().enumerate() {
                    if index != 0 {
                        append(out, delimiter, limit)?;
                    }
                    self.render(part, values, certificate, limit, out)?;
                }
                return Ok(());
            }
        };
        append(out, value, limit)
    }

    pub(super) fn authorize(&self, role: &Role) -> Result<()> {
        let (thing, _) = self.resources()?;
        if !thing.thing_groups.is_subset(&role.thing_groups)
            || thing
                .thing_type_name
                .as_ref()
                .is_some_and(|t| !role.thing_types.contains(t))
            || self.resources.values().any(
                |r| matches!(r, Resource::Policy(p) if !role.policies.contains(&p.policy_name)),
            )
            || matches!(&thing.thing_name, Text::Literal(name) if !crate::registry::valid_name(name) || !name.starts_with(&role.thing_name_prefix))
        {
            return Err(denied());
        }
        Ok(())
    }

    pub(super) fn resolve(
        &self,
        values: &BTreeMap<String, String>,
        certificate: Option<&str>,
        role: &Role,
    ) -> Result<Plan> {
        self.authorize(role)?;
        check_parameters(values)?;
        if values
            .keys()
            .any(|key| key != CERTIFICATE_ID && !self.parameters.contains_key(key))
            || values
                .get(CERTIFICATE_ID)
                .is_some_and(|id| Some(id.as_str()) != certificate)
        {
            return Err(invalid("Unknown or reserved provisioning parameter"));
        }
        let (thing, cert) = self.resources()?;
        let eval = |text, limit| self.evaluate(text, values, certificate, limit);
        let name = eval(&thing.thing_name, 128)?;
        if !crate::registry::valid_name(&name)
            || !name.starts_with(&role.thing_name_prefix)
            || name.starts_with(super::CLIENT_PREFIX)
        {
            return Err(denied());
        }
        let attributes = thing
            .attribute_payload
            .iter()
            .map(|(key, t)| Ok((key.clone(), eval(t, 800)?)))
            .collect::<Result<_>>()?;
        let configuration: BTreeMap<_, _> = self
            .device_configuration
            .iter()
            .map(|(key, t)| Ok((key.clone(), eval(t, 512)?)))
            .collect::<Result<_>>()?;
        if configuration
            .values()
            .any(|value| value.chars().any(char::is_control))
        {
            return Err(invalid(
                "DeviceConfiguration values cannot contain control characters",
            ));
        }
        let certificate = if let Some(id) = &cert.certificate_id {
            let id = eval(id, 64)?;
            if !valid_id(&id) {
                return Err(invalid("Invalid certificate ID"));
            }
            SelectedCertificate::Id(id)
        } else {
            SelectedCertificate::Csr(eval(
                cert.certificate_signing_request
                    .as_ref()
                    .ok_or_else(internal)?,
                16 * 1024,
            )?)
        };
        let mut policies = BTreeSet::new();
        let mut resources = BTreeMap::new();
        for (key, r) in &self.resources {
            let value = match r {
                Resource::Thing(_) => ("thing", Some(name.clone())),
                Resource::Certificate(_) => ("cert", None),
                Resource::Policy(p) => {
                    policies.insert(p.policy_name.clone());
                    ("policy", Some(p.policy_name.clone()))
                }
            };
            resources.insert(key.clone(), value);
        }
        Ok(Plan {
            name,
            attributes,
            configuration,
            kind: thing.thing_type_name.clone(),
            groups: thing.thing_groups.clone(),
            policy: policies,
            resources,
            active: cert.status.eq_ignore_ascii_case("ACTIVE"),
            exclusive: matches!(cert.thing_principal_type, PrincipalType::ExclusiveThing),
            certificate,
        })
    }
}

fn append(out: &mut String, text: &str, limit: usize) -> Result<()> {
    if out.len().saturating_add(text.len()) > limit || text.contains('\0') {
        return Err(invalid(
            "Provisioning template output exceeds its field limits",
        ));
    }
    out.push_str(text);
    Ok(())
}

impl Plan {
    pub(super) fn check_groups(
        &self,
        role: &Role,
        registry: &crate::registry::Store,
    ) -> Result<()> {
        self.check_group_scope(role, registry, |_| true)
    }

    pub(super) fn check_group_scope(
        &self,
        role: &Role,
        registry: &crate::registry::Store,
        mut allows: impl FnMut(&str) -> bool,
    ) -> Result<()> {
        for group in &self.groups {
            let parents = registry.group_ancestors(group).ok_or_else(missing)?;
            if std::iter::once(group.as_str())
                .chain(parents)
                .any(|name| !role.thing_groups.contains(name) || !allows(name))
            {
                return Err(denied());
            }
        }
        Ok(())
    }
}

impl crate::Store {
    pub(super) fn enroll(
        &mut self,
        context: &Request,
        plan: &Plan,
        source: Source<'_>,
        identity: &[u8; 16],
        events: &mut Vec<Event>,
    ) -> Result<Response> {
        if self.registry.has_thing(&plan.name) {
            return Err(conflict("Provisioning cannot take over an existing thing"));
        }
        let policy_arns: Vec<_> = plan
            .policy
            .iter()
            .map(|p| arn(&context.region, &context.account, "policy", p))
            .collect();
        if policy_arns.iter().any(|p| !self.policy.has_policy(p)) {
            return Err(missing());
        }
        let cert_id = match &source {
            Source::Pending(id) | Source::Existing(id) => (*id).to_owned(),
            Source::Issued(issued) => issued.id()?,
            Source::Jitp(verified) => verified.id().to_owned(),
        };
        let principal = arn(&context.region, &context.account, "cert", &cert_id);
        if self.policy.has_attachments(&principal)
            || self.attachments.attached(&principal)
            || self.provisioning.claims.contains_key(&cert_id)
        {
            return Err(denied());
        }
        let certificate = match &source {
            Source::Pending(id) => {
                self.certificates.validate_enrollment(context, id, true)?;
                None
            }
            Source::Existing(id) => Some(
                self.certificates
                    .validate_enrollment(context, id, false)?
                    .to_owned(),
            ),
            Source::Issued(public) => Some(public.pem().to_owned()),
            Source::Jitp(_) => None,
        };
        let mut request = Request {
            action: "CreateThing".into(), path: vec!["things".into(), plan.name.clone()],
            query: BTreeMap::new(), body: serde_json::to_vec(&json!({"thingTypeName": plan.kind, "attributePayload": {"attributes": plan.attributes}})).expect("serializable thing"),
            region: context.region.clone(), account: context.account.clone(), now: context.now,
            nonce: *identity, mqtt: false,
        };
        let mut staged = Vec::new();
        let response = self
            .registry
            .apply(&request, &self.event_configurations, &mut staged);
        if response.status != 200 {
            return Err(response);
        }
        let finish = (|| {
            if !plan.groups.is_empty() {
                request.action = "UpdateThingGroupsForThing".into();
                request.body = serde_json::to_vec(
                    &json!({"thingName": plan.name, "thingGroupsToAdd": plan.groups}),
                )
                .expect("serializable group membership");
                let result = self
                    .registry
                    .apply(&request, &self.event_configurations, &mut staged);
                if result.status != 200 {
                    return Err(result);
                }
            }
            match source {
                Source::Pending(id) | Source::Existing(id) => {
                    self.certificates
                        .finish_enrollment(context, id, plan.active)
                }
                Source::Issued(issued) => {
                    self.certificates
                        .insert_enrolled(context, issued, plan.active)?;
                }
                Source::Jitp(verified) => self.certificates.insert_jitp(context, verified)?,
            }
            Ok(())
        })();
        if let Err(error) = finish {
            // Nothing except this brand-new thing and its own groups was changed.
            self.registry.rollback_created_thing(&plan.name);
            return Err(error);
        }
        self.attachments
            .insert_provisioned(&plan.name, &principal, plan.exclusive);
        self.policy.attach_provisioned(principal, policy_arns);
        events.extend(staged);
        if context.mqtt {
            return Ok(Response::empty(200));
        }
        let arns = plan
            .resources
            .iter()
            .map(|(key, (kind, name))| {
                (
                    key,
                    arn(
                        &context.region,
                        &context.account,
                        kind,
                        name.as_deref().unwrap_or(&cert_id),
                    ),
                )
            })
            .collect::<BTreeMap<_, _>>();
        Ok(Response::json(
            200,
            json!({"certificatePem": certificate, "resourceArns": arns}),
        ))
    }
}
