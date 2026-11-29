use std::{
    borrow::Cow,
    collections::BTreeMap,
    ops::Bound::{Excluded, Unbounded},
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{
    CLAIM_TTL, Claim, MAX_PAYLOAD, MAX_PENDING, Result, Role, Roles, Service, arn, conflict,
    denied, invalid, limited, missing,
    template::{self, Document, Kind, SelectedCertificate, Source},
    valid_name,
};
use crate::{
    Event, Request, Response,
    certificates::{self, Issued, RegistrationConfig, TransientKeyPair},
};

const MAX_TEMPLATES: usize = 512;
const MAX_VERSIONS: usize = 5;

pub fn action(method: &str, path: &[String]) -> Option<&'static str> {
    let first = path.first()?.as_str();
    let tail = path.get(2).map(String::as_str);
    match (method, first, path.len(), tail) {
        ("POST", "things", 1, _) => Some("RegisterThing"),
        ("POST", "provisioning-templates", 1, _) => Some("CreateProvisioningTemplate"),
        ("GET", "provisioning-templates", 1, _) => Some("ListProvisioningTemplates"),
        ("GET", "provisioning-templates", 2, _) => Some("DescribeProvisioningTemplate"),
        ("PATCH", "provisioning-templates", 2, _) => Some("UpdateProvisioningTemplate"),
        ("DELETE", "provisioning-templates", 2, _) => Some("DeleteProvisioningTemplate"),
        ("POST", "provisioning-templates", 3, Some("provisioning-claim")) => {
            Some("CreateProvisioningClaim")
        }
        ("POST", "provisioning-templates", 3, Some("versions")) => {
            Some("CreateProvisioningTemplateVersion")
        }
        ("GET", "provisioning-templates", 3, Some("versions")) => {
            Some("ListProvisioningTemplateVersions")
        }
        ("GET", "provisioning-templates", 4, Some("versions")) => {
            Some("DescribeProvisioningTemplateVersion")
        }
        ("DELETE", "provisioning-templates", 4, Some("versions")) => {
            Some("DeleteProvisioningTemplateVersion")
        }
        _ => None,
    }
}

pub fn resource(action: &str, path: &[String], region: &str, account: &str) -> Option<String> {
    match action {
        "DescribeProvisioningTemplate"
        | "UpdateProvisioningTemplate"
        | "DeleteProvisioningTemplate"
        | "CreateProvisioningClaim"
        | "CreateProvisioningTemplateVersion"
        | "ListProvisioningTemplateVersions"
        | "DescribeProvisioningTemplateVersion"
        | "DeleteProvisioningTemplateVersion" => Some(arn(
            region,
            account,
            "provisioningtemplate",
            path.get(1).map(String::as_str).unwrap_or_default(),
        )),
        _ => None,
    }
}

/// These REST operations require the opt-in local provisioning service before
/// a command can be constructed. TagResource keeps the existing SDK route.
pub fn handles(request: &Request) -> bool {
    request.action == "RegisterThing"
        || request
            .path
            .first()
            .is_some_and(|p| p == "provisioning-templates")
        || (matches!(
            request.action.as_str(),
            "TagResource" | "UntagResource" | "ListTagsForResource"
        ) && crate::policy::tag_arn(request).is_ok_and(|a| {
            a.starts_with(&arn(
                &request.region,
                &request.account,
                "provisioningtemplate",
                "",
            ))
        }))
}

/// The signed REST ingress requires iam:PassRole on this exact local ARN
/// when a caller sets a template's execution role. The configured role
/// allowlist is checked independently within the replicated operation.
pub fn passing_role(r: &Request) -> Result<Option<String>> {
    let role = match r.action.as_str() {
        "CreateProvisioningTemplate" => Some(body::<Create>(r)?.provisioning_role_arn),
        "UpdateProvisioningTemplate" => body::<Update>(r)?.provisioning_role_arn,
        _ => None,
    };
    if role
        .as_ref()
        .is_some_and(|role| !super::local_role(role, &r.account))
    {
        return Err(invalid("Expected a local provisioning role ARN"));
    }
    Ok(role)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Admin {
    pub request: Request,
    roles: Roles,
    #[serde(default)]
    jitp_role: Option<String>,
    issued: Option<Issued>,
}

impl Service {
    pub fn prepare_admin(&self, request: Request) -> Result<(Admin, Option<TransientKeyPair>)> {
        if !handles(&request) || request.body.len() > MAX_PAYLOAD || request.mqtt {
            return Err(invalid("Invalid fleet provisioning REST request"));
        }
        let (issued, key) = match request.action.as_str() {
            "CreateProvisioningClaim" => {
                queries(&request, &[])?;
                no_body(&request)?;
                let (issued, key) = certificates::prepare_issuance(
                    self.signing_ca()?,
                    None,
                    request.now,
                    Some(CLAIM_TTL),
                )?;
                (Some(issued), key)
            }
            "RegisterThing" => {
                let (plan, _) = register_plan(&request, &self.roles)?;
                match plan.certificate {
                    SelectedCertificate::Csr(csr) => {
                        let (issued, _) = certificates::prepare_issuance(
                            self.signing_ca()?,
                            Some(&csr),
                            request.now,
                            None,
                        )?;
                        (Some(issued), None)
                    }
                    SelectedCertificate::Id(id) if self.static_claim(&id) => return Err(denied()),
                    SelectedCertificate::Id(_) => (None, None),
                }
            }
            _ => (None, None),
        };
        Ok((
            Admin {
                request,
                roles: self.roles.clone(),
                jitp_role: None,
                issued,
            },
            key,
        ))
    }

    /// The signed endpoint has already required iam:PassRole on this exact
    /// ARN. Bind that decision to the command; apply resolves the name again.
    pub fn prepare_jitp_ca(&self, mut request: Request, role: String) -> Result<Admin> {
        if request.mqtt || request.body.len() > MAX_PAYLOAD {
            return Err(invalid("Invalid JITP CA request"));
        }
        let scope = self.roles.roles.get(&role).ok_or_else(denied)?;
        match certificates::registration_config(&request)? {
            Some(RegistrationConfig::Named { .. }) => {}
            Some(RegistrationConfig::Inline {
                role_arn,
                template_body,
            }) if role_arn == role => {
                Document::parse(&template_body, Some(Kind::Jitp))?.authorize(scope)?;
            }
            _ => return Err(invalid("Expected a CA registration configuration")),
        }
        certificates::prepare(&mut request, None)?;
        Ok(Admin {
            request,
            roles: self.roles.clone(),
            jitp_role: Some(role),
            issued: None,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(try_from = "StoredTemplate")]
pub(super) struct Template {
    description: Option<String>,
    pub(super) enabled: bool,
    pub(super) role: String,
    pub(super) kind: Kind,
    default_version: i32,
    next_version: i32,
    created: u64,
    modified: u64,
    tags: BTreeMap<String, String>,
    versions: BTreeMap<i32, Version>,
    #[serde(skip)]
    document: Document,
}

#[derive(Deserialize)]
struct StoredTemplate {
    description: Option<String>,
    enabled: bool,
    role: String,
    kind: Kind,
    default_version: i32,
    next_version: i32,
    created: u64,
    modified: u64,
    tags: BTreeMap<String, String>,
    versions: BTreeMap<i32, Version>,
}

impl TryFrom<StoredTemplate> for Template {
    type Error = &'static str;

    fn try_from(stored: StoredTemplate) -> std::result::Result<Self, Self::Error> {
        let version = stored
            .versions
            .get(&stored.default_version)
            .ok_or("Provisioning default template version is missing")?;
        let document = Document::parse(&version.body, Some(stored.kind))
            .map_err(|_| "Invalid stored provisioning template")?;
        Ok(Self {
            description: stored.description,
            enabled: stored.enabled,
            role: stored.role,
            kind: stored.kind,
            default_version: stored.default_version,
            next_version: stored.next_version,
            created: stored.created,
            modified: stored.modified,
            tags: stored.tags,
            versions: stored.versions,
            document,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Version {
    created: u64,
    body: String,
}

impl Template {
    pub(super) fn current(&self) -> &Document {
        &self.document
    }

    fn summary(&self, r: &Request, name: &str) -> Value {
        let mut info = json!({
            "templateArn": arn(&r.region, &r.account, "provisioningtemplate", name),
            "templateName": name, "creationDate": self.created, "lastModifiedDate": self.modified,
            "enabled": self.enabled, "type": self.kind,
        });
        if let Some(d) = &self.description {
            info["description"] = d.as_str().into();
        }
        info
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Create {
    template_name: String,
    template_body: String,
    provisioning_role_arn: String,
    description: Option<String>,
    #[serde(default)]
    enabled: bool,
    #[serde(rename = "type", default)]
    kind: Kind,
    #[serde(default)]
    tags: Vec<crate::policy::Tag>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Update {
    description: Option<String>,
    enabled: Option<bool>,
    provisioning_role_arn: Option<String>,
    default_version_id: Option<i32>,
    #[serde(default)]
    remove_pre_provisioning_hook: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Body {
    template_body: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Register {
    template_body: String,
    #[serde(default)]
    parameters: BTreeMap<String, String>,
}

fn register_plan<'a>(r: &Request, roles: &'a Roles) -> Result<(template::Plan, &'a Role)> {
    queries(r, &[])?;
    let role = roles
        .register_thing_role
        .as_ref()
        .and_then(|role| roles.roles.get(role))
        .ok_or_else(denied)?;
    let body: Register = body(r)?;
    let plan = Document::parse(&body.template_body, None)?.resolve(&body.parameters, None, role)?;
    Ok((plan, role))
}

/// Resolve the exact ARN checked by signed IAM ingress. No local or persisted
/// provisioning state is required for manual CA registration.
pub fn jitp_passing_role(store: Option<&crate::Store>, r: &Request) -> Result<Option<String>> {
    if store.is_some_and(|store| !store.accepts_namespace(&r.region, &r.account)) {
        return Err(denied());
    }
    certificates::registration_config(r)?
        .map(|config| {
            let role = match config {
                RegistrationConfig::Named { template_name } => store
                    .ok_or_else(|| invalid("Expected an enabled JITP template"))?
                    .provisioning
                    .jitp_template(&template_name)?
                    .role
                    .clone(),
                RegistrationConfig::Inline { role_arn, .. } => role_arn,
            };
            if !super::local_role(&role, &r.account) {
                return Err(invalid("Expected a local JITP role ARN"));
            }
            Ok(role)
        })
        .transpose()
}

impl crate::Store {
    pub fn fleet_admin(&mut self, admin: Admin, events: &mut Vec<Event>) -> Response {
        self.fleet_admin_inner(admin, events).unwrap_or_else(|e| e)
    }

    fn fleet_admin_inner(&mut self, admin: Admin, events: &mut Vec<Event>) -> Result<Response> {
        let Admin {
            request: r,
            roles,
            jitp_role,
            issued,
        } = admin;
        if !self.pin_namespace(&r.region, &r.account) || r.mqtt {
            return Err(denied());
        }
        if let Some(approved_role) = jitp_role {
            if !matches!(
                r.action.as_str(),
                "RegisterCACertificate" | "UpdateCACertificate"
            ) {
                return Err(invalid("Invalid JITP CA request"));
            }
            return self.certificates.apply_ca_with(&r, |config| {
                let (role, doc) = self.provisioning.jitp_document(config)?;
                if role != approved_role.as_str() {
                    return Err(conflict(
                        "The JITP template role changed; retry the request",
                    ));
                }
                doc.authorize(roles.roles.get(role).ok_or_else(denied)?)
            });
        }
        if !handles(&r) {
            return Err(denied());
        }
        if r.action == "RegisterThing" {
            let (plan, role) = register_plan(&r, &roles)?;
            plan.check_groups(role, &self.registry)?;
            let source = match (&plan.certificate, issued) {
                (SelectedCertificate::Id(id), None) => Source::Existing(id),
                (SelectedCertificate::Csr(_), Some(issued)) => Source::Issued(issued),
                _ => return Err(invalid("RegisterThing certificate was not prepared")),
            };
            return self.enroll(&r, &plan, source, &r.nonce, events);
        }
        let s = &mut self.provisioning;
        if matches!(
            r.action.as_str(),
            "TagResource" | "UntagResource" | "ListTagsForResource"
        ) {
            return s.tag(&r);
        }
        match r.action.as_str() {
            "CreateProvisioningTemplate" => {
                queries(&r, &[])?;
                let c: Create = body(&r)?;
                if !valid_name(&c.template_name, 36) {
                    return Err(invalid("Invalid template name"));
                }
                description(c.description.as_deref())?;
                let tags = crate::policy::validate_tags(c.tags)?;
                let role = roles
                    .roles
                    .get(&c.provisioning_role_arn)
                    .ok_or_else(denied)?;
                let document = Document::parse(&c.template_body, Some(c.kind))?;
                document.authorize(role)?;
                if s.templates.contains_key(&c.template_name) {
                    return Err(conflict("Template already exists"));
                }
                if s.templates.len() == MAX_TEMPLATES {
                    return Err(limited("Provisioning template capacity reached"));
                }
                let template_arn = arn(
                    &r.region,
                    &r.account,
                    "provisioningtemplate",
                    &c.template_name,
                );
                let name = c.template_name;
                s.templates.insert(
                    name.clone(),
                    Template {
                        description: c.description,
                        enabled: c.enabled,
                        role: c.provisioning_role_arn,
                        kind: c.kind,
                        default_version: 1,
                        next_version: 2,
                        created: r.now,
                        modified: r.now,
                        tags,
                        versions: BTreeMap::from([(
                            1,
                            Version {
                                created: r.now,
                                body: c.template_body,
                            },
                        )]),
                        document,
                    },
                );
                return Ok(Response::json(
                    200,
                    json!({"templateArn": template_arn, "templateName": name, "defaultVersionId": 1}),
                ));
            }
            "ListProvisioningTemplates" => {
                let (max, token) = page(&r)?;
                if token.is_some_and(|token| !valid_name(token, 36)) {
                    return Err(invalid("Invalid nextToken"));
                }
                let mut rows = s
                    .templates
                    .range::<str, _>((token.map_or(Unbounded, Excluded), Unbounded));
                let templates: Vec<_> = rows
                    .by_ref()
                    .take(max)
                    .map(|(n, t)| t.summary(&r, n))
                    .collect();
                let token = rows
                    .next()
                    .and_then(|_| templates.last())
                    .and_then(|v| v["templateName"].as_str())
                    .map(str::to_owned);
                return Ok(page_body("templates", templates, token.as_deref()));
            }
            _ => {}
        }
        let name = name(&r)?;
        let t = s.templates.get_mut(name).ok_or_else(missing)?;
        let template_arn = || arn(&r.region, &r.account, "provisioningtemplate", name);
        match r.action.as_str() {
            "CreateProvisioningClaim" => {
                queries(&r, &[])?;
                no_body(&r)?;
                if t.kind != Kind::FleetProvisioning || !t.enabled {
                    return Err(denied());
                }
                t.current()
                    .authorize(roles.roles.get(&t.role).ok_or_else(denied)?)?;
                if s.claims.len() >= MAX_PENDING {
                    return Err(limited("Temporary claim capacity reached"));
                }
                let issued =
                    issued.ok_or_else(|| invalid("Provisioning claim was not prepared"))?;
                let (id, expires) = issued.expiry(r.now)?;
                let expires = expires.min(r.now.saturating_add(CLAIM_TTL));
                if s.claims.contains_key(&id) || self.certificates.certificate_arn(&id).is_some() {
                    return Err(conflict("Provisioning claim certificate already exists"));
                }
                let cert_arn = arn(&r.region, &r.account, "cert", &id);
                s.insert_claim(
                    id.clone(),
                    Claim {
                        arn: cert_arn,
                        template: name.into(),
                        expires,
                    },
                );
                Ok(Response::json(
                    200,
                    json!({"certificateId": id, "certificatePem": issued.pem(), "expiration": expires}),
                ))
            }
            "DescribeProvisioningTemplate" => {
                queries(&r, &[])?;
                no_body(&r)?;
                let mut value = t.summary(&r, name);
                value["provisioningRoleArn"] = t.role.as_str().into();
                value["defaultVersionId"] = t.default_version.into();
                value["templateBody"] = t.versions[&t.default_version].body.as_str().into();
                Ok(Response::json(200, value))
            }
            "UpdateProvisioningTemplate" => {
                queries(&r, &[])?;
                let u: Update = body(&r)?;
                if u.remove_pre_provisioning_hook {
                    return Err(invalid("Pre-provisioning hooks are not supported"));
                }
                description(u.description.as_deref())?;
                let role_arn = u.provisioning_role_arn.as_deref().unwrap_or(&t.role);
                let role = roles.roles.get(role_arn).ok_or_else(denied)?;
                let version = u.default_version_id.unwrap_or(t.default_version);
                let document = if version == t.default_version {
                    None
                } else {
                    let body = &t.versions.get(&version).ok_or_else(missing)?.body;
                    Some(Document::parse(body, Some(t.kind))?)
                };
                document.as_ref().unwrap_or(&t.document).authorize(role)?;
                if let Some(d) = u.description {
                    t.description = Some(d);
                }
                if let Some(role) = u.provisioning_role_arn {
                    t.role = role;
                }
                if let Some(enabled) = u.enabled {
                    t.enabled = enabled;
                }
                t.default_version = version;
                if let Some(document) = document {
                    t.document = document;
                }
                t.modified = r.now.max(t.modified);
                Ok(Response::empty(200))
            }
            "DeleteProvisioningTemplate" => {
                queries(&r, &[])?;
                no_body(&r)?;
                s.templates.remove(name);
                // A replacement template with the same name must not inherit claims.
                s.remove_template_claims(name);
                Ok(Response::empty(200))
            }
            "CreateProvisioningTemplateVersion" => {
                queries(&r, &["setAsDefault"])?;
                let default = match r.query.get("setAsDefault").map(String::as_str) {
                    None | Some("false") => false,
                    Some("true") => true,
                    _ => return Err(invalid("Invalid setAsDefault")),
                };
                let v: Body = body(&r)?;
                let document = Document::parse(&v.template_body, Some(t.kind))?;
                document.authorize(roles.roles.get(&t.role).ok_or_else(denied)?)?;
                if t.versions.len() >= MAX_VERSIONS {
                    return Err(limited("A provisioning template can have five versions"));
                }
                let id = t.next_version;
                t.next_version = id
                    .checked_add(1)
                    .ok_or_else(|| limited("Template version IDs are exhausted"))?;
                t.versions.insert(
                    id,
                    Version {
                        created: r.now,
                        body: v.template_body,
                    },
                );
                if default {
                    t.default_version = id;
                    t.document = document;
                }
                t.modified = r.now.max(t.modified);
                Ok(Response::json(
                    200,
                    json!({"templateArn": template_arn(), "templateName": name, "versionId": id, "isDefaultVersion": default}),
                ))
            }
            "DescribeProvisioningTemplateVersion" => {
                queries(&r, &[])?;
                no_body(&r)?;
                let id = version_id(&r)?;
                let v = t.versions.get(&id).ok_or_else(missing)?;
                Ok(Response::json(
                    200,
                    json!({"versionId": id, "creationDate": v.created, "templateBody": v.body, "isDefaultVersion": id == t.default_version}),
                ))
            }
            "DeleteProvisioningTemplateVersion" => {
                queries(&r, &[])?;
                no_body(&r)?;
                let id = version_id(&r)?;
                if id == t.default_version {
                    return Err(conflict("The default template version cannot be deleted"));
                }
                t.versions.remove(&id).ok_or_else(missing)?;
                t.modified = r.now.max(t.modified);
                Ok(Response::empty(200))
            }
            "ListProvisioningTemplateVersions" => {
                let (max, token) = page(&r)?;
                let token = token.map(parse_version).transpose()?;
                let mut rows = t
                    .versions
                    .range((token.map_or(Unbounded, Excluded), Unbounded));
                let versions: Vec<_> = rows.by_ref().take(max).map(|(id, v)| json!({"versionId": id, "creationDate": v.created, "isDefaultVersion": *id == t.default_version})).collect();
                let token = rows
                    .next()
                    .and_then(|_| versions.last())
                    .map(|v| v["versionId"].to_string());
                Ok(page_body("versions", versions, token.as_deref()))
            }
            _ => Err(invalid("Unsupported fleet provisioning operation")),
        }
    }
}

impl super::Store {
    fn jitp_template(&self, name: &str) -> Result<&Template> {
        self.templates
            .get(name)
            .filter(|t| t.kind == Kind::Jitp && t.enabled)
            .ok_or_else(|| invalid("Expected an enabled JITP template"))
    }

    pub(super) fn jitp_document<'a>(
        &'a self,
        config: &'a RegistrationConfig,
    ) -> Result<(&'a str, Cow<'a, Document>)> {
        match config {
            RegistrationConfig::Named { template_name } => {
                let template = self.jitp_template(template_name)?;
                Ok((&template.role, Cow::Borrowed(template.current())))
            }
            RegistrationConfig::Inline {
                role_arn,
                template_body,
            } => Ok((
                role_arn,
                Cow::Owned(Document::parse(template_body, Some(Kind::Jitp))?),
            )),
        }
    }

    fn tag(&mut self, r: &Request) -> Result<Response> {
        let tag_arn = crate::policy::tag_arn(r)?;
        let prefix = arn(&r.region, &r.account, "provisioningtemplate", "");
        let name = tag_arn
            .strip_prefix(&prefix)
            .filter(|n| valid_name(n, 36))
            .ok_or_else(missing)?;
        let t = self.templates.get_mut(name).ok_or_else(missing)?;
        Ok(crate::policy::apply_tags(r, &tag_arn, &mut t.tags))
    }
}

fn page(r: &Request) -> Result<(usize, Option<&str>)> {
    no_body(r)?;
    queries(r, &["maxResults", "nextToken"])?;
    let max = match r
        .query
        .get("maxResults")
        .map(|value| value.parse::<usize>())
    {
        None => 100,
        Some(Ok(n @ 1..=250)) => n,
        _ => return Err(invalid("Invalid maxResults")),
    };
    Ok((max, r.query.get("nextToken").map(String::as_str)))
}

fn page_body(key: &str, rows: Vec<Value>, token: Option<&str>) -> Response {
    let mut value = json!({(key): rows});
    if let Some(token) = token {
        value["nextToken"] = token.into();
    }
    Response::json(200, value)
}

fn name(r: &Request) -> Result<&str> {
    r.path
        .get(1)
        .map(String::as_str)
        .filter(|s| valid_name(s, 36))
        .ok_or_else(|| invalid("Invalid template name"))
}

fn parse_version(version: &str) -> Result<i32> {
    version
        .parse::<i32>()
        .ok()
        .filter(|v| *v > 0)
        .ok_or_else(|| invalid("Invalid version ID"))
}

fn version_id(r: &Request) -> Result<i32> {
    parse_version(r.path.get(3).map(String::as_str).unwrap_or_default())
}

fn body<T: serde::de::DeserializeOwned>(r: &Request) -> Result<T> {
    serde_json::from_slice(&r.body)
        .map_err(|_| invalid("Malformed or unsupported provisioning request body"))
}

fn queries(r: &Request, allowed: &[&str]) -> Result<()> {
    if r.query.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err(invalid("Invalid provisioning query parameter"));
    }
    Ok(())
}

fn no_body(r: &Request) -> Result<()> {
    if !r.body.is_empty() {
        return Err(invalid(
            "This provisioning operation does not accept a body",
        ));
    }
    Ok(())
}

fn description(value: Option<&str>) -> Result<()> {
    if value.is_some_and(|value| value.len() > 500 || value.chars().any(char::is_control)) {
        return Err(invalid("Invalid provisioning template description"));
    }
    Ok(())
}
