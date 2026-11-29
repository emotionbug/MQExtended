use openssl::x509::{X509, X509Ref};

use crate::policy::{Tag, apply_tags, validate_tags};

use super::{
    BTreeMap, BTreeSet, Deserialize, Request, Response, Serialize, Status, Store, Validity,
    boolean,
    crypto::{Leaf, RegisteredCa, read_ca, read_device, read_proof, verify_registered_child},
    invalid, invalid_certificate, json, json_body, json_response, list_params, no_body, not_found,
    request_id, state_error, unavailable, valid_id, validate_queries,
};

// AWS IoT limits authorities with the same subject within an account.
const MAX_SAME_SUBJECT: usize = 10;
const MAX_AUTHORITIES: usize = 1_024;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(super) enum Mode {
    #[default]
    Default,
    SniOnly,
}

impl Mode {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Default => "DEFAULT",
            Self::SniOnly => "SNI_ONLY",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum CaStatus {
    Active,
    Inactive,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Authority {
    arn: String,
    region: String,
    account: String,
    pem: String,
    subject_hash: u32,
    mode: Mode,
    status: CaStatus,
    created: u64,
    updated: u64,
    version: u64,
    validity: Validity,
    tags: BTreeMap<String, String>,
    auto_registration: bool,
    registration_config: Option<RegistrationConfig>,
}

impl Authority {
    fn in_scope(&self, r: &Request) -> bool {
        self.region == r.region && self.account == r.account
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct Authorities {
    rows: BTreeMap<String, Authority>,
    created: BTreeSet<(u64, String)>,
    // Subject hashes only narrow candidates. Name comparisons, pinned chain
    // validation and exact DER fingerprints are the authority for a match.
    by_subject: BTreeMap<u32, BTreeSet<String>>,
    registration_codes: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged, rename_all_fields = "camelCase", deny_unknown_fields)]
pub(crate) enum RegistrationConfig {
    Named {
        template_name: String,
    },
    Inline {
        role_arn: String,
        template_body: String,
    },
}

// Keep field names in compact MessagePack snapshots as well as on the wire:
// an untagged object cannot be recovered from a positional sequence.
impl Serialize for RegistrationConfig {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        match self {
            Self::Named { template_name } => {
                let mut map = serializer.serialize_map(Some(1))?;
                map.serialize_entry("templateName", template_name)?;
                map.end()
            }
            Self::Inline {
                role_arn,
                template_body,
            } => {
                let mut map = serializer.serialize_map(Some(2))?;
                map.serialize_entry("roleArn", role_arn)?;
                map.serialize_entry("templateBody", template_body)?;
                map.end()
            }
        }
    }
}

pub(crate) fn registration_config(r: &Request) -> Result<Option<RegistrationConfig>, Response> {
    match r.action.as_str() {
        "RegisterCACertificate" => Ok(register_params(r)?.2.registration_config),
        "UpdateCACertificate" => Ok(update_params(r)?.2.registration_config),
        _ => Ok(None),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RegisterCaBody {
    ca_certificate: String,
    verification_certificate: Option<String>,
    #[serde(default)]
    certificate_mode: Mode,
    registration_config: Option<RegistrationConfig>,
    #[serde(default)]
    tags: Vec<Tag>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RegisterDeviceBody {
    certificate_pem: String,
    ca_certificate_pem: Option<String>,
    status: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct UpdateBody {
    registration_config: Option<RegistrationConfig>,
    #[serde(default)]
    remove_auto_registration: bool,
}

pub(super) fn action(
    method: &str,
    collection: &str,
    len: usize,
    target: Option<&str>,
) -> Option<&'static str> {
    match (method, collection, len, target) {
        ("GET", "registrationcode", 1, _) => Some("GetRegistrationCode"),
        ("DELETE", "registrationcode", 1, _) => Some("DeleteRegistrationCode"),
        ("POST", "cacertificate", 1, _) => Some("RegisterCACertificate"),
        ("GET", "cacertificate", 2, _) => Some("DescribeCACertificate"),
        ("PUT", "cacertificate", 2, _) => Some("UpdateCACertificate"),
        ("DELETE", "cacertificate", 2, _) => Some("DeleteCACertificate"),
        ("GET", "cacertificates", 1, _) => Some("ListCACertificates"),
        ("GET", "certificates-by-ca", 2, _) => Some("ListCertificatesByCA"),
        ("POST", "certificate", 2, Some("register")) => Some("RegisterCertificate"),
        _ => None,
    }
}

pub(super) fn prepare(r: &mut Request) -> Result<(), Response> {
    match r.action.as_str() {
        "GetRegistrationCode" => {
            no_body(r)?;
            validate_queries(r, &[])?;
            let mut challenge = [0; 32];
            openssl::rand::rand_bytes(&mut challenge)
                .map_err(|_| unavailable("could not generate a certificate registration code"))?;
            r.body = hex::encode(challenge).into_bytes();
        }
        "DeleteRegistrationCode" => {
            no_body(r)?;
            validate_queries(r, &[])?;
        }
        "RegisterCACertificate" => {
            let (_, _, body) = register_params(r)?;
            let authority = validate_ca(&body.ca_certificate, r.now)?;
            if let Some(pem) = body.verification_certificate.as_deref() {
                proof(pem, &authority, r.now)?;
            }
            validate_tags(body.tags)?;
        }
        "RegisterCertificate" => {
            let (_, body) = device_params(r)?;
            device(&body.certificate_pem, r.now)?;
            if let Some(pem) = body.ca_certificate_pem.as_deref() {
                validate_ca(pem, r.now)?;
            }
        }
        "DescribeCACertificate" | "DeleteCACertificate" => {
            no_body(r)?;
            request_id(r)?;
            validate_queries(r, &[])?;
        }
        "UpdateCACertificate" => {
            request_id(r)?;
            update_params(r)?;
        }
        "ListCACertificates" | "ListCertificatesByCA" => {
            no_body(r)?;
            list_params(r)?;
        }
        _ => {}
    }
    Ok(())
}

impl Store {
    pub(super) fn apply_ca(&mut self, r: &Request) -> Result<Response, Response> {
        self.apply_ca_with(r, |_| {
            Err(invalid("JITP requires an authorized local role"))
        })
    }

    pub(crate) fn apply_ca_with(
        &mut self,
        r: &Request,
        authorize: impl FnOnce(&RegistrationConfig) -> Result<(), Response>,
    ) -> Result<Response, Response> {
        match r.action.as_str() {
            "GetRegistrationCode" => self.authorities.get_code(r),
            "DeleteRegistrationCode" => self.authorities.delete_code(r),
            "RegisterCACertificate" => self.authorities.register(r, authorize),
            "DescribeCACertificate" => self.authorities.describe(r),
            "UpdateCACertificate" => self.authorities.update(r, authorize),
            "ListCACertificates" => self.authorities.list(r),
            "DeleteCACertificate" => {
                let id = request_id(r)?;
                let has_children = self.issuer_certificates(r, id).is_some();
                self.authorities.delete(r, id, has_children)
            }
            "RegisterCertificate" => {
                let (status, body) = device_params(r)?;
                let (metadata, leaf) = device(&body.certificate_pem, r.now)?;
                let (ca_id, ca) =
                    self.authorities
                        .issuer(r, &leaf, body.ca_certificate_pem.as_deref())?;
                let mode = ca.mode;
                let ca_id = ca_id.to_owned();
                self.insert_leaf(
                    r,
                    body.certificate_pem,
                    Some(ca_id),
                    status,
                    metadata,
                    Some(mode),
                )
            }
            _ => Err(invalid("unsupported certificate action")),
        }
    }

    pub(crate) fn tags(&mut self, r: &Request, arn: &str) -> Response {
        let Some((_, id)) = arn.rsplit_once('/') else {
            return not_found();
        };
        let tags = self
            .certificates
            .get_mut(id)
            .filter(|cert| cert.arn == arn && cert.in_scope(r))
            .map(|cert| &mut cert.tags)
            .or_else(|| {
                self.authorities
                    .rows
                    .get_mut(id)
                    .filter(|ca| ca.arn == arn && ca.in_scope(r))
                    .map(|ca| &mut ca.tags)
            });
        tags.map_or_else(not_found, |tags| apply_tags(r, arn, tags))
    }
}

impl Authorities {
    fn get_code(&mut self, r: &Request) -> Result<Response, Response> {
        validate_queries(r, &[])?;
        let candidate = std::str::from_utf8(&r.body)
            .ok()
            .filter(|code| valid_id(code))
            .ok_or_else(|| invalid("registration code generation requires a prepared request"))?;
        let code = self
            .registration_codes
            .entry(namespace(r))
            .or_insert_with(|| candidate.to_owned());
        let mut response = Response::json(200, json!({"registrationCode": code}));
        response
            .headers
            .insert("cache-control".into(), "no-store".into());
        Ok(response)
    }

    fn delete_code(&mut self, r: &Request) -> Result<Response, Response> {
        no_body(r)?;
        validate_queries(r, &[])?;
        self.registration_codes
            .remove(&namespace(r))
            .ok_or_else(|| {
                Response::error(
                    404,
                    "ResourceNotFoundException",
                    "registration code not found",
                )
            })?;
        Ok(Response::empty(200))
    }

    fn register(
        &mut self,
        r: &Request,
        authorize: impl FnOnce(&RegistrationConfig) -> Result<(), Response>,
    ) -> Result<Response, Response> {
        let (status, auto_registration, body) = register_params(r)?;
        if let Some(config) = &body.registration_config {
            authorize(config)?;
        }
        let authority = validate_ca(&body.ca_certificate, r.now)?;
        if let Some(pem) = body.verification_certificate.as_deref() {
            let claimed_code = proof(pem, &authority, r.now)?;
            if self.registration_codes.get(&namespace(r)) != Some(&claimed_code) {
                return Err(registration_error(
                    "the verification certificate does not contain the current local registration code",
                ));
            }
        }
        let tags = validate_tags(body.tags)?;
        if let Some(existing) = self.rows.get(&authority.id) {
            return Err(super::already_registered(&authority.id, &existing.arn));
        }
        if self.rows.len() >= MAX_AUTHORITIES {
            return Err(Response::error(
                410,
                "LimitExceededException",
                "The CA certificate quota is exhausted",
            ));
        }
        let subject_hash = authority.certificate.subject_name_hash();
        let ids = self.by_subject.entry(subject_hash).or_default();
        let subject = authority.certificate.subject_name();
        let mut existing = 0;
        for id in ids.iter() {
            let row = &self.rows[id];
            if row.in_scope(r)
                && X509::from_pem(row.pem.as_bytes()).is_ok_and(|certificate| {
                    certificate
                        .subject_name()
                        .try_cmp(subject)
                        .is_ok_and(|order| order.is_eq())
                })
            {
                existing += 1;
                if existing >= MAX_SAME_SUBJECT {
                    return Err(Response::error(
                        410,
                        "LimitExceededException",
                        "at most 10 CA certificates may have the same subject",
                    ));
                }
            }
        }
        let id = authority.id;
        let arn = format!("arn:aws:iot:{}:{}:cacert/{id}", r.region, r.account);
        let response = Response::json(200, json!({"certificateArn": arn, "certificateId": id}));
        ids.insert(id.clone());
        self.created.insert((r.now, id.clone()));
        self.rows.insert(
            id,
            Authority {
                arn,
                region: r.region.clone(),
                account: r.account.clone(),
                pem: body.ca_certificate,
                subject_hash,
                mode: body.certificate_mode,
                status,
                auto_registration,
                registration_config: body.registration_config,
                created: r.now,
                updated: r.now,
                version: 1,
                validity: authority.validity,
                tags,
            },
        );
        Ok(response)
    }

    fn describe(&self, r: &Request) -> Result<Response, Response> {
        no_body(r)?;
        validate_queries(r, &[])?;
        let id = request_id(r)?;
        let record = self
            .rows
            .get(id)
            .filter(|ca| ca.in_scope(r))
            .ok_or_else(not_found)?;
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Description<'a> {
            #[serde(flatten)]
            summary: CaSummary<'a>,
            certificate_pem: &'a str,
            owned_by: &'a str,
            last_modified_date: u64,
            customer_version: u64,
            validity: Validity,
            certificate_mode: Mode,
            auto_registration_status: &'static str,
        }
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Reply<'a> {
            certificate_description: Description<'a>,
            #[serde(skip_serializing_if = "Option::is_none")]
            registration_config: Option<&'a RegistrationConfig>,
        }
        Ok(json_response(&Reply {
            certificate_description: Description {
                summary: CaSummary::new(id, record),
                certificate_pem: &record.pem,
                owned_by: &record.account,
                last_modified_date: record.updated,
                customer_version: record.version,
                validity: record.validity,
                certificate_mode: record.mode,
                auto_registration_status: if record.auto_registration {
                    "ENABLE"
                } else {
                    "DISABLE"
                },
            },
            registration_config: record.registration_config.as_ref(),
        }))
    }

    fn update(
        &mut self,
        r: &Request,
        authorize: impl FnOnce(&RegistrationConfig) -> Result<(), Response>,
    ) -> Result<Response, Response> {
        let id = request_id(r)?;
        let (status, auto_registration, body) = update_params(r)?;
        if let Some(config) = &body.registration_config {
            authorize(config)?;
        }
        let record = self
            .rows
            .get_mut(id)
            .filter(|ca| ca.in_scope(r))
            .ok_or_else(not_found)?;
        if status == Some(CaStatus::Active) && !record.validity.contains(r.now) {
            return Err(invalid("the CA certificate is not currently valid"));
        }
        let changed = status.is_some_and(|status| status != record.status)
            || auto_registration.is_some_and(|enabled| enabled != record.auto_registration)
            || body
                .registration_config
                .as_ref()
                .is_some_and(|config| record.registration_config.as_ref() != Some(config))
            || (body.remove_auto_registration && record.registration_config.is_some());
        if changed {
            record.status = status.unwrap_or(record.status);
            record.auto_registration = auto_registration.unwrap_or(record.auto_registration);
            if body.remove_auto_registration || body.registration_config.is_some() {
                record.registration_config = body.registration_config;
            }
            record.updated = record.updated.max(r.now);
            record.version = record.version.saturating_add(1);
        }
        Ok(Response::empty(200))
    }

    fn delete(&mut self, r: &Request, id: &str, has_children: bool) -> Result<Response, Response> {
        no_body(r)?;
        validate_queries(r, &[])?;
        let record = self
            .rows
            .get(id)
            .filter(|ca| ca.in_scope(r))
            .ok_or_else(not_found)?;
        if record.status == CaStatus::Active || has_children {
            return Err(state_error(
                "deactivate the CA and remove associated client certificates before deleting it",
            ));
        }
        let (id, record) = self.rows.remove_entry(id).expect("checked CA ID");
        if let Some(ids) = self.by_subject.get_mut(&record.subject_hash) {
            ids.remove(&id);
            if ids.is_empty() {
                self.by_subject.remove(&record.subject_hash);
            }
        }
        self.created.remove(&(record.created, id));
        Ok(Response::empty(200))
    }

    fn list(&self, r: &Request) -> Result<Response, Response> {
        no_body(r)?;
        let page = list_params(r)?;
        let template = r.query.get("templateName");
        Ok(page.response(&self.created, |(_, id)| {
            let ca = self.rows.get(id).filter(|ca| {
                ca.in_scope(r) && template.is_none_or(|name| {
                    matches!(
                        &ca.registration_config,
                        Some(RegistrationConfig::Named { template_name }) if template_name == name
                    )
                })
            })?;
            Some(CaSummary::new(id, ca))
        }))
    }

    fn issuer<'a>(
        &'a self,
        r: &Request,
        leaf: &X509Ref,
        hint: Option<&str>,
    ) -> Result<(&'a str, &'a Authority), Response> {
        let (id, ca) = if let Some(hint) = hint {
            let identity = validate_ca(hint, r.now)?;
            let (id, ca) = self
                .rows
                .get_key_value(&identity.id)
                .filter(|(_, ca)| ca.in_scope(r))
                .ok_or_else(invalid_certificate)?;
            // Fetch issuer by its exact fingerprint; client PEM only supplies the ID.
            let issuer = X509::from_pem(ca.pem.as_bytes()).map_err(|_| invalid_certificate())?;
            if !verify_registered_child(&issuer, leaf, r.now, true) {
                return Err(invalid_certificate());
            }
            (id.as_str(), ca)
        } else {
            let candidates = self
                .by_subject
                .get(&leaf.issuer_name_hash())
                .ok_or_else(invalid_certificate)?;
            let mut matched = None;
            for id in candidates {
                let ca = &self.rows[id];
                if !ca.in_scope(r) || !ca.validity.contains(r.now) {
                    continue;
                }
                let issuer =
                    X509::from_pem(ca.pem.as_bytes()).map_err(|_| invalid_certificate())?;
                if verify_registered_child(&issuer, leaf, r.now, true)
                    && matched.replace((id.as_str(), ca)).is_some()
                {
                    return Err(Response::error(
                        409,
                        "CertificateConflictException",
                        "multiple registered issuers match; supply caCertificatePem",
                    ));
                }
            }
            matched.ok_or_else(invalid_certificate)?
        };
        if ca.status != CaStatus::Active {
            return Err(state_error("the signing CA certificate is not active"));
        }
        Ok((id, ca))
    }
}

impl Authorities {
    pub(super) fn registration(&self, id: &str) -> Option<&RegistrationConfig> {
        self.rows.get(id)?.registration_config.as_ref()
    }

    pub(super) fn jitr_eligible(&self, id: &str, region: &str, account: &str, now: u64) -> bool {
        self.rows.get(id).is_some_and(|ca| {
            ca.region == region
                && ca.account == account
                && ca.status == CaStatus::Active
                && ca.auto_registration
                && ca.validity.contains(now)
        })
    }

    pub(super) fn jitr_issuer(
        &self,
        id: &str,
        region: &str,
        account: &str,
        now: u64,
        leaf: &X509Ref,
    ) -> Option<Mode> {
        if !self.jitr_eligible(id, region, account, now) {
            return None;
        }
        let ca = self.rows.get(id)?;
        let issuer = X509::from_pem(ca.pem.as_bytes()).ok()?;
        verify_registered_child(&issuer, leaf, now, true).then_some(ca.mode)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CaSummary<'a> {
    certificate_arn: &'a str,
    certificate_id: &'a str,
    status: CaStatus,
    creation_date: u64,
}

impl<'a> CaSummary<'a> {
    fn new(id: &'a str, ca: &'a Authority) -> Self {
        Self {
            certificate_arn: &ca.arn,
            certificate_id: id,
            status: ca.status,
            creation_date: ca.created,
        }
    }
}

fn register_params(r: &Request) -> Result<(CaStatus, bool, RegisterCaBody), Response> {
    validate_queries(r, &["setAsActive", "allowAutoRegistration"])?;
    let active = boolean(r, "setAsActive")?;
    let body: RegisterCaBody = json_body(r)?;
    let auto_registration = boolean(r, "allowAutoRegistration")?;
    if (body.certificate_mode == Mode::Default) != body.verification_certificate.is_some() {
        return Err(invalid(
            "DEFAULT requires a verificationCertificate; SNI_ONLY forbids it",
        ));
    }
    Ok((
        if active {
            CaStatus::Active
        } else {
            CaStatus::Inactive
        },
        auto_registration,
        body,
    ))
}

fn update_params(r: &Request) -> Result<(Option<CaStatus>, Option<bool>, UpdateBody), Response> {
    validate_queries(r, &["newStatus", "newAutoRegistrationStatus"])?;
    let body: UpdateBody = if r.body.is_empty() {
        UpdateBody::default()
    } else {
        json_body(r)?
    };
    if body.registration_config.is_some() && body.remove_auto_registration {
        return Err(invalid(
            "cannot set and remove CA registration configuration together",
        ));
    }
    let auto_registration = match r.query.get("newAutoRegistrationStatus").map(String::as_str) {
        Some("ENABLE") if body.remove_auto_registration => {
            return Err(invalid(
                "cannot enable and remove CA automatic registration together",
            ));
        }
        Some("ENABLE") => Some(true),
        Some("DISABLE") => Some(false),
        None => body.remove_auto_registration.then_some(false),
        _ => return Err(invalid("invalid CA automatic registration status")),
    };
    let status = match r.query.get("newStatus").map(String::as_str) {
        Some("ACTIVE") => Some(CaStatus::Active),
        Some("INACTIVE") => Some(CaStatus::Inactive),
        None if auto_registration.is_some() || body.registration_config.is_some() => None,
        None => return Err(invalid("no CA update was specified")),
        _ => return Err(invalid("invalid CA certificate status")),
    };
    Ok((status, auto_registration, body))
}

fn device_params(r: &Request) -> Result<(Status, RegisterDeviceBody), Response> {
    validate_queries(r, &["setAsActive"])?;
    let active = boolean(r, "setAsActive")?;
    let body: RegisterDeviceBody = json_body(r)?;
    if body.status.is_some() && r.query.contains_key("setAsActive") {
        return Err(invalid("provide either status or setAsActive, not both"));
    }
    let status = match body.status.as_deref() {
        Some("ACTIVE") => Status::Active,
        Some("INACTIVE") => Status::Inactive,
        Some("REVOKED") => Status::Revoked,
        Some("PENDING_TRANSFER" | "PENDING_ACTIVATION" | "REGISTER_INACTIVE") => {
            return Err(state_error("unsupported initial device certificate status"));
        }
        Some(_) => return Err(invalid("invalid device certificate status")),
        None if active => Status::Active,
        None => Status::Inactive,
    };
    Ok((status, body))
}

fn namespace(r: &Request) -> String {
    format!("{}:{}", r.region, r.account)
}

fn validate_ca(pem: &str, now: u64) -> Result<RegisteredCa, Response> {
    read_ca(pem)
        .filter(|ca| ca.validity.contains(now))
        .ok_or_else(|| {
            Response::error(
                400,
                "CertificateValidationException",
                "expected a current PEM signing CA certificate with a supported profile",
            )
        })
}

fn device(pem: &str, now: u64) -> Result<(Leaf, X509), Response> {
    read_device(pem)
        .filter(|(leaf, _)| leaf.validity.contains(now))
        .ok_or_else(invalid_certificate)
}

fn proof(pem: &str, authority: &RegisteredCa, now: u64) -> Result<String, Response> {
    let (proof, code) = read_proof(pem, now)
        .filter(|(_, code)| valid_id(code))
        .ok_or_else(|| registration_error("expected a current CA-signed verification certificate with one registration-code common name"))?;
    if !verify_registered_child(&authority.certificate, &proof, now, false) {
        return Err(registration_error(
            "the verification certificate is not signed by this CA",
        ));
    }
    Ok(code)
}

fn registration_error(message: &str) -> Response {
    Response::error(400, "RegistrationCodeValidationException", message)
}
