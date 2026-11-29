//! Local AWS IoT provisioning. Ingress owns private material, while the state
//! machine applies bounded enrollment transactions against native IoT resources.

mod control;
mod provider;
mod template;
mod wire;

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::{
    Event, Request, Response,
    certificates::{self, CertificateAuthority, TransientKeyPair, jitr::Attempt},
};
pub use control::{Admin, action, handles, jitp_passing_role, passing_role, resource};
use provider::Issuance;
pub use wire::{Format, Topic, reserved};

const CLAIM_TTL: u64 = 300;
const OWNERSHIP_TTL: u64 = 3600;
const MAX_PENDING: usize = 4096;
const MAX_PAYLOAD: usize = 64 * 1024;
const MAX_ROLES: usize = 16;
const BOOTSTRAP: &str = "\0fleet-claim:";
pub const CLIENT_PREFIX: &str = "mqx-bootstrap-";

type Result<T, E = Response> = std::result::Result<T, E>;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    roles: BTreeMap<String, Role>,
    #[serde(default)]
    register_thing_role: Option<String>,
    #[serde(default)]
    claim_certificates: BTreeMap<String, BTreeSet<String>>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Role {
    thing_name_prefix: String,
    #[serde(default)]
    policies: BTreeSet<String>,
    #[serde(default)]
    thing_groups: BTreeSet<String>,
    #[serde(default)]
    thing_types: BTreeSet<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct Roles {
    roles: BTreeMap<String, Role>,
    register_thing_role: Option<String>,
}

#[derive(Clone)]
pub struct Service {
    ca: Option<Arc<CertificateAuthority>>,
    roles: Roles,
    claim_certificates: BTreeMap<String, BTreeSet<String>>,
}

impl std::fmt::Debug for Service {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProvisioningService")
            .finish_non_exhaustive()
    }
}

impl Service {
    pub fn new(
        ca: Option<Arc<CertificateAuthority>>,
        settings: Settings,
        account: &str,
    ) -> std::result::Result<Self, &'static str> {
        let Settings {
            roles,
            register_thing_role,
            claim_certificates,
        } = settings;
        if roles.is_empty()
            || roles.len() > MAX_ROLES
            || roles.iter().any(|(arn, role)| {
                !local_role(arn, account)
                    || role.thing_name_prefix.len() > 100
                    || !crate::registry::valid_name(&role.thing_name_prefix)
                    || role.thing_name_prefix.starts_with(CLIENT_PREFIX)
                    || role.policies.len() > 16
                    || !role
                        .policies
                        .iter()
                        .all(|name| crate::policy::policy_name(name))
                    || [&role.thing_groups, &role.thing_types].iter().any(|list| {
                        list.len() > 16
                            || !list.iter().all(|name| crate::registry::valid_name(name))
                    })
            })
            || register_thing_role
                .as_ref()
                .is_some_and(|role| !roles.contains_key(role))
        {
            return Err(
                "fleet provisioning requires bounded explicit local roles and resource names",
            );
        }
        if ca.is_none() && !claim_certificates.is_empty() {
            return Err("fleet provisioning claim certificates require the local signing CA");
        }
        if claim_certificates.len() > 256
            || claim_certificates.iter().any(|(id, templates)| {
                !valid_id(id)
                    || templates.is_empty()
                    || templates.len() > 16
                    || templates.iter().any(|name| !valid_name(name, 36))
            })
        {
            return Err(
                "fleet provisioning claim subjects must name exact certificate IDs and templates",
            );
        }
        Ok(Self {
            ca,
            roles: Roles {
                roles,
                register_thing_role,
            },
            claim_certificates,
        })
    }

    pub fn has_signing_ca(&self) -> bool {
        self.ca.is_some()
    }

    fn signing_ca(&self) -> Result<&CertificateAuthority> {
        self.ca.as_deref().ok_or_else(|| {
            Response::error(
                503,
                "ServiceUnavailableException",
                "Certificate issuance requires a configured local CA",
            )
        })
    }

    pub(crate) fn roles(&self) -> &Roles {
        &self.roles
    }

    pub fn static_claim(&self, id: &str) -> bool {
        self.claim_certificates.contains_key(id)
    }

    /// Check the enabled template/role scope before starting expensive or
    /// external issuance; the replicated operation checks it again.
    pub fn can_issue(
        &self,
        store: &crate::Store,
        target: &str,
        now: u64,
        region: &str,
        account: &str,
    ) -> bool {
        if !store.fleet_can_reply(target, now, region, account) {
            return false;
        }
        let Some((_, subject)) = target.rsplit_once('/') else {
            return false;
        };
        store
            .permitted_templates(subject, self.claim_certificates.get(subject), &self.roles)
            .next()
            .is_some()
    }

    pub fn prepare_mqtt(
        &self,
        topic: &Topic<'_>,
        body: &[u8],
        target: &str,
        now: u64,
    ) -> Result<(Device, Option<Secrets>)> {
        let arn = bootstrap_arn(target).ok_or_else(denied)?;
        let subject = arn.rsplit_once('/').ok_or_else(denied)?.1;
        let static_templates = self.claim_certificates.get(subject).cloned();
        if body.len() > MAX_PAYLOAD {
            return Err(invalid("provisioning request exceeds the payload limit"));
        }
        let (action, secrets) = match topic {
            Topic::Create { format, csr } => {
                let csr = if *csr {
                    Some(csr_payload(*format, body)?)
                } else {
                    if !body.is_empty()
                        && !format.decode::<BTreeMap<String, String>>(body)?.is_empty()
                    {
                        return Err(invalid(
                            "CreateKeysAndCertificate requires an empty payload",
                        ));
                    }
                    None
                };
                let token = Token::generate()?;
                let (issued, pair) =
                    certificates::prepare_issuance(self.signing_ca()?, csr.as_deref(), now, None)?;
                let cert_id = issued.id()?;
                (
                    DeviceAction::Issue(
                        Issuance::Local {
                            issued,
                            csr: csr.is_some(),
                        },
                        token.digest(),
                    ),
                    Some(Secrets {
                        token,
                        pair,
                        cert_id,
                    }),
                )
            }
            Topic::Register { format, template } => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase", deny_unknown_fields)]
                struct Register {
                    certificate_ownership_token: String,
                    #[serde(default)]
                    parameters: BTreeMap<String, String>,
                }
                let Register {
                    certificate_ownership_token,
                    parameters,
                } = format.decode(body)?;
                let certificate_ownership_token = Zeroizing::new(certificate_ownership_token);
                if !certificate_ownership_token.is_empty()
                    && parameters.iter().any(|(key, value)| {
                        key.contains(certificate_ownership_token.as_str())
                            || value.contains(certificate_ownership_token.as_str())
                    })
                {
                    return Err(invalid(
                        "Ownership token must not be used in provisioning parameters",
                    ));
                }
                let token = Token::decode(certificate_ownership_token).ok_or_else(denied)?;
                template::check_parameters(&parameters)?;
                (
                    DeviceAction::Register {
                        template: (*template).into(),
                        digest: token.digest(),
                        parameters,
                    },
                    None,
                )
            }
        };
        Ok((
            Device {
                action,
                static_templates,
                roles: self.roles.clone(),
            },
            secrets,
        ))
    }
}

fn csr_payload(format: Format, body: &[u8]) -> Result<String> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Csr {
        certificate_signing_request: String,
    }
    Ok(format.decode::<Csr>(body)?.certificate_signing_request)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Device {
    action: DeviceAction,
    static_templates: Option<BTreeSet<String>>,
    roles: Roles,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum DeviceAction {
    Issue(Issuance, [u8; 32]),
    Register {
        template: String,
        digest: [u8; 32],
        parameters: BTreeMap<String, String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Owner {
    pub target: String,
    // The nonce disambiguates connections even after a standalone restart.
    pub connection: [u8; 16],
    pub client: Arc<str>,
    pub epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Pending {
    owner: Owner,
    expires: u64,
    digest: [u8; 32],
    cert_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Claim {
    arn: String,
    template: String,
    expires: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(from = "StoredProvisioning")]
pub(super) struct Store {
    templates: BTreeMap<String, control::Template>,
    pending: BTreeMap<Arc<str>, Pending>,
    claims: BTreeMap<String, Claim>,
    expiry: BTreeSet<(u64, Expiry)>,
    #[serde(skip)]
    pending_by_certificate: BTreeMap<String, Arc<str>>,
    #[serde(skip)]
    claims_by_template: BTreeMap<String, BTreeSet<String>>,
}

#[derive(Deserialize)]
struct StoredProvisioning {
    templates: BTreeMap<String, control::Template>,
    pending: BTreeMap<Arc<str>, Pending>,
    claims: BTreeMap<String, Claim>,
    expiry: BTreeSet<(u64, Expiry)>,
}

impl From<StoredProvisioning> for Store {
    fn from(stored: StoredProvisioning) -> Self {
        let pending_by_certificate = stored
            .pending
            .iter()
            .map(|(client, pending)| (pending.cert_id.clone(), Arc::clone(client)))
            .collect();
        let mut claims_by_template = BTreeMap::<String, BTreeSet<String>>::new();
        for (id, claim) in &stored.claims {
            claims_by_template
                .entry(claim.template.clone())
                .or_default()
                .insert(id.clone());
        }
        Self {
            templates: stored.templates,
            pending: stored.pending,
            claims: stored.claims,
            expiry: stored.expiry,
            pending_by_certificate,
            claims_by_template,
        }
    }
}

impl Store {
    pub(super) fn remove_pending_certificate(&mut self, cert_id: &str) {
        if let Some(client) = self.pending_by_certificate.get(cert_id).cloned() {
            self.remove_pending(&client);
        }
    }

    fn insert_pending(&mut self, client: Arc<str>, pending: Pending) -> Option<Pending> {
        let old = self.remove_pending(&client);
        self.pending_by_certificate
            .insert(pending.cert_id.clone(), Arc::clone(&client));
        self.expiry
            .insert((pending.expires, Expiry::Pending(Arc::clone(&client))));
        self.pending.insert(client, pending);
        old
    }

    fn remove_pending(&mut self, client: &str) -> Option<Pending> {
        let (client, pending) = self.pending.remove_entry(client)?;
        self.pending_by_certificate.remove(&pending.cert_id);
        self.expiry
            .remove(&(pending.expires, Expiry::Pending(client)));
        Some(pending)
    }

    fn insert_claim(&mut self, id: String, claim: Claim) {
        self.claims_by_template
            .entry(claim.template.clone())
            .or_default()
            .insert(id.clone());
        self.expiry
            .insert((claim.expires, Expiry::Claim(id.clone())));
        self.claims.insert(id, claim);
    }

    fn remove_claim(&mut self, id: &str) {
        if let Some((id, claim)) = self.claims.remove_entry(id) {
            if let Some(ids) = self.claims_by_template.get_mut(&claim.template) {
                ids.remove(&id);
                if ids.is_empty() {
                    self.claims_by_template.remove(&claim.template);
                }
            }
            self.expiry.remove(&(claim.expires, Expiry::Claim(id)));
        }
    }

    fn remove_template_claims(&mut self, template: &str) {
        if let Some(ids) = self.claims_by_template.remove(template) {
            for id in ids {
                self.remove_claim(&id);
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
enum Expiry {
    Pending(Arc<str>),
    Claim(String),
}

fn local_role(arn: &str, account: &str) -> bool {
    crate::role_aliases::valid_role_arn(arn)
        && arn
            .strip_prefix("arn:aws:iam::")
            .and_then(|arn| arn.strip_prefix(account))
            .and_then(|arn| arn.strip_prefix(":role/"))
            .is_some_and(|path| path.len() <= 128)
}

// Secrets cannot be serialized, cloned or formatted. They exist only in the
// stream task after a successful invocation has returned from the state machine.
pub struct Secrets {
    token: Token,
    pair: Option<TransientKeyPair>,
    cert_id: String,
}

impl Secrets {
    pub fn complete(self, response: Response) -> Response {
        if response.status != 200 {
            return response;
        }
        let result = (|| {
            let mut body: Value = serde_json::from_slice(&response.body).ok()?;
            let fields = body.as_object_mut()?;
            let id = fields.get("certificateId")?.as_str()?;
            if id != self.cert_id {
                return None;
            }
            if let Some(pair) = self.pair {
                let pem = pair.private_pem(id)?;
                fields.insert("privateKey".into(), std::str::from_utf8(&pem).ok()?.into());
            }
            fields.remove("certificateArn");
            let token = Zeroizing::new(URL_SAFE_NO_PAD.encode(&self.token.0[..]));
            fields.insert("certificateOwnershipToken".into(), token.as_str().into());
            Some(Response::json(200, body))
        })();
        result.unwrap_or_else(internal)
    }
}

struct Token(Zeroizing<[u8; 32]>);

impl Token {
    fn generate() -> Result<Self> {
        let mut token = Zeroizing::new([0; 32]);
        SystemRandom::new()
            .fill(&mut token[..])
            .map_err(|_| internal())?;
        Ok(Self(token))
    }

    fn decode(encoded: Zeroizing<String>) -> Option<Self> {
        let mut token = Zeroizing::new([0; 32]);
        if encoded.len() != 43
            || URL_SAFE_NO_PAD
                .decode_slice(encoded.as_bytes(), &mut token[..])
                .ok()?
                != token.len()
        {
            return None;
        }
        Some(Self(token))
    }

    fn digest(&self) -> [u8; 32] {
        // The random secret itself keys a domain-separated MAC of a constant.
        // Replicas need no secret key: they compare caller-derived verifiers
        // in constant time after checking the originating authenticated lease.
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.0[..]);
        hmac::sign(
            &key,
            b"MQExtended Fleet Provisioning certificate ownership v1",
        )
        .as_ref()
        .try_into()
        .expect("SHA-256 length")
    }
}

pub fn bootstrap_arn(target: &str) -> Option<&str> {
    target.strip_prefix(BOOTSTRAP)
}

pub fn certificate_id(der: &[u8]) -> String {
    hex::encode(openssl::sha::sha256(der))
}

fn valid_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn valid_name(name: &str, limit: usize) -> bool {
    !name.is_empty()
        && name.len() <= limit
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn invalid(message: &str) -> Response {
    Response::error(400, "InvalidRequestException", message)
}
fn denied() -> Response {
    Response::error(
        403,
        "UnauthorizedException",
        "Fleet provisioning is not authorized",
    )
}
fn missing() -> Response {
    Response::error(
        404,
        "ResourceNotFoundException",
        "Provisioning resource not found",
    )
}
fn conflict(message: &str) -> Response {
    Response::error(409, "ResourceConflictsException", message)
}
fn limited(message: &str) -> Response {
    Response::error(410, "LimitExceededException", message)
}
fn internal() -> Response {
    Response::error(
        500,
        "InternalFailureException",
        "Could not construct the provisioning response",
    )
}

fn arn(region: &str, account: &str, kind: &str, name: &str) -> String {
    format!("arn:aws:iot:{region}:{account}:{kind}/{name}")
}

impl crate::Store {
    pub(super) fn enroll_jitr(
        &mut self,
        Attempt {
            ca_id,
            leaf_der,
            provisioning,
        }: Attempt,
        now: u64,
        (region, account): (&str, &str),
        events: &mut Vec<Event>,
    ) -> bool {
        let Some(verified) = self
            .certificates
            .verify_jitr(ca_id, &leaf_der, now, region, account)
        else {
            return false;
        };
        let Some(config) = self.certificates.jitp_registration(verified.ca_id()) else {
            let Some(event) = self
                .certificates
                .register_jitr(verified, now, region, account)
            else {
                return false;
            };
            events.push(event);
            return true;
        };
        // A configured JITP CA never falls back to manual registration.
        let Ok((role, document)) = self.provisioning.jitp_document(config) else {
            return false;
        };
        let Some((roles, identity)) = provisioning else {
            return false;
        };
        let Some(role) = roles.roles.get(role) else {
            return false;
        };
        let Ok(parameters) = document.jitp_parameters(&verified.leaf) else {
            return false;
        };
        let id = verified.id();
        let Ok(plan) = document.resolve(&parameters, Some(id), role) else {
            return false;
        };
        let policy_prefix = arn(region, account, "policy", "");
        if plan
            .check_group_scope(role, &self.registry, |group| {
                let group = arn(region, account, "thinggroup", group);
                self.policy.attached_policy_arns(&group).all(|attached| {
                    attached
                        .strip_prefix(&policy_prefix)
                        .is_some_and(|name| role.policies.contains(name))
                })
            })
            .is_err()
        {
            return false;
        }
        let context = Request {
            action: String::new(),
            path: Vec::new(),
            query: BTreeMap::new(),
            body: Vec::new(),
            region: region.into(),
            account: account.into(),
            now,
            nonce: identity,
            mqtt: true,
        };
        self.enroll(
            &context,
            &plan,
            template::Source::Jitp(verified),
            &identity,
            events,
        )
        .is_ok()
    }

    pub fn fleet_claim_target(
        &self,
        id: &str,
        static_subject: bool,
        now: u64,
        region: &str,
        account: &str,
    ) -> Option<String> {
        if !self.accepts_namespace(region, account) || !valid_id(id) {
            return None;
        }
        let arn = arn(region, account, "cert", id);
        let exists = self
            .provisioning
            .claims
            .get(id)
            .is_some_and(|claim| claim.arn == arn && claim.expires > now)
            || static_subject && self.fleet_static_subject(&arn, now);
        exists.then(|| format!("{BOOTSTRAP}{arn}"))
    }

    fn fleet_static_subject(&self, arn: &str, now: u64) -> bool {
        self.device_active(arn, now)
            && !self.attachments.attached(arn)
            && !self.policy.has_attachments(arn)
    }

    fn fleet_subject(&self, target: &str, now: u64, region: &str, account: &str) -> bool {
        let Some(arn) = bootstrap_arn(target) else {
            return false;
        };
        let Some(id) = arn.strip_prefix(&format!("arn:aws:iot:{region}:{account}:cert/")) else {
            return false;
        };
        self.provisioning
            .claims
            .get(id)
            .is_some_and(|c| c.arn == arn && c.expires > now)
            || self.fleet_static_subject(arn, now)
    }

    fn permitted_templates<'a>(
        &'a self,
        subject: &str,
        static_templates: Option<&'a BTreeSet<String>>,
        roles: &'a Roles,
    ) -> impl Iterator<Item = (&'a str, &'a control::Template)> + use<'a> {
        let claim = self.provisioning.claims.get(subject);
        claim
            .into_iter()
            .map(|claim| claim.template.as_str())
            .chain(
                static_templates
                    .filter(|_| claim.is_none())
                    .into_iter()
                    .flatten()
                    .map(String::as_str),
            )
            .filter_map(|name| {
                let template = self.provisioning.templates.get(name)?;
                (template.kind == template::Kind::FleetProvisioning
                    && template.enabled
                    && roles.roles.contains_key(&template.role))
                .then_some((name, template))
            })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn fleet_device_allows(
        &self,
        target: &str,
        client: &str,
        action: &str,
        resource: &str,
        now: u64,
        region: &str,
        account: &str,
    ) -> Option<bool> {
        bootstrap_arn(target)?;
        Some(
            valid_name(client, 128)
                && client.starts_with(CLIENT_PREFIX)
                && client.len() > CLIENT_PREFIX.len()
                && self.fleet_subject(target, now, region, account)
                && match action {
                    "iot:Connect" => resource == arn(region, account, "client", client),
                    "iot:Subscribe" => resource
                        .strip_prefix(&format!("arn:aws:iot:{region}:{account}:topicfilter/"))
                        .is_some_and(wire::reply_filter),
                    _ => false,
                },
        )
    }

    /// Authority used immediately before writing a connection-private reply.
    pub fn fleet_can_reply(&self, target: &str, now: u64, region: &str, account: &str) -> bool {
        self.accepts_namespace(region, account) && self.fleet_subject(target, now, region, account)
    }

    pub fn fleet_next_expiry(&self) -> Option<u64> {
        self.provisioning.expiry.first().map(|entry| entry.0)
    }

    pub fn fleet_expire(&mut self, now: u64) -> bool {
        let mut changed = false;
        while self
            .provisioning
            .expiry
            .first()
            .is_some_and(|(expires, _)| *expires <= now)
        {
            let (_, key) = self
                .provisioning
                .expiry
                .pop_first()
                .expect("due provisioning expiry");
            match key {
                Expiry::Pending(client) => {
                    if let Some(pending) = self.provisioning.remove_pending(&client) {
                        self.certificates.remove_pending(&pending.cert_id);
                    }
                }
                Expiry::Claim(id) => {
                    self.provisioning.remove_claim(&id);
                }
            }
            changed = true;
        }
        changed
    }

    #[allow(clippy::too_many_arguments)]
    pub fn fleet_device(
        &mut self,
        device: Device,
        owner: Owner,
        now: u64,
        region: &str,
        account: &str,
        events: &mut Vec<Event>,
    ) -> Response {
        self.fleet_device_inner(device, owner, now, region, account, events)
            .unwrap_or_else(|e| e)
    }

    #[allow(clippy::too_many_arguments)]
    fn fleet_device_inner(
        &mut self,
        device: Device,
        owner: Owner,
        now: u64,
        region: &str,
        account: &str,
        events: &mut Vec<Event>,
    ) -> Result<Response> {
        if !self.accepts_namespace(region, account)
            || !self.fleet_subject(&owner.target, now, region, account)
        {
            return Err(denied());
        }
        let subject = bootstrap_arn(&owner.target)
            .and_then(|arn| arn.rsplit_once('/'))
            .ok_or_else(denied)?
            .1;
        let ctx = Request {
            action: String::new(),
            path: Vec::new(),
            query: BTreeMap::new(),
            body: Vec::new(),
            region: region.into(),
            account: account.into(),
            now,
            nonce: [0; 16],
            mqtt: true,
        };
        match device.action {
            DeviceAction::Issue(issued, digest) => {
                if self
                    .permitted_templates(subject, device.static_templates.as_ref(), &device.roles)
                    .next()
                    .is_none()
                {
                    return Err(denied());
                }
                if !issued.matches_provider(self.certificate_provider(region, account)) {
                    return Err(conflict(
                        "The selected certificate provider changed; retry issuance",
                    ));
                }
                let key = owner.client.clone();
                let previous = self.provisioning.pending.get(&key);
                if previous.is_some_and(|p| {
                    p.owner == owner
                        && p.expires > now
                        && self.certificates.certificate_arn(&p.cert_id).is_some()
                }) || previous.is_none() && self.provisioning.pending.len() >= MAX_PENDING
                {
                    return Err(limited(
                        "Only one unfinished enrollment is allowed for a client ID",
                    ));
                }
                let (cert_id, expires) = issued.expiry(now)?;
                let response = issued.insert(&mut self.certificates, &ctx)?;
                let expires = expires.min(now.saturating_add(OWNERSHIP_TTL));
                if let Some(previous) = self.provisioning.insert_pending(
                    key,
                    Pending {
                        owner,
                        expires,
                        digest,
                        cert_id,
                    },
                ) {
                    self.certificates.remove_pending(&previous.cert_id);
                }
                Ok(response)
            }
            DeviceAction::Register {
                template,
                digest,
                parameters,
            } => {
                let pending = self
                    .provisioning
                    .pending
                    .get(owner.client.as_ref())
                    .filter(|p| {
                        p.expires > now
                            && p.owner == owner
                            && openssl::memcmp::eq(&p.digest, &digest)
                    })
                    .ok_or_else(denied)?;
                let t = self
                    .permitted_templates(subject, device.static_templates.as_ref(), &device.roles)
                    .find_map(|(name, t)| (name == template).then_some(t))
                    .ok_or_else(denied)?;
                let role = device.roles.roles.get(&t.role).ok_or_else(denied)?;
                let plan = t
                    .current()
                    .resolve(&parameters, Some(&pending.cert_id), role)?;
                plan.check_groups(role, &self.registry)?;
                let id = pending.cert_id.clone();
                let mut identity = [0; 16];
                hex::decode_to_slice(&id[..32], &mut identity).expect("SHA-256 certificate ID");
                self.enroll(
                    &ctx,
                    &plan,
                    template::Source::Pending(&id),
                    &identity,
                    events,
                )?;
                self.provisioning
                    .remove_pending(&owner.client)
                    .expect("validated ownership token");
                Ok(Response::json(
                    200,
                    json!({"thingName": plan.name, "deviceConfiguration": plan.configuration}),
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests;
