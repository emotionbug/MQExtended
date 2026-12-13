//! AWS IoT-compatible local certificate management. Only public material enters the journal.

mod ca;
mod crypto;
pub mod jitr;
mod provider;

use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Bound::{Excluded, Unbounded},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use openssl::{
    nid::Nid,
    pkey::PKey,
    rsa::Rsa,
    sha::{Sha256, sha256},
    x509::X509NameBuilder,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::{Event, Request, Response};
use ca::{Authorities, Mode};
use crypto::{Leaf, Validity, read_csr, read_leaf};

pub(crate) use ca::{RegistrationConfig, registration_config};
pub use crypto::CertificateAuthority;
pub use provider::{ProviderCsr, ProviderIssue, ProviderTrust};

pub fn action(method: &str, path: &[String]) -> Option<&'static str> {
    let collection = path.first()?.as_str();
    let target = path.get(1).map(String::as_str);
    match (method, collection, path.len(), target) {
        ("POST", "certificates", 1, _) => Some("CreateCertificateFromCsr"),
        ("POST", "keys-and-certificate", 1, _) => Some("CreateKeysAndCertificate"),
        ("POST", "certificate", 2, Some("register-no-ca")) => Some("RegisterCertificateWithoutCA"),
        ("GET", "certificates", 1, _) => Some("ListCertificates"),
        ("GET", "certificates", 2, _) => Some("DescribeCertificate"),
        ("PUT", "certificates", 2, _) => Some("UpdateCertificate"),
        ("DELETE", "certificates", 2, _) => Some("DeleteCertificate"),
        _ => ca::action(method, collection, path.len(), target),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum Status {
    Active,
    Inactive,
    Revoked,
    RegisterInactive,
    PendingActivation,
}

impl Status {
    fn parse(value: &str) -> Result<Self, Response> {
        match value {
            "ACTIVE" => Ok(Self::Active),
            "INACTIVE" => Ok(Self::Inactive),
            "REVOKED" => Ok(Self::Revoked),
            "REGISTER_INACTIVE" => Ok(Self::RegisterInactive),
            "PENDING_TRANSFER" | "PENDING_ACTIVATION" => Err(state_error(
                "this certificate status is reserved for internal use",
            )),
            _ => Err(invalid("invalid certificate status")),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Certificate {
    arn: String,
    pem: String,
    issuer_id: Option<String>,
    account: String,
    region: String,
    status: Status,
    created: u64,
    updated: u64,
    version: u64,
    validity: Validity,
    registered_mode: Option<Mode>,
    tags: BTreeMap<String, String>,
}

impl Certificate {
    fn in_scope(&self, r: &Request) -> bool {
        self.account == r.account && self.region == r.region
    }

    fn mode(&self) -> Mode {
        self.registered_mode.unwrap_or_else(|| {
            if self.issuer_id.is_some() {
                Mode::Default
            } else {
                Mode::SniOnly
            }
        })
    }

    fn active(&self, now: u64) -> bool {
        self.status == Status::Active && self.validity.contains(now)
    }

    fn jitr_pending(&self) -> bool {
        // Only JITR creates a pending record with a registered CA mode.
        self.status == Status::PendingActivation && self.registered_mode.is_some()
    }
}

const MAX_CERTIFICATE_IDENTITIES: usize = 65_536;
const MAX_CERTIFICATE_PEM_BYTES: usize = 128 * 1024 * 1024;
const MAX_REVOCATION_PRUNE_PER_WRITE: usize = 64;

type CreationOrder = BTreeSet<(u64, String)>;
type IssuerIndex = BTreeMap<String, BTreeMap<String, BTreeMap<String, CreationOrder>>>;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(from = "StoredCertificates")]
pub struct Store {
    certificates: BTreeMap<String, Certificate>,
    created: CreationOrder,
    revoked: BTreeMap<String, i64>,
    // Enrollment cannot rewind behind a certificate expiry used to discard a revocation.
    revocation_floor: i64,
    authorities: Authorities,
    #[serde(skip)]
    revoked_by_expiry: BTreeSet<(i64, String)>,
    jitr_pending: BTreeMap<String, u32>,
    #[serde(skip)]
    by_issuer: IssuerIndex,
    #[serde(skip)]
    pem_bytes: usize,
}

// Snapshot payload; the indexes and byte accounting are reconstructed on load.
#[derive(Deserialize)]
struct StoredCertificates {
    certificates: BTreeMap<String, Certificate>,
    created: CreationOrder,
    revoked: BTreeMap<String, i64>,
    revocation_floor: i64,
    authorities: Authorities,
    jitr_pending: BTreeMap<String, u32>,
}

impl From<StoredCertificates> for Store {
    fn from(stored: StoredCertificates) -> Self {
        let mut by_issuer = IssuerIndex::new();
        let mut pem_bytes = 0;
        for (id, record) in &stored.certificates {
            index_issuer(&mut by_issuer, id, record);
            pem_bytes += record.pem.len();
        }
        let revoked_by_expiry = stored
            .revoked
            .iter()
            .map(|(id, &expires)| (expires, id.clone()))
            .collect();
        Self {
            certificates: stored.certificates,
            created: stored.created,
            revoked: stored.revoked,
            revocation_floor: stored.revocation_floor,
            revoked_by_expiry,
            authorities: stored.authorities,
            jitr_pending: stored.jitr_pending,
            by_issuer,
            pem_bytes,
        }
    }
}

fn index_issuer(index: &mut IssuerIndex, id: &str, record: &Certificate) {
    if let Some(issuer) = &record.issuer_id {
        index
            .entry(issuer.clone())
            .or_default()
            .entry(record.region.clone())
            .or_default()
            .entry(record.account.clone())
            .or_default()
            .insert((record.created, id.to_owned()));
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CsrBody {
    certificate_signing_request: String,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RegisterBody {
    certificate_pem: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    status: Option<String>,
}

// Internal payload authored by prepare, never copied from the caller. Replicas do not
// hold a CA signing key and cannot reach ingress configuration to regenerate this cert.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Issued {
    certificate_pem: String,
    ca_certificate_id: String,
}

impl Issued {
    pub(super) fn pem(&self) -> &str {
        &self.certificate_pem
    }

    pub(super) fn id(&self) -> Result<String, Response> {
        Ok(read_leaf(&self.certificate_pem)
            .ok_or_else(invalid_certificate)?
            .id)
    }

    pub(super) fn expiry(&self, now: u64) -> Result<(String, u64), Response> {
        let Leaf { id, validity } =
            read_leaf(&self.certificate_pem).ok_or_else(invalid_certificate)?;
        if !validity.contains(now) {
            return Err(invalid_certificate());
        }
        Ok((
            id,
            u64::try_from(validity.not_after).map_err(|_| invalid_certificate())?,
        ))
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct IssuedResponse<A, I, P> {
    #[serde(skip_serializing_if = "Option::is_none")]
    certificate_arn: Option<A>,
    certificate_id: I,
    certificate_pem: P,
    #[serde(skip_serializing_if = "Option::is_none")]
    expiration: Option<u64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CertificateSummary<'a> {
    certificate_arn: &'a str,
    certificate_id: &'a str,
    certificate_mode: &'static str,
    creation_date: u64,
    status: Status,
}

impl<'a> CertificateSummary<'a> {
    fn new(id: &'a str, record: &'a Certificate) -> Self {
        Self {
            certificate_arn: &record.arn,
            certificate_id: id,
            certificate_mode: record.mode().name(),
            creation_date: record.created,
            status: record.status,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CertificateDescription<'a> {
    #[serde(flatten)]
    certificate: CertificateSummary<'a>,
    #[serde(rename = "caCertificateId", skip_serializing_if = "Option::is_none")]
    ca_certificate_id: Option<&'a str>,
    certificate_pem: &'a str,
    owned_by: &'a str,
    last_modified_date: u64,
    customer_version: u64,
    validity: Validity,
}

// Intentionally not Debug, Clone or serializable: kept only inside the authenticated HTTP request.
pub struct TransientKeyPair {
    certificate_id: String,
    key: Rsa<openssl::pkey::Private>,
}

impl TransientKeyPair {
    pub(super) fn private_pem(&self, id: &str) -> Option<Zeroizing<Vec<u8>>> {
        if id != self.certificate_id {
            return None;
        }
        Some(Zeroizing::new(self.key.private_key_to_pem().ok()?))
    }

    /// Only call with the result of the proven commit for the same request. An error is
    /// returned untouched; a successful response for another certificate never receives the key.
    pub fn complete(self, mut response: Response) -> Response {
        if response.status != 200 {
            return response;
        }
        let completed = (|| {
            let issued: IssuedResponse<&str, &str, String> =
                serde_json::from_slice(&response.body).ok()?;
            let key = self.private_pem(issued.certificate_id)?;
            let public = self.key.public_key_to_pem().ok()?;
            #[derive(Serialize)]
            struct KeyPair<'a> {
                #[serde(rename = "PublicKey")]
                public: &'a str,
                #[serde(rename = "PrivateKey")]
                private: &'a str,
            }
            #[derive(Serialize)]
            #[serde(rename_all = "camelCase")]
            struct KeyReply<'a> {
                #[serde(flatten)]
                issued: IssuedResponse<&'a str, &'a str, String>,
                key_pair: KeyPair<'a>,
            }
            serde_json::to_vec(&KeyReply {
                issued,
                key_pair: KeyPair {
                    public: std::str::from_utf8(&public).ok()?,
                    private: std::str::from_utf8(&key).ok()?,
                },
            })
            .ok()
        })();
        let Some(body) = completed else {
            return Response::error(
                500,
                "InternalFailureException",
                "could not construct the certificate key response",
            );
        };
        response
            .headers
            .insert("cache-control".into(), "no-store".into());
        response.body = body;
        response
    }
}

/// Sign a CSR or generate a fresh TLS client key. Only `Issued` can be committed.
pub(super) fn prepare_issuance(
    ca: &CertificateAuthority,
    csr: Option<&str>,
    now: u64,
    ttl: Option<u64>,
) -> Result<(Issued, Option<TransientKeyPair>), Response> {
    let (certificate_pem, pair) = if let Some(pem) = csr {
        let (csr, public_key) = read_csr(pem).ok_or_else(|| {
            invalid("expected a valid signed CSR with a supported RSA or NIST EC key")
        })?;
        let (pem, _) = ca
            .issue_for(csr.subject_name(), &public_key, now, ttl)
            .map_err(unavailable)?;
        (pem, None)
    } else {
        let generate = || {
            let key = Rsa::generate(2048)?;
            let public_key = PKey::from_rsa(key.clone())?;
            let mut subject = X509NameBuilder::new()?;
            subject.append_entry_by_nid(Nid::COMMONNAME, "MQExtended IoT Client")?;
            Ok::<_, openssl::error::ErrorStack>((key, public_key, subject.build()))
        };
        let (key, public_key, subject) =
            generate().map_err(|_| unavailable("could not generate a client key pair"))?;
        let (pem, certificate_id) = ca
            .issue_for(&subject, &public_key, now, ttl)
            .map_err(unavailable)?;
        (
            pem,
            Some(TransientKeyPair {
                certificate_id,
                key,
            }),
        )
    };
    Ok((
        Issued {
            certificate_pem,
            ca_certificate_id: ca.id.clone(),
        },
        pair,
    ))
}

/// Run after REST authentication/authorization and before proposing the command. CA
/// loading and the issuance work should run outside the replicated state machine.
/// For key generation, the caller must use a protected transport and keep the result
/// local to the authenticated HTTP response; never move it into the broker command.
pub fn prepare(
    r: &mut Request,
    ca: Option<&CertificateAuthority>,
) -> Result<Option<TransientKeyPair>, Response> {
    match r.action.as_str() {
        "CreateCertificateFromCsr" | "CreateKeysAndCertificate" => {
            let ca = ca.ok_or_else(|| {
                unavailable("certificate issuance requires a configured local CA")
            })?;
            validate_queries(r, &["setAsActive"])?;
            boolean(r, "setAsActive")?;
            let csr = if r.action == "CreateCertificateFromCsr" {
                Some(json_body::<CsrBody>(r)?.certificate_signing_request)
            } else {
                if !r.body.is_empty() && !json_body::<BTreeMap<String, Value>>(r)?.is_empty() {
                    return Err(invalid("this operation does not accept request fields"));
                }
                None
            };
            let (issued, key) = prepare_issuance(ca, csr.as_deref(), r.now, None)?;
            r.body = serde_json::to_vec(&issued).expect("the issuance payload is serializable");
            Ok(key)
        }
        "RegisterCertificateWithoutCA" => {
            validate_queries(r, &[])?;
            let body: RegisterBody = json_body(r)?;
            register_status(&body)?;
            let leaf = read_leaf(&body.certificate_pem).ok_or_else(invalid_certificate)?;
            if !leaf.validity.contains(r.now) {
                return Err(invalid_certificate());
            }
            // Keep only the validated single public PEM block; never retain the original JSON.
            // read_leaf rejects extra PEM blocks and any text on the delimiter lines.
            r.body = serde_json::to_vec(&body).expect("the registration payload is serializable");
            Ok(None)
        }
        "ListCertificates" => {
            no_body(r)?;
            list_params(r)?;
            Ok(None)
        }
        "DescribeCertificate" | "UpdateCertificate" | "DeleteCertificate" => {
            no_body(r)?;
            request_id(r)?;
            match r.action.as_str() {
                "UpdateCertificate" => {
                    update_status(r)?;
                }
                "DeleteCertificate" => {
                    delete_params(r)?;
                }
                _ => validate_queries(r, &[])?,
            }
            Ok(None)
        }
        _ => ca::prepare(r).map(|()| None),
    }
}

impl Store {
    fn remaining_identity_capacity(&self) -> usize {
        MAX_CERTIFICATE_IDENTITIES.saturating_sub(self.certificates.len())
    }

    fn valid_for_registration(&self, validity: Validity, now: u64) -> bool {
        validity.not_after > self.revocation_floor && validity.contains(now)
    }

    fn prune_revocations(&mut self, now: u64) {
        let now = i64::try_from(now)
            .unwrap_or(i64::MAX)
            .max(self.revocation_floor);
        for _ in 0..MAX_REVOCATION_PRUNE_PER_WRITE {
            if self
                .revoked_by_expiry
                .first()
                .is_none_or(|(expiry, _)| *expiry > now)
            {
                break;
            }
            let (expiry, id) = self.revoked_by_expiry.pop_first().expect("checked expiry");
            // The DER cannot become usable again even if a later request's clock rewinds.
            self.revocation_floor = self.revocation_floor.max(expiry);
            self.revoked.remove(&id);
        }
    }

    fn check_registration_capacity(&self, pem_len: usize) -> Result<(), Response> {
        if self.remaining_identity_capacity() == 0
            || self.pem_bytes.saturating_add(pem_len) > MAX_CERTIFICATE_PEM_BYTES
        {
            return Err(certificate_limit());
        }
        Ok(())
    }

    fn issuer_certificates(&self, r: &Request, issuer: &str) -> Option<&CreationOrder> {
        self.by_issuer.get(issuer)?.get(&r.region)?.get(&r.account)
    }

    fn insert_record(&mut self, id: String, record: Certificate) {
        self.prune_revocations(record.created);
        self.pem_bytes += record.pem.len();
        index_issuer(&mut self.by_issuer, &id, &record);
        self.created.insert((record.created, id.clone()));
        self.certificates.insert(id, record);
    }

    fn remove_record(&mut self, id: &str) -> Option<(String, Certificate)> {
        let (id, record) = self.certificates.remove_entry(id)?;
        self.pem_bytes -= record.pem.len();
        let key = (record.created, id);
        self.created.remove(&key);
        if let Some(issuer) = &record.issuer_id
            && let Some(regions) = self.by_issuer.get_mut(issuer)
            && let Some(accounts) = regions.get_mut(&record.region)
            && let Some(certificates) = accounts.get_mut(&record.account)
        {
            certificates.remove(&key);
            if certificates.is_empty() {
                accounts.remove(&record.account);
            }
            if accounts.is_empty() {
                regions.remove(&record.region);
            }
            if regions.is_empty() {
                self.by_issuer.remove(issuer);
            }
        }
        Some((key.1, record))
    }

    pub fn apply(&mut self, r: &Request, _: &mut Vec<Event>) -> Response {
        self.apply_inner(r).unwrap_or_else(|response| response)
    }

    fn apply_inner(&mut self, r: &Request) -> Result<Response, Response> {
        match r.action.as_str() {
            "CreateCertificateFromCsr" | "CreateKeysAndCertificate" => {
                validate_queries(r, &["setAsActive"])?;
                let status = if boolean(r, "setAsActive")? {
                    Status::Active
                } else {
                    Status::Inactive
                };
                let body: Issued = json_body(r)?;
                if !valid_id(&body.ca_certificate_id) {
                    return Err(invalid("invalid prepared certificate issuer"));
                }
                self.insert(
                    r,
                    body.certificate_pem,
                    Some(body.ca_certificate_id),
                    status,
                )
            }
            "RegisterCertificateWithoutCA" => {
                validate_queries(r, &[])?;
                let body: RegisterBody = json_body(r)?;
                let status = register_status(&body)?;
                self.insert(r, body.certificate_pem, None, status)
            }
            "ListCertificates" | "ListCertificatesByCA" => self.list(r),
            "DescribeCertificate" => {
                validate_queries(r, &[])?;
                let id = request_id(r)?;
                let (id, record) = self
                    .certificates
                    .get_key_value(id)
                    .filter(|(_, cert)| cert.in_scope(r))
                    .ok_or_else(not_found)?;
                #[derive(Serialize)]
                #[serde(rename_all = "camelCase")]
                struct DescriptionReply<'a> {
                    certificate_description: CertificateDescription<'a>,
                }
                Ok(json_response(&DescriptionReply {
                    certificate_description: CertificateDescription {
                        certificate: CertificateSummary::new(id, record),
                        ca_certificate_id: record.issuer_id.as_deref(),
                        certificate_pem: &record.pem,
                        owned_by: &record.account,
                        last_modified_date: record.updated,
                        customer_version: record.version,
                        validity: record.validity,
                    },
                }))
            }
            "UpdateCertificate" => {
                let new_status = update_status(r)?;
                let id = request_id(r)?;
                let record = self
                    .certificates
                    .get_mut(id)
                    .filter(|cert| cert.in_scope(r))
                    .ok_or_else(not_found)?;
                if record.status == new_status {
                    return Ok(Response::empty(200));
                }
                if record.status == Status::Revoked {
                    return Err(state_error("a revoked certificate cannot change status"));
                }
                if record.status == Status::PendingActivation && !record.jitr_pending() {
                    return Err(state_error(
                        "a pending certificate requires successful fleet registration",
                    ));
                }
                if new_status == Status::Active && !record.validity.contains(r.now) {
                    return Err(state_error("the certificate is not currently valid"));
                }
                if record.jitr_pending() {
                    jitr::release(&mut self.jitr_pending, record.issuer_id.as_deref());
                }
                record.status = new_status;
                record.updated = record.updated.max(r.now);
                record.version = record.version.saturating_add(1);
                self.prune_revocations(r.now);
                Ok(Response::empty(200))
            }
            "DeleteCertificate" => {
                delete_params(r)?;
                let id = request_id(r)?;
                let record = self
                    .certificates
                    .get(id)
                    .filter(|cert| cert.in_scope(r))
                    .ok_or_else(not_found)?;
                if record.status == Status::Active {
                    return Err(state_error("deactivate the certificate before deleting it"));
                }
                // The outer store checks policy and thing attachments atomically with deletion.
                let (id, record) = self.remove_record(id).expect("validated certificate ID");
                if record.jitr_pending() {
                    jitr::release(&mut self.jitr_pending, record.issuer_id.as_deref());
                }
                if record.status == Status::Revoked {
                    let expires = record.validity.not_after;
                    self.revoked.insert(id.clone(), expires);
                    self.revoked_by_expiry.insert((expires, id));
                }
                self.prune_revocations(r.now);
                Ok(Response::empty(200))
            }
            _ => self.apply_ca(r),
        }
    }

    pub fn certificate_arn(&self, id: &str) -> Option<&str> {
        self.certificates.get(id).map(|cert| cert.arn.as_str())
    }

    pub(super) fn pending_arn(&self, arn: &str) -> bool {
        arn.rsplit_once('/')
            .and_then(|(_, id)| self.certificates.get(id))
            .is_some_and(|c| {
                c.arn == arn && c.status == Status::PendingActivation && !c.jitr_pending()
            })
    }

    pub fn contains_arn(&self, arn: &str) -> bool {
        arn.rsplit_once('/')
            .and_then(|(_, id)| self.certificate_arn(id))
            == Some(arn)
    }

    pub fn active(&self, id: &str, now: u64) -> bool {
        self.certificates
            .get(id)
            .is_some_and(|cert| cert.active(now))
    }

    pub(super) fn active_arn(&self, arn: &str, now: u64) -> bool {
        arn.rsplit_once('/')
            .and_then(|(_, id)| self.certificates.get(id))
            .is_some_and(|cert| cert.arn == arn && cert.active(now))
    }

    pub(super) fn requires_sni(&self, id: &str) -> bool {
        self.certificates
            .get(id)
            .is_some_and(|cert| cert.mode() == Mode::SniOnly)
    }

    /// Use only the authenticated end-entity DER from a TLS handshake that proved key possession.
    pub fn active_certificate_id(&self, der: &[u8], now: u64) -> Option<&str> {
        let mut id = [0; 64];
        hex::encode_to_slice(sha256(der), &mut id).ok()?;
        let (id, record) = self
            .certificates
            .get_key_value(std::str::from_utf8(&id).ok()?)?;
        record.active(now).then_some(id.as_str())
    }

    fn insert(
        &mut self,
        r: &Request,
        pem: String,
        issuer_id: Option<String>,
        status: Status,
    ) -> Result<Response, Response> {
        let leaf = read_leaf(&pem).ok_or_else(invalid_certificate)?;
        self.insert_leaf(r, pem, issuer_id, status, leaf, None)
    }

    fn insert_leaf(
        &mut self,
        r: &Request,
        pem: String,
        issuer_id: Option<String>,
        status: Status,
        Leaf { id, validity }: Leaf,
        registered_mode: Option<Mode>,
    ) -> Result<Response, Response> {
        if !self.valid_for_registration(validity, r.now) {
            return Err(invalid_certificate());
        }
        if self.revoked.contains_key(&id) {
            return Err(state_error(
                "this certificate was revoked and cannot be re-registered",
            ));
        }
        if let Some(old) = self.certificates.get(&id) {
            return Err(already_registered(&id, &old.arn));
        }
        self.check_registration_capacity(pem.len())?;
        let arn = format!("arn:aws:iot:{}:{}:cert/{id}", r.region, r.account);
        let reply = if issuer_id.is_some() && registered_mode.is_none() {
            json_response(&IssuedResponse {
                certificate_arn: Some(&arn),
                certificate_id: &id,
                certificate_pem: &pem,
                expiration: None,
            })
        } else {
            Response::json(200, json!({"certificateArn": arn, "certificateId": id}))
        };
        self.insert_record(
            id,
            Certificate {
                arn,
                pem,
                issuer_id,
                account: r.account.clone(),
                region: r.region.clone(),
                status,
                created: r.now,
                updated: r.now,
                version: 1,
                validity,
                registered_mode,
                tags: BTreeMap::new(),
            },
        );
        Ok(reply)
    }

    pub(super) fn insert_pending(
        &mut self,
        r: &Request,
        issue: Issued,
    ) -> Result<Response, Response> {
        self.insert(
            r,
            issue.certificate_pem,
            Some(issue.ca_certificate_id),
            Status::PendingActivation,
        )
    }

    pub(super) fn insert_enrolled(
        &mut self,
        r: &Request,
        issue: Issued,
        active: bool,
    ) -> Result<(), Response> {
        self.insert(
            r,
            issue.certificate_pem,
            Some(issue.ca_certificate_id),
            if active {
                Status::Active
            } else {
                Status::Inactive
            },
        )?;
        Ok(())
    }

    pub(super) fn validate_enrollment(
        &self,
        r: &Request,
        id: &str,
        pending: bool,
    ) -> Result<&str, Response> {
        let expected = if pending {
            Status::PendingActivation
        } else {
            Status::Inactive
        };
        let cert = self
            .certificates
            .get(id)
            .filter(|c| c.in_scope(r))
            .ok_or_else(not_found)?;
        if cert.status != expected || cert.jitr_pending() || !cert.validity.contains(r.now) {
            return Err(state_error(
                "certificate is not valid and eligible for enrollment",
            ));
        }
        Ok(&cert.pem)
    }

    pub(super) fn finish_enrollment(&mut self, r: &Request, id: &str, active: bool) {
        let cert = self
            .certificates
            .get_mut(id)
            .expect("validated enrollment certificate");
        cert.status = if active {
            Status::Active
        } else {
            Status::Inactive
        };
        cert.updated = cert.updated.max(r.now);
        cert.version = cert.version.saturating_add(1);
    }

    pub(super) fn remove_pending(&mut self, id: &str) {
        if self
            .certificates
            .get(id)
            .is_some_and(|r| r.status == Status::PendingActivation && !r.jitr_pending())
        {
            self.remove_record(id);
        }
    }

    fn list(&self, r: &Request) -> Result<Response, Response> {
        no_body(r)?;
        let list = list_params(r)?;
        let empty = CreationOrder::new();
        let created = if r.action == "ListCertificatesByCA" {
            self.issuer_certificates(r, request_id(r)?)
                .unwrap_or(&empty)
        } else {
            &self.created
        };
        Ok(list.response(created, |(_, id)| {
            let cert = self.certificates.get(id).filter(|cert| cert.in_scope(r))?;
            Some(CertificateSummary::new(id, cert))
        }))
    }
}

struct CertificatePage {
    size: usize,
    asc: bool,
    cursor: Option<(u64, String)>,
    scope: Option<[u8; 32]>,
}

impl CertificatePage {
    fn response<'a, T: Serialize>(
        self,
        created: &'a BTreeSet<(u64, String)>,
        summary: impl FnMut(&'a (u64, String)) -> Option<T>,
    ) -> Response {
        let (lower, upper) = match (self.asc, self.cursor) {
            (true, Some(cursor)) => (Excluded(cursor), Unbounded),
            (false, Some(cursor)) => (Unbounded, Excluded(cursor)),
            (_, None) => (Unbounded, Unbounded),
        };
        let rows = created.range((lower, upper));
        if self.asc {
            Self::page(rows, summary, self.size, true, self.scope.as_ref())
        } else {
            Self::page(rows.rev(), summary, self.size, false, self.scope.as_ref())
        }
    }

    fn page<'a, T: Serialize>(
        rows: impl Iterator<Item = &'a (u64, String)>,
        mut summary: impl FnMut(&'a (u64, String)) -> Option<T>,
        size: usize,
        asc: bool,
        scope: Option<&[u8; 32]>,
    ) -> Response {
        let mut rows = rows.filter_map(|key| summary(key).map(|row| (key, row)));
        let mut page = Vec::with_capacity(size);
        let mut last = None;
        for (key, summary) in rows.by_ref().take(size) {
            page.push(summary);
            last = Some(key);
        }
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct ListReply<T> {
            certificates: Vec<T>,
            #[serde(skip_serializing_if = "Option::is_none")]
            next_marker: Option<String>,
        }
        let next_marker = last
            .filter(|_| rows.next().is_some())
            .map(|last| encode_marker(asc, scope, last));
        json_response(&ListReply {
            certificates: page,
            next_marker,
        })
    }
}

fn list_params(r: &Request) -> Result<CertificatePage, Response> {
    let scope = match r.action.as_str() {
        "ListCACertificates" => {
            validate_queries(
                r,
                &["pageSize", "isAscendingOrder", "marker", "templateName"],
            )?;
            let template = r.query.get("templateName").map_or("", String::as_str);
            if r.query.contains_key("templateName")
                && (template.is_empty()
                    || template.len() > 36
                    || !template
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')))
            {
                return Err(invalid("invalid provisioning template name"));
            }
            Some(marker_scope(r, template))
        }
        "ListCertificatesByCA" => {
            validate_queries(r, &["pageSize", "isAscendingOrder", "marker"])?;
            Some(marker_scope(r, request_id(r)?))
        }
        _ => {
            validate_queries(r, &["pageSize", "isAscendingOrder", "marker"])?;
            None
        }
    };
    let size = r
        .query
        .get("pageSize")
        .map_or(Some(25), |size| size.parse().ok())
        .filter(|size| (1..=250).contains(size))
        .ok_or_else(|| invalid("pageSize must be an integer from 1 to 250"))?;
    let asc = boolean(r, "isAscendingOrder")?;
    let cursor = r
        .query
        .get("marker")
        .map(|marker| decode_marker(asc, scope.as_ref(), marker))
        .transpose()?;
    Ok(CertificatePage {
        size,
        asc,
        cursor,
        scope,
    })
}

fn marker_scope(r: &Request, filter: &str) -> [u8; 32] {
    let mut hash = Sha256::new();
    for part in [
        r.action.as_str(),
        r.region.as_str(),
        r.account.as_str(),
        filter,
    ] {
        hash.update(part.as_bytes());
        hash.update(b"\0");
    }
    hash.finish()
}

fn encode_marker(asc: bool, scope: Option<&[u8; 32]>, (created, id): &(u64, String)) -> String {
    let mut marker = [0; 105];
    marker[0] = u8::from(asc);
    marker[1..9].copy_from_slice(&created.to_be_bytes());
    marker[9..73].copy_from_slice(id.as_bytes());
    if let Some(scope) = scope {
        marker[73..].copy_from_slice(scope);
        STANDARD.encode(marker)
    } else {
        STANDARD.encode(&marker[..73])
    }
}

fn decode_marker(
    asc: bool,
    scope: Option<&[u8; 32]>,
    token: &str,
) -> Result<(u64, String), Response> {
    let invalid_marker =
        || invalid("invalid certificate page marker for this action, scope or order");
    let size: usize = if scope.is_some() { 105 } else { 73 };
    if token.len() != size.div_ceil(3) * 4 {
        return Err(invalid_marker());
    }
    let mut marker = [0; 105];
    if STANDARD.decode_slice(token, &mut marker).ok() != Some(size)
        || marker[0] != u8::from(asc)
        || scope.is_some_and(|scope| marker[73..] != scope[..])
    {
        return Err(invalid_marker());
    }
    let id = std::str::from_utf8(&marker[9..73])
        .ok()
        .filter(|id| valid_id(id))
        .ok_or_else(invalid_marker)?;
    let timestamp = u64::from_be_bytes(
        marker[1..9]
            .try_into()
            .expect("marker timestamp is eight bytes"),
    );
    Ok((timestamp, id.to_owned()))
}

fn request_id(r: &Request) -> Result<&str, Response> {
    r.path
        .get(1)
        .map(String::as_str)
        .filter(|id| valid_id(id))
        .ok_or_else(|| invalid("certificateId must be 64 hexadecimal characters"))
}

pub(super) fn valid_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

fn register_status(body: &RegisterBody) -> Result<Status, Response> {
    body.status
        .as_deref()
        .map_or(Ok(Status::Inactive), Status::parse)
}

fn update_status(r: &Request) -> Result<Status, Response> {
    validate_queries(r, &["newStatus"])?;
    Status::parse(
        r.query
            .get("newStatus")
            .ok_or_else(|| invalid("newStatus is required"))?,
    )
}

fn delete_params(r: &Request) -> Result<(), Response> {
    validate_queries(r, &["forceDelete"])?;
    boolean(r, "forceDelete").map(|_| ())
}

fn json_body<T: serde::de::DeserializeOwned>(r: &Request) -> Result<T, Response> {
    serde_json::from_slice(&r.body).map_err(|_| invalid("invalid certificate request body"))
}

fn no_body(r: &Request) -> Result<(), Response> {
    if r.body.is_empty() {
        Ok(())
    } else {
        Err(invalid("this operation does not accept a request body"))
    }
}

fn validate_queries(r: &Request, allowed: &[&str]) -> Result<(), Response> {
    if r.query.keys().all(|key| allowed.contains(&key.as_str())) {
        Ok(())
    } else {
        Err(invalid("unexpected certificate request query parameter"))
    }
}

fn boolean(r: &Request, key: &str) -> Result<bool, Response> {
    match r.query.get(key).map(String::as_str) {
        None | Some("false") => Ok(false),
        Some("true") => Ok(true),
        _ => Err(invalid("invalid boolean query parameter")),
    }
}

fn json_response(body: &impl Serialize) -> Response {
    Response {
        status: 200,
        body: serde_json::to_vec(body).expect("certificate response is serializable"),
        headers: BTreeMap::from([("content-type".into(), "application/json".into())]),
    }
}

fn already_registered(id: &str, arn: &str) -> Response {
    let mut response = Response::json(
        409,
        json!({
            "message": "the certificate is already registered",
            "resourceId": id,
            "resourceArn": arn,
        }),
    );
    response.headers.insert(
        "x-amzn-errortype".into(),
        "ResourceAlreadyExistsException".into(),
    );
    response
}

fn invalid(message: &str) -> Response {
    Response::error(400, "InvalidRequestException", message)
}

fn invalid_certificate() -> Response {
    Response::error(
        400,
        "CertificateValidationException",
        "expected a valid, current PEM client certificate with a supported key and signature",
    )
}

fn state_error(message: &str) -> Response {
    Response::error(406, "CertificateStateException", message)
}

fn certificate_limit() -> Response {
    Response::error(
        410,
        "LimitExceededException",
        "The certificate identity or PEM storage quota is exhausted",
    )
}

fn not_found() -> Response {
    Response::error(404, "ResourceNotFoundException", "certificate not found")
}

fn unavailable(message: &str) -> Response {
    Response::error(503, "ServiceUnavailableException", message)
}

#[cfg(test)]
mod tests;
