//! Just-in-time registration records from a verified direct MQTT TLS listener.

use openssl::{sha::sha256, x509::X509};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{
    Certificate, Mode, RegistrationConfig, Status, Store, Validity, crypto::device_profile,
    invalid_certificate, valid_id,
};
use crate::{
    Event, Request, Response,
    provisioning::{Roles, Service},
};

const MAX_PENDING_PER_CA: u32 = 64;
const MAX_LEAF_DER_BYTES: usize = 4_096;
const TOPIC_PREFIX: &str = "$aws/events/certificates/registered/";

/// A local decision is advisory: only the replicated transaction may enroll.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    Active,
    Candidate,
    Denied,
}

/// Internal command payload. Only a full, directly terminated mTLS handshake on
/// a pinned JITR listener may supply it. No MQTT or REST input creates this command.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Attempt {
    pub ca_id: String,
    pub leaf_der: Vec<u8>,
    pub(crate) provisioning: Option<(Roles, [u8; 16])>,
}

impl Attempt {
    pub fn new(ca_id: &str, leaf_der: &[u8], provisioning: Option<&Service>) -> Self {
        Self {
            ca_id: ca_id.into(),
            leaf_der: leaf_der.into(),
            provisioning: provisioning
                .map(|service| (service.roles().clone(), uuid::Uuid::new_v4().into_bytes())),
        }
    }
}

/// Reconstructed at apply from a verified leaf and the exact registered issuer.
pub(crate) struct Verified {
    id: [u8; 64],
    ca_id: String,
    pub(crate) leaf: X509,
    validity: Validity,
    mode: Mode,
}

impl Verified {
    pub(crate) fn id(&self) -> &str {
        as_id(&self.id)
    }

    pub(crate) fn ca_id(&self) -> &str {
        &self.ca_id
    }
}

pub fn event_topic(topic: &str) -> bool {
    topic.strip_prefix(TOPIC_PREFIX).is_some_and(valid_id)
}

impl Store {
    pub(crate) fn jitr_admission(
        &self,
        ca_id: &str,
        der: &[u8],
        now: u64,
        region: &str,
        account: &str,
    ) -> Admission {
        // The general registered-certificate path permits larger leaves. Only
        // submissions for previously unknown certificates use the JITR cap.
        let id = fingerprint(der);
        if let Some(cert) = self.certificates.get(as_id(&id)) {
            return if cert.region == region && cert.account == account && cert.active(now) {
                Admission::Active
            } else {
                Admission::Denied
            };
        }
        if der.len() <= MAX_LEAF_DER_BYTES
            && self.jitr_eligible(ca_id, as_id(&id), now, region, account)
        {
            Admission::Candidate
        } else {
            Admission::Denied
        }
    }

    fn jitr_eligible(&self, ca_id: &str, id: &str, now: u64, region: &str, account: &str) -> bool {
        if self.remaining_identity_capacity() == 0 {
            return false;
        }
        (self.authorities.registration(ca_id).is_some()
            || self.jitr_pending.get(ca_id).copied().unwrap_or_default() < MAX_PENDING_PER_CA)
            && !self.revoked.contains_key(id)
            && self.authorities.jitr_eligible(ca_id, region, account, now)
    }

    pub(crate) fn jitp_registration(&self, ca_id: &str) -> Option<&RegistrationConfig> {
        self.authorities.registration(ca_id)
    }

    pub(crate) fn verify_jitr(
        &self,
        ca_id: String,
        leaf_der: &[u8],
        now: u64,
        region: &str,
        account: &str,
    ) -> Option<Verified> {
        if leaf_der.len() > MAX_LEAF_DER_BYTES || !valid_id(&ca_id) {
            return None;
        }
        let hash = fingerprint(leaf_der);
        let id = as_id(&hash);
        if self.certificates.contains_key(id)
            || !self.jitr_eligible(&ca_id, id, now, region, account)
        {
            return None;
        }

        // One exact registered issuer, no candidate search or submitted trust
        // material. Check the same SHA-256-pinned issuer used by the TLS trust
        // store, requiring it to have signed the leaf directly at this time.
        let (validity, leaf) = device_profile(leaf_der)?;
        if !self.valid_for_registration(validity, now) {
            return None;
        }
        let mode = self
            .authorities
            .jitr_issuer(&ca_id, region, account, now, &leaf)?;
        Some(Verified {
            id: hash,
            ca_id,
            leaf,
            validity,
            mode,
        })
    }

    pub(crate) fn register_jitr(
        &mut self,
        verified: Verified,
        now: u64,
        region: &str,
        account: &str,
    ) -> Option<Event> {
        let ca_id = &verified.ca_id;
        if self.authorities.registration(ca_id).is_some() {
            return None;
        }
        let id = verified.id();
        let timestamp = now.saturating_mul(1_000);
        let event = Event {
            topic: format!("{TOPIC_PREFIX}{ca_id}"),
            payload: json!({
                "certificateId": id,
                "caCertificateId": ca_id,
                "certificateStatus": "PENDING_ACTIVATION",
                "awsAccountId": account,
                "timestamp": timestamp,
                "certificateRegistrationTimestamp": timestamp.to_string(),
            })
            .to_string()
            .into_bytes(),
            qos: 1,
            retain: false,
        };
        self.insert_verified(verified, Status::PendingActivation, now, region, account)
            .ok()?;
        Some(event)
    }

    pub(crate) fn insert_jitp(&mut self, r: &Request, verified: Verified) -> Result<(), Response> {
        self.insert_verified(verified, Status::Active, r.now, &r.region, &r.account)
    }

    fn insert_verified(
        &mut self,
        verified: Verified,
        status: Status,
        now: u64,
        region: &str,
        account: &str,
    ) -> Result<(), Response> {
        let id = verified.id().to_owned();
        let Verified {
            ca_id,
            leaf,
            validity,
            mode,
            ..
        } = verified;
        let pem = String::from_utf8(leaf.to_pem().map_err(|_| invalid_certificate())?)
            .map_err(|_| invalid_certificate())?;
        self.check_registration_capacity(pem.len())?;
        if status == Status::PendingActivation {
            *self.jitr_pending.entry(ca_id.clone()).or_default() += 1;
        }
        let arn = format!("arn:aws:iot:{region}:{account}:cert/{id}");
        self.insert_record(
            id,
            Certificate {
                arn,
                pem,
                issuer_id: Some(ca_id),
                account: account.into(),
                region: region.into(),
                status,
                created: now,
                updated: now,
                version: 1,
                validity,
                registered_mode: Some(mode),
                tags: Default::default(),
            },
        );
        Ok(())
    }
}

pub(super) fn release(pending: &mut std::collections::BTreeMap<String, u32>, ca_id: Option<&str>) {
    let Some(ca_id) = ca_id else { return };
    if let Some(count) = pending.get_mut(ca_id) {
        *count -= 1;
        if *count == 0 {
            pending.remove(ca_id);
        }
    }
}

fn fingerprint(der: &[u8]) -> [u8; 64] {
    let mut id = [0; 64];
    hex::encode_to_slice(sha256(der), &mut id).expect("SHA-256 hexadecimal length");
    id
}

fn as_id(hex: &[u8; 64]) -> &str {
    std::str::from_utf8(hex).expect("hexadecimal is ASCII")
}
