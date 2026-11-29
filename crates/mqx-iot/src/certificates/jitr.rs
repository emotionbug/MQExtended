//! Just-in-time registration records from a verified direct MQTT TLS listener.

use openssl::sha::sha256;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{Certificate, Status, Store, crypto::device_profile, valid_id};
use crate::Event;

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
        self.jitr_pending.get(ca_id).copied().unwrap_or_default() < MAX_PENDING_PER_CA
            && !self.revoked.contains(id)
            && self.authorities.jitr_eligible(ca_id, region, account, now)
    }

    pub(crate) fn apply_jitr(
        &mut self,
        Attempt { ca_id, leaf_der }: Attempt,
        now: u64,
        region: &str,
        account: &str,
    ) -> Option<Event> {
        if leaf_der.len() > MAX_LEAF_DER_BYTES || !valid_id(&ca_id) {
            return None;
        }
        let hash = fingerprint(&leaf_der);
        let id = as_id(&hash);
        if self.certificates.contains_key(id)
            || !self.jitr_eligible(&ca_id, id, now, region, account)
        {
            return None;
        }

        // One exact registered issuer, no candidate search or submitted trust
        // material. Check the same SHA-256-pinned issuer used by the TLS trust
        // store, requiring it to have signed the leaf directly at this time.
        let (validity, leaf) = device_profile(&leaf_der)?;
        if !validity.contains(now) {
            return None;
        }
        let mode = self
            .authorities
            .jitr_issuer(&ca_id, region, account, now, &leaf)?;
        let pem = String::from_utf8(leaf.to_pem().ok()?).ok()?;
        let timestamp = now.saturating_mul(1_000);
        let event = Event {
            topic: format!("{TOPIC_PREFIX}{ca_id}"),
            payload: json!({
                "certificateId": id,
                "caCertificateId": &ca_id,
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
        *self.jitr_pending.entry(ca_id.clone()).or_default() += 1;
        self.created.insert((now, id.into()));
        self.certificates.insert(
            id.into(),
            Certificate {
                arn: format!("arn:aws:iot:{region}:{account}:cert/{id}"),
                pem,
                issuer_id: Some(ca_id),
                account: account.into(),
                region: region.into(),
                status: Status::PendingActivation,
                created: now,
                updated: now,
                version: 1,
                validity,
                registered_mode: Some(mode),
                tags: Default::default(),
            },
        );
        Some(event)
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
