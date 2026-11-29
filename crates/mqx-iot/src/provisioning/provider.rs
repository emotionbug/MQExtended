use serde::{Deserialize, Serialize};

use super::{
    Device, DeviceAction, MAX_PAYLOAD, Result, Secrets, Service, Token, Topic, denied, invalid,
};
use crate::{
    Request, Response,
    certificate_provider::Definition,
    certificates::{self, Issued, ProviderIssue},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) enum Issuance {
    Local {
        issued: Issued,
        csr: bool,
    },
    Provider {
        definition: Definition,
        issued: ProviderIssue,
    },
}

impl Issuance {
    pub(super) fn matches_provider(&self, current: Option<&Definition>) -> bool {
        match self {
            Self::Local { csr: true, .. } => current.is_none(),
            Self::Local { csr: false, .. } => true,
            Self::Provider { definition, .. } => current == Some(definition),
        }
    }

    pub(super) fn expiry(&self, now: u64) -> Result<(String, u64)> {
        match self {
            Self::Local { issued, .. } => issued.expiry(now),
            Self::Provider { issued, .. } => issued.expiry(now),
        }
    }

    pub(super) fn insert(
        self,
        store: &mut certificates::Store,
        request: &Request,
    ) -> Result<Response> {
        match self {
            Self::Local { issued, .. } => store.insert_pending(request, issued),
            Self::Provider { issued, .. } => store.insert_pending_provider(request, issued),
        }
    }
}

impl Service {
    /// Validate the wire envelope and extract the CSR text for the provider.
    /// The provider never receives the MQTT packet, ownership token, or private key.
    pub fn mqtt_provider_csr(&self, topic: &Topic<'_>, body: &[u8]) -> Result<String> {
        let Topic::Create { format, csr: true } = topic else {
            return Err(invalid(
                "Only Fleet Provisioning CSRs can use a certificate provider",
            ));
        };
        if body.len() > MAX_PAYLOAD {
            return Err(invalid("provisioning request exceeds the payload limit"));
        }
        super::csr_payload(*format, body)
    }

    /// Only trusted transport code calls this with evidence from its provider.
    /// The committed request includes the exact provider revision, not its credentials.
    pub fn prepare_provider_issue(
        &self,
        target: &str,
        definition: Definition,
        issued: ProviderIssue,
    ) -> Result<(Device, Secrets)> {
        let id = super::bootstrap_arn(target)
            .and_then(|arn| arn.rsplit_once('/'))
            .ok_or_else(denied)?
            .1;
        if issued.pem().len() > MAX_PAYLOAD / 2 {
            return Err(invalid(
                "The provider certificate exceeds the Fleet MQTT response limit",
            ));
        }
        let token = Token::generate()?;
        let cert_id = issued.id()?;
        let device = Device {
            action: DeviceAction::Issue(Issuance::Provider { definition, issued }, token.digest()),
            static_templates: self.claim_certificates.get(id).cloned(),
            roles: self.roles.clone(),
        };
        Ok((
            device,
            Secrets {
                token,
                pair: None,
                cert_id,
            },
        ))
    }
}
