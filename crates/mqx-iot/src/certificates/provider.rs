use openssl::{
    pkey::{PKey, Public},
    x509::X509Req,
};
use serde::{Deserialize, Serialize};

use super::{
    Issued, Store,
    crypto::{RegisteredCa, read_ca, read_csr, read_provider_device, verify_registered_child},
    invalid, unavailable,
};
use crate::{Request, Response};

/// Validated proof of possession, held only by the ingress that calls the provider.
pub struct ProviderCsr {
    csr: X509Req,
    key: PKey<Public>,
}

impl ProviderCsr {
    pub fn parse(pem: &str) -> Result<Self, Response> {
        let (csr, key) = read_csr(pem).ok_or_else(|| {
            invalid("expected a valid signed CSR with a supported RSA or NIST EC key")
        })?;
        Ok(Self { csr, key })
    }
}

/// Public, locally pinned direct issuer. Separate from the Lambda endpoint's TLS trust.
pub struct ProviderTrust {
    issuer: RegisteredCa,
    max_validity_seconds: u64,
}

impl ProviderTrust {
    pub fn from_pem(pem: &str, max_validity_seconds: u64) -> Result<Self, &'static str> {
        if !(1..=315_360_000).contains(&max_validity_seconds) {
            return Err(
                "Certificate provider max_validity_seconds must be between 1 and 315360000",
            );
        }
        let issuer =
            read_ca(pem).ok_or("Expected one supported PEM certificate provider signing CA")?;
        Ok(Self {
            issuer,
            max_validity_seconds,
        })
    }

    pub fn verify(
        &self,
        csr: &ProviderCsr,
        certificate_pem: String,
        request_time: u64,
        now: u64,
    ) -> Result<ProviderIssue, Response> {
        let invalid = || unavailable("Certificate provider returned an invalid client certificate");
        let (validity, leaf) = read_provider_device(&certificate_pem).ok_or_else(invalid)?;
        let lifetime = validity.not_after.abs_diff(validity.not_before);
        if !validity.contains(request_time)
            || !validity.contains(now)
            || lifetime > self.max_validity_seconds
            || validity.not_before < self.issuer.validity.not_before
            || validity.not_after > self.issuer.validity.not_after
            || !leaf
                .public_key()
                .map_err(|_| invalid())?
                .public_eq(&csr.key)
            || !leaf
                .subject_name()
                .try_cmp(csr.csr.subject_name())
                .map_err(|_| invalid())?
                .is_eq()
            || !verify_registered_child(&self.issuer.certificate, &leaf, now, true)
        {
            return Err(invalid());
        }
        Ok(ProviderIssue(Issued {
            certificate_pem,
            ca_certificate_id: self.issuer.id.clone(),
        }))
    }
}

/// Only validated public certificate material crosses the state-machine boundary.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(transparent)]
pub struct ProviderIssue(Issued);

impl ProviderIssue {
    pub(crate) fn pem(&self) -> &str {
        self.0.pem()
    }

    pub(crate) fn id(&self) -> Result<String, Response> {
        self.0.id()
    }

    pub(crate) fn expiry(&self, now: u64) -> Result<(String, u64), Response> {
        self.0.expiry(now)
    }
}

impl Store {
    pub(crate) fn insert_pending_provider(
        &mut self,
        r: &Request,
        issue: ProviderIssue,
    ) -> Result<Response, Response> {
        self.insert_pending(r, issue.0)
    }
}

#[cfg(test)]
mod tests;
