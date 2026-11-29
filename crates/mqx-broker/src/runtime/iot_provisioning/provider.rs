use std::{future::Future, pin::Pin};

use mqx_iot::{certificate_provider::Definition, certificates::ProviderIssue};

use super::*;

pub type FleetProviderFuture<'a> =
    Pin<Box<dyn Future<Output = Result<ProviderIssue, Response>> + Send + 'a>>;

/// Operator-approved, transport-local implementation for a selected Fleet CSR issuer.
pub trait IotFleetProvider: std::fmt::Debug + Send + Sync {
    fn issue<'a>(
        &'a self,
        definition: &'a Definition,
        csr: &'a str,
        principal_id: &'a str,
        client_id: &'a str,
        now: u64,
    ) -> FleetProviderFuture<'a>;
}

impl Broker {
    /// Authorize issuance before revealing a verified CSR to a provider. Rechecked at apply.
    pub(crate) fn fleet_default_provider(
        &self,
        lease: &Lease,
        service: &Service,
        from_csr: bool,
    ) -> Result<Option<Definition>, Response> {
        if *self.0.shutdown.borrow()
            || matches!(&self.0.log, Log::Replicated(log) if !log.iot_has_lease())
        {
            return Err(Response::error(
                503,
                "ServiceUnavailableException",
                "Fleet issuance is unavailable",
            ));
        }
        let now = self.now();
        self.read_state(|state| state.fleet_default_provider(lease, service, from_csr, now))
            .ok_or_else(|| {
                crate::iot::forbidden("No enabled provisioning template is available to the claim")
            })
    }
}
