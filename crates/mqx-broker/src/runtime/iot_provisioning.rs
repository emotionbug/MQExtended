mod provider;

pub use provider::{FleetProviderFuture, IotFleetProvider};

use mqx_iot::{
    Response,
    provisioning::{Admin, Device, Service},
};

use super::*;

impl Broker {
    /// Only invoke with the leaf of a locally verified TLS client certificate.
    /// A configured static subject must not fall back to an ordinary identity.
    pub fn iot_bootstrap_target(
        &self,
        der: &[u8],
        has_sni: bool,
        provisioning: &Service,
    ) -> Option<Option<String>> {
        let (region, account) = self.0.config.startup().iot.as_ref()?;
        let id = mqx_iot::provisioning::certificate_id(der);
        let static_subject = provisioning.static_claim(&id);
        let unavailable = *self.0.shutdown.borrow()
            || matches!(&self.0.log, Log::Replicated(log) if !log.iot_has_lease());
        if unavailable {
            return Some(None);
        }
        let now = self.now().as_secs();
        self.read_state(|state| {
            let store = state.iot.as_ref()?;
            if static_subject && !has_sni && store.device_requires_sni(&id) {
                return Some(None);
            }
            let claim = store.fleet_claim_target(&id, static_subject, now, region, account);
            if claim.is_some() || static_subject {
                Some(claim)
            } else {
                None
            }
        })
        .or_else(|| static_subject.then_some(None))
    }

    pub async fn iot_provisioning_request(
        &self,
        admin: Admin,
        policy_target: Option<String>,
    ) -> Result<Response, BrokerError> {
        let (region, account) = self
            .0
            .config
            .startup()
            .iot
            .as_ref()
            .ok_or(BrokerError::IotNamespaceMismatch)?;
        let r = &admin.request;
        if r.mqtt || r.region != *region || r.account != *account {
            return Ok(crate::iot::forbidden(
                "Request is outside the configured AWS IoT scope",
            ));
        }
        let Reply::Iot(response) = self
            .submit(Command::IotProvisionAdmin(Box::new(admin), policy_target))
            .await?
        else {
            unreachable!("fleet provisioning command must return its response");
        };
        Ok(*response)
    }

    pub(crate) async fn fleet_provision(
        &self,
        lease: &Lease,
        id: [u8; 16],
        command: Device,
    ) -> Result<Option<Response>, BrokerError> {
        match self
            .submit(Command::IotProvisionDevice(
                lease.clone(),
                id,
                Box::new(command),
                self.now(),
            ))
            .await?
        {
            Reply::Iot(response) => Ok(Some(*response)),
            Reply::Stale => Ok(None),
            _ => unreachable!("fleet provisioning command must return under the requesting lease"),
        }
    }

    pub(crate) fn with_fleet_write<R>(
        &self,
        lease: &Lease,
        topic: Option<&str>,
        write: impl FnOnce() -> R,
    ) -> Option<R> {
        if *self.0.shutdown.borrow()
            || matches!(&self.0.log, Log::Replicated(log) if !log.iot_has_lease())
        {
            return None;
        }
        let now = self.now();
        self.read_state(|state| state.fleet_write_allowed(lease, topic, now).then(write))
    }
}
