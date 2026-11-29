use std::{sync::Arc, time::Duration};

use mqx_broker::Broker;
use mqx_iot::{
    Request, Response,
    certificates::CertificateAuthority,
    provisioning::{Service, Settings},
};
use tokio::{sync::Semaphore, task::spawn_blocking, time::timeout};

use crate::{IotEndpoint, ListenerConfig, ListenerProtocol};

static PREPARE: Semaphore = Semaphore::const_new(4);

pub(crate) fn load(
    ca: Option<&Arc<CertificateAuthority>>,
    account: &str,
    settings: Settings,
) -> Result<Arc<Service>, &'static str> {
    Service::new(ca.cloned(), settings, account).map(Arc::new)
}

#[derive(Clone, Debug)]
pub struct Identity {
    service: Arc<Service>,
    provider: Option<Arc<dyn mqx_broker::IotFleetProvider>>,
}

impl PartialEq for Identity {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.service, &other.service)
            && match (&self.provider, &other.provider) {
                (Some(left), Some(right)) => Arc::ptr_eq(left, right),
                (None, None) => true,
                _ => false,
            }
    }
}

impl Eq for Identity {}

impl Identity {
    pub(crate) fn for_listener(
        listener: &ListenerConfig,
        endpoint: Option<&IotEndpoint>,
    ) -> Option<Self> {
        if listener.protocol != ListenerProtocol::Mqtt
            || !listener.tls.aws_iot_certificate
            || listener.tls.aws_iot_jitr.is_some()
            || listener.aws_iot_domain.is_some()
            || listener.aws_iot_authorizer.is_some()
        {
            return None;
        }
        let endpoint = endpoint?;
        Some(Self {
            service: endpoint
                .fleet_service()
                .filter(|service| service.has_signing_ca())?
                .clone(),
            provider: endpoint
                .certificate_provider()
                .map(|p| -> Arc<dyn mqx_broker::IotFleetProvider> { p }),
        })
    }

    pub(crate) fn resolve(
        self,
        broker: &Broker,
        der: &[u8],
        has_sni: bool,
    ) -> mqx_broker::CertIdentity {
        use mqx_broker::CertIdentity;
        match broker.iot_bootstrap_target(der, has_sni, &self.service) {
            Some(Some(target)) => CertIdentity::IotBootstrap {
                target,
                service: self.service,
                provider: self.provider,
            },
            Some(None) => CertIdentity::MissingOrInvalid,
            None => broker
                .iot_certificate_target_with_sni(der, has_sni)
                .map_or(CertIdentity::MissingOrInvalid, |target| {
                    CertIdentity::IotDevice { target }
                }),
        }
    }
}

pub(crate) async fn commit(
    service: Option<&Arc<Service>>,
    broker: &Broker,
    request: Request,
    policy_target: Option<String>,
    jitp_role: Option<String>,
    deadline: Duration,
) -> Result<Response, Response> {
    let service = service.cloned().ok_or_else(|| {
        Response::error(
            503,
            "ServiceUnavailableException",
            "Fleet provisioning is not configured",
        )
    })?;
    let unavailable = || {
        Response::error(
            503,
            "ServiceUnavailableException",
            "Fleet provisioning could not commit the request",
        )
    };
    let blocking = matches!(
        request.action.as_str(),
        "RegisterThing" | "CreateProvisioningClaim" | "RegisterCACertificate"
    );
    let prepare = move || match jitp_role {
        Some(role) => service
            .prepare_jitp_ca(request, role)
            .map(|admin| (admin, None)),
        None => service.prepare_admin(request),
    };
    let (admin, key) = if blocking {
        let permit = PREPARE.try_acquire().map_err(|_| {
            Response::error(429, "ThrottlingException", "Fleet provisioning is busy")
        })?;
        spawn_blocking(move || {
            let _permit = permit;
            prepare()
        })
        .await
        .map_err(|_| unavailable())??
    } else {
        prepare()?
    };
    let response = timeout(
        deadline,
        broker.iot_provisioning_request(admin, policy_target),
    )
    .await
    .map_err(|_| unavailable())?
    .map_err(|_| unavailable())?;
    Ok(match key {
        Some(key) => key.complete(response),
        None => response,
    })
}
