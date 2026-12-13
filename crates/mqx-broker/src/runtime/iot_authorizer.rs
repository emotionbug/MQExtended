use std::{fmt::Debug, future::Future, pin::Pin};

use mqx_iot::{
    Request, Response,
    authorizers::{self, Definition},
};

use super::*;
use crate::IotAuthorization;

/// Implemented by the TLS listener. The borrowed wire credentials stay local
/// to the ingress task and are dropped after this lookup.
pub trait IotAuthenticator: Debug + Send + Sync {
    fn authenticate<'a>(
        &'a self,
        broker: &'a Broker,
        username: Option<&'a str>,
        password: Option<&'a [u8]>,
        wire_client_id: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Option<IotAuthorization>> + Send + 'a>>;
}

impl Broker {
    /// Inspect a definition only under the same readiness fence as device mTLS.
    pub fn iot_authorizer_definition(&self, name: Option<&str>) -> Option<Definition> {
        let (region, account) = self.0.config.startup().iot.as_ref()?;
        if *self.0.shutdown.borrow()
            || matches!(&self.0.log, Log::Replicated(log) if !log.iot_has_lease())
        {
            return None;
        }
        self.read_state(|state| authorizers::resolve(state.iot.as_deref()?, name, region, account))
    }

    /// A TestInvoke payload is not a replicated request. Authorize the API
    /// principal and take the target definition from this one state read.
    pub fn iot_authorizer_test_definition(
        &self,
        request: &Request,
        target: Option<&str>,
    ) -> Result<Definition, Response> {
        let unavailable = || {
            Response::error(
                503,
                "ServiceUnavailableException",
                "The authorizer service is unavailable",
            )
        };
        let (region, account) = self
            .0
            .config
            .startup()
            .iot
            .as_ref()
            .ok_or_else(unavailable)?;
        if *self.0.shutdown.borrow()
            || matches!(&self.0.log, Log::Replicated(log) if !log.iot_has_lease())
        {
            return Err(unavailable());
        }
        if request.region != *region
            || request.account != *account
            || request.mqtt
            || request.action != "TestInvokeAuthorizer"
        {
            return Err(Response::error(
                400,
                "InvalidRequestException",
                "Invalid test invocation scope",
            ));
        }
        let get = || {
            Response::error(
                404,
                "ResourceNotFoundException",
                "Active authorizer not found",
            )
        };
        let [_, name, _] = request.path.as_slice() else {
            return Err(get());
        };
        let action = "iot:TestInvokeAuthorizer";
        let resource = mqx_iot::resource(&request.action, &request.path, region, account);
        self.read_state(|state| {
            if let Some(principal) = target
                && state.iot.as_ref().is_none_or(|store| {
                    !store.accepts_namespace(region, account)
                        || !store.allows(principal, action, &resource)
                })
            {
                return Err(Response::error(
                    403,
                    "UnauthorizedException",
                    "The attached IoT policies deny this action",
                ));
            }
            authorizers::resolve(
                state.iot.as_deref().ok_or_else(get)?,
                Some(name),
                region,
                account,
            )
            .ok_or_else(get)
        })
    }

    pub fn iot_authorizer_now(&self) -> Duration {
        self.now()
    }

    pub(crate) fn iot_authorizer_lease_current(&self, lease: &Lease) -> bool {
        if matches!(&self.0.log, Log::Replicated(log) if !log.iot_has_lease()) {
            return false;
        }
        let now = self.now();
        self.read_state(|state| state.authorizer_lease_current(lease, now))
    }

    pub async fn iot_authorizer_publish(
        &self,
        mut request: Request,
        authorization: IotAuthorization,
    ) -> Result<Response, BrokerError> {
        if !State::valid_authorizer_publish(&request) {
            return Ok(crate::iot::invalid(
                "Invalid custom authorizer Publish request",
            ));
        }
        if self.admission_paused() {
            return Ok(Response::error(
                503,
                "ServiceUnavailableException",
                "Broker under storage pressure",
            ));
        }
        request.now = self.now().as_secs();
        let Reply::Iot(response) = self
            .submit(Command::IotAuthorizerPublish(
                Box::new(request),
                Box::new(authorization),
            ))
            .await?
        else {
            unreachable!("authorizer publish command returns its response");
        };
        Ok(*response)
    }
}
