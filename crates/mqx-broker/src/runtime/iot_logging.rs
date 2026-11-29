use mqx_iot::{Response, logging::Control};

use super::*;

impl Broker {
    /// Commit a parsed IoT logging request after the endpoint has checked its
    /// operator grants, including an exact PassRole grant when needed.
    pub async fn iot_logging_request(
        &self,
        control: Control,
        policy_target: Option<String>,
    ) -> Result<Response, BrokerError> {
        let startup = self.0.config.startup();
        let Some((region, account)) = startup.iot.as_ref() else {
            return Ok(crate::iot::unauthorized("AWS IoT scope is not enabled"));
        };
        if control.namespace() != (region.as_str(), account.as_str()) {
            return Ok(crate::iot::forbidden(
                "Request is outside the configured AWS IoT scope",
            ));
        }
        // The local leader stamps its validated binding. Other replicas never
        // consult their startup configuration while applying the command.
        let binding = if control.requires_binding() {
            if !self.iot_destination_serving() {
                return Ok(not_logging_leader());
            }
            startup.iot_logging.clone().map(Box::new)
        } else {
            None
        };
        let Reply::Iot(response) = self
            .submit(Command::IotLogging(
                Box::new(control),
                binding,
                policy_target,
            ))
            .await?
        else {
            unreachable!("IoT logging command must return its response");
        };
        Ok(*response)
    }
}

pub(super) fn not_logging_leader() -> Response {
    Response::error(
        503,
        "ServiceUnavailableException",
        "Retry V2 logging configuration on the serving cluster leader",
    )
}
