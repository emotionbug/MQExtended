mod destination;
mod extended;
mod protocol;

#[cfg(test)]
pub(crate) mod tests;

use std::{fmt, time::Duration};

use mqx_iot::{Dispatch, logging::Sink, rule_actions::Kind};
use serde::Deserialize;

use self::destination::{Binding, BindingConfig, Selector, Service};
use self::protocol::Action;

const MAX_BINDINGS: usize = 256;
const MAX_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct ConnectorConfig {
    timeout_ms: u64,
    max_payload_bytes: usize,
    bindings: Vec<BindingConfig>,
    logging: Option<LoggingConfig>,
}

impl Default for ConnectorConfig {
    fn default() -> Self {
        Self {
            timeout_ms: 5_000,
            max_payload_bytes: 1024 * 1024,
            bindings: Vec::new(),
            logging: None,
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct LoggingConfig {
    role_arn: String,
    log_group_name: String,
}

impl fmt::Debug for ConnectorConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectorConfig")
            .field("timeout_ms", &self.timeout_ms)
            .field("max_payload_bytes", &self.max_payload_bytes)
            .field("binding_count", &self.bindings.len())
            .finish_non_exhaustive()
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum DeliveryError {
    #[error("invalid IoT connector configuration: {0}")]
    Configuration(&'static str),
    #[error("unsupported IoT connector action")]
    Action,
    #[error("IoT connector action is not approved by a local binding")]
    NotApproved,
    #[error("payload is not accepted by the IoT connector")]
    Payload,
    #[error("IoT connector provider rejected one or more records")]
    Rejected,
    #[error("unable to sign IoT connector request")]
    Signing,
    #[error("IoT connector delivery timed out")]
    Timeout,
    #[error("unable to connect to IoT connector endpoint")]
    Connect,
    #[error("IoT connector TLS peer verification failed")]
    Verify,
    #[error("IoT connector HTTP exchange failed")]
    Exchange,
    #[error("IoT connector endpoint returned HTTP {status}")]
    Status { status: u16, retryable: bool },
}

impl DeliveryError {
    pub(crate) fn is_permanent(&self) -> bool {
        match self {
            Self::Timeout | Self::Connect | Self::Exchange => false,
            Self::Status { retryable, .. } => !retryable,
            _ => true,
        }
    }
}

pub(crate) struct Connectors {
    timeout: Duration,
    max_payload_bytes: usize,
    bindings: Vec<Binding>,
    logging: Option<Sink>,
}

fn selector_key(
    (service, role, resource, secondary): Selector<'_>,
) -> (&'static str, Option<&str>, &str, Option<&str>) {
    // Some action kinds share a signing service but are distinct selectors.
    let kind = match service {
        Service::Extended(kind) => kind.action_name(),
        service => service.name(),
    };
    (kind, role, resource, secondary)
}

fn find_binding<'a>(bindings: &'a [Binding], selector: Selector<'_>) -> Option<&'a Binding> {
    let key = selector_key(selector);
    let index = bindings
        .binary_search_by(|binding| selector_key(binding.selector()).cmp(&key))
        .ok()?;
    Some(&bindings[index])
}

impl Connectors {
    pub(crate) fn new(config: ConnectorConfig) -> Result<Self, DeliveryError> {
        if !(1..=60_000).contains(&config.timeout_ms) {
            return Err(DeliveryError::Configuration("timeout_ms must be 1–60000"));
        }
        if !(1..=MAX_PAYLOAD_BYTES).contains(&config.max_payload_bytes) {
            return Err(DeliveryError::Configuration(
                "max_payload_bytes must be 1–16777216",
            ));
        }
        if config.bindings.len() > MAX_BINDINGS {
            return Err(DeliveryError::Configuration("too many bindings"));
        }
        let mut bindings = config
            .bindings
            .into_iter()
            .map(Binding::new)
            .collect::<Result<Vec<_>, _>>()?;
        bindings
            .sort_unstable_by(|a, b| selector_key(a.selector()).cmp(&selector_key(b.selector())));
        if bindings
            .windows(2)
            .any(|pair| pair[0].selector() == pair[1].selector())
        {
            return Err(DeliveryError::Configuration("duplicate binding selector"));
        }
        let logging = config.logging.map(|logging| {
            if config.max_payload_bytes < 2048 {
                return Err(DeliveryError::Configuration("V2 logging requires max_payload_bytes of at least 2048"));
            }
            find_binding(&bindings, (
                Service::Extended(Kind::CloudwatchLogs),
                Some(logging.role_arn.as_str()),
                logging.log_group_name.as_str(),
                None,
            )).and_then(Binding::logging_sink).ok_or(DeliveryError::Configuration(
                "V2 logging requires an exact cloudwatchLogs binding for the fixed role and log group",
            ))
        }).transpose()?;
        Ok(Self {
            timeout: Duration::from_millis(config.timeout_ms),
            max_payload_bytes: config.max_payload_bytes,
            bindings,
            logging,
        })
    }

    pub(crate) fn logging_sink(&self) -> Option<&Sink> {
        self.logging.as_ref()
    }

    // No redirects, connector-level retry, queue, or detached connection task.
    // The caller owns the bounded delivery worker and its retry policy.
    #[cfg(test)]
    pub(crate) async fn deliver(&self, dispatch: Dispatch) -> Result<(), DeliveryError> {
        self.deliver_guarded(dispatch, || true, None).await
    }

    pub(crate) async fn deliver_guarded(
        &self,
        dispatch: Dispatch,
        gate: impl FnMut() -> bool + Send,
        certificate_sha256: Option<[u8; 32]>,
    ) -> Result<(), DeliveryError> {
        if dispatch.payload.len() > self.max_payload_bytes {
            return Err(DeliveryError::Payload);
        }
        let action = Action::decode(dispatch.action)?;
        let binding =
            find_binding(&self.bindings, action.selector()).ok_or(DeliveryError::NotApproved)?;
        let request =
            protocol::request(binding, action, dispatch.payload, dispatch.processed_at_ms)?;
        tokio::time::timeout(
            self.timeout,
            binding.exchange(request, gate, certificate_sha256),
        )
        .await
        .map_err(|_| DeliveryError::Timeout)?
    }
}
