use std::{io, sync::Arc, time::Duration};

use tokio::time::{Instant, sleep};

use mqx_broker::Broker;
use serde_json::Value;

use crate::{
    iot_connectors::Connectors,
    iot_destinations::{Delivery, Destinations},
};

const IDLE_POLL: Duration = Duration::from_millis(250);
const ACK_RETRY: Duration = Duration::from_secs(1);
const FAILURE_LOG_INTERVAL: Duration = Duration::from_secs(10);
const RETRY_DELAYS: [Duration; 3] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
];

fn retry_delay(attempt: usize, permanent: bool) -> Option<Duration> {
    if permanent {
        return None;
    }
    RETRY_DELAYS.get(attempt).copied()
}

#[derive(Default)]
struct FailureLog {
    last: Option<Instant>,
    suppressed: u64,
}

impl FailureLog {
    fn report(&mut self, now: Instant) -> Option<u64> {
        if self
            .last
            .is_some_and(|last| now - last < FAILURE_LOG_INTERVAL)
        {
            self.suppressed = self.suppressed.saturating_add(1);
            return None;
        }
        self.last = Some(now);
        Some(std::mem::take(&mut self.suppressed))
    }
}

/// Only the local broker or currently active database coordinator exposes a head.
/// A crash after provider acceptance and before commit can repeat a delivery.
pub struct IotDispatch {
    connectors: Connectors,
    destinations: Arc<Destinations>,
}

impl IotDispatch {
    pub fn check(config: Option<Value>) -> io::Result<()> {
        Self::connectors(config).map(drop)
    }

    pub fn new(config: Option<Value>, destinations: Arc<Destinations>) -> io::Result<Self> {
        Ok(Self {
            connectors: Self::connectors(config)?,
            destinations,
        })
    }

    pub fn logging_sink(&self) -> Option<mqx_iot::logging::Sink> {
        self.connectors.logging_sink().cloned()
    }
    fn connectors(config: Option<Value>) -> io::Result<Connectors> {
        let bindings = config
            .map(serde_json::from_value)
            .transpose()
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid IoT connector settings",
                )
            })?
            .unwrap_or_default();
        Connectors::new(bindings).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
    }

    pub async fn run(&self, broker: Broker) {
        let mut retries = None;
        let mut failure_log = FailureLog::default();
        loop {
            let Some((id, action)) = broker.iot_pending() else {
                retries = None;
                sleep(IDLE_POLL).await;
                continue;
            };
            let attempt = retries
                .filter(|&(previous, _)| previous == id)
                .map_or(0, |(_, attempt)| attempt);
            let mut binding = None;
            let mut certificate = None;
            let logging = mqx_iot::logging::is_dispatch(&action);
            let locally_allowed = if logging {
                binding = self.connectors.logging_sink().map(|sink| sink.fingerprint);
                binding.is_some()
            } else {
                match self.destinations.delivery(&action) {
                    Delivery::NotManaged => true,
                    Delivery::Managed {
                        binding: id,
                        certificate_sha256,
                    } => {
                        binding = Some(id);
                        certificate = Some(certificate_sha256);
                        true
                    }
                    Delivery::Denied => false,
                }
            };
            let Some(was_allowed) = broker.iot_dispatch_allowed(id, binding) else {
                sleep(IDLE_POLL).await;
                continue;
            };
            let mut leadership_lost = false;
            let result = if locally_allowed && was_allowed {
                self.connectors
                    .deliver_guarded(
                        action,
                        || match broker.iot_dispatch_allowed(id, binding) {
                            Some(allowed) => allowed,
                            None => {
                                leadership_lost = true;
                                false
                            }
                        },
                        certificate,
                    )
                    .await
            } else {
                Ok(())
            };
            if leadership_lost || !broker.iot_destination_serving() {
                sleep(IDLE_POLL).await;
                continue;
            }
            if let Err(error) = result {
                // Bound one failing provider's interference with later rules. No credentials,
                // URLs, payloads or cloud response bodies belong in service logs.
                if let Some(delay) = retry_delay(attempt, error.is_permanent()) {
                    retries = Some((id, attempt + 1));
                    sleep(delay).await;
                    continue;
                }
                if let Some(suppressed) = failure_log.report(Instant::now()) {
                    tracing::error!(
                        action_id = id,
                        attempt = attempt + 1,
                        suppressed,
                        "IoT connector delivery failed"
                    );
                }
            }
            retries = None;
            // Retry the acknowledgement, not the HTTP request, while this node still
            // owns the head. `iot_complete` checks the ID again in replicated state.
            while broker.iot_dispatch_allowed(id, binding).is_some()
                && broker.iot_complete(id).await.is_err()
            {
                sleep(ACK_RETRY).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatch_retry_has_four_attempts_with_bounded_backoff() {
        assert_eq!(
            [0, 1, 2, 3, usize::MAX].map(|attempt| retry_delay(attempt, false)),
            [
                Some(Duration::from_secs(1)),
                Some(Duration::from_secs(2)),
                Some(Duration::from_secs(4)),
                None,
                None
            ],
        );
        assert_eq!(retry_delay(0, true), None);
    }

    #[test]
    fn dispatch_failures_are_rate_limited_without_growing_state() {
        let start = Instant::now();
        let mut log = FailureLog::default();
        assert_eq!(log.report(start), Some(0));
        assert_eq!(log.report(start), None);
        assert_eq!(log.report(start + Duration::from_secs(9)), None);
        assert_eq!(log.report(start + Duration::from_secs(10)), Some(2));
        assert_eq!(log.report(start + Duration::from_secs(11)), None);
    }
}
