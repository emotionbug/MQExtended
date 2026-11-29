use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use mqx_broker::Broker;
use serde_json::Value;

use crate::{
    iot_connectors::Connectors,
    iot_destinations::{Delivery, Destinations},
};

/// Only the local broker or currently serving Raft leader exposes a head.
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
        let mut retries: Option<(u64, u32)> = None;
        loop {
            let Some((id, action)) = broker.iot_pending() else {
                retries = None;
                tokio::time::sleep(Duration::from_millis(250)).await;
                continue;
            };
            let attempt = match retries {
                Some((previous, n)) if previous == id => n + 1,
                _ => 1,
            };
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
                continue;
            };
            let leadership_lost = AtomicBool::new(false);
            let result = if locally_allowed && was_allowed {
                self.connectors
                    .deliver_guarded(
                        action,
                        || match broker.iot_dispatch_allowed(id, binding) {
                            Some(allowed) => allowed,
                            None => {
                                leadership_lost.store(true, Ordering::Relaxed);
                                false
                            }
                        },
                        certificate,
                    )
                    .await
            } else {
                if logging {
                    tracing::debug!(
                        action_id = id,
                        "Fenced V2 logging record: logging disabled or fixed delivery binding changed"
                    );
                }
                Ok(())
            };
            if leadership_lost.load(Ordering::Relaxed) || !broker.iot_destination_serving() {
                continue;
            }
            if let Err(error) = result {
                // Bound one failing provider's interference with later rules. No credentials,
                // URLs, payloads or cloud response bodies belong in service logs.
                if !error.is_permanent() && attempt < 4 {
                    tracing::warn!(action_id = id, attempt, "IoT connector temporarily failed");
                    retries = Some((id, attempt));
                    tokio::time::sleep(Duration::from_secs(1 << (attempt - 1))).await;
                    continue;
                }
                tracing::error!(action_id = id, attempt, "IoT connector delivery failed");
            }
            retries = None;
            // Retry the acknowledgement, not the HTTP request, while this node still
            // owns the head. `iot_complete` checks the ID again in replicated state.
            while broker.iot_complete(id).await.is_err() {
                tokio::time::sleep(Duration::from_secs(1)).await;
                if broker.iot_pending().is_none_or(|(head, _)| head != id) {
                    break;
                }
            }
        }
    }
}
