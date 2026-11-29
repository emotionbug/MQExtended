use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use mqx_broker::Broker;
use mqx_iot::{certificates::jitr::Admission, domains::Binding, provisioning::Service};
use rustls::{HandshakeKind, ServerConnection};
use tokio::sync::Semaphore;

// A busy CA must not flood the broker log or spend unbounded work on signature
// verification. Non-candidates do not acquire permits or submit commands.
static PENDING: Semaphore = Semaphore::const_new(4);
const MIN_INTERVAL: Duration = Duration::from_millis(100);

pub(crate) struct Gate {
    last_attempt: Mutex<Option<Instant>>,
    provisioning: Option<Arc<Service>>,
}

impl Gate {
    pub(crate) fn new(provisioning: Option<Arc<Service>>) -> Self {
        Self {
            last_attempt: Mutex::new(None),
            provisioning,
        }
    }

    pub(crate) async fn admit(
        &self,
        connection: &ServerConnection,
        settings: &crate::IotJitr,
        domain: Option<&Binding>,
        broker: &Broker,
    ) -> bool {
        // No forwarded TLS metadata, resumption, or no-SNI exceptions.
        if !matches!(
            connection.handshake_kind(),
            Some(HandshakeKind::Full | HandshakeKind::FullWithHelloRetryRequest)
        ) || !connection
            .server_name()
            .is_some_and(|sni| sni.eq_ignore_ascii_case(&settings.sni))
        {
            return false;
        }
        let Some(chain @ [leaf, ..]) = connection.peer_certificates() else {
            return false;
        };
        let der = leaf.as_ref();
        let ca = &settings.ca_certificate_id;
        match broker.iot_jitr_admission(ca, der) {
            Admission::Active => return true,
            Admission::Denied => return false,
            Admission::Candidate => {}
        }
        // A candidate may omit the trust anchor. If it supplies an issuer, it
        // must supply that exact certificate, not a same-key alternate chain.
        match chain {
            [_] => {}
            [_, issuer] if crate::tls::jitr_ca_matches(issuer.as_ref(), ca) => {}
            _ => return false,
        }
        let Ok(_permit) = PENDING.try_acquire() else {
            return false;
        };
        if !self.allow_attempt() {
            return false;
        }
        if let Err(error) = broker
            .iot_jitr(ca, der, domain, self.provisioning.as_deref())
            .await
        {
            tracing::debug!(%error, "AWS IoT just-in-time enrollment could not be confirmed");
        }
        // The enrollment attempt never opens a session, even when JITP
        // activates the certificate before the handshake task returns.
        false
    }

    fn allow_attempt(&self) -> bool {
        let Ok(mut last) = self.last_attempt.lock() else {
            return false;
        };
        let now = Instant::now();
        if last.is_some_and(|last| now.duration_since(last) < MIN_INTERVAL) {
            return false;
        }
        *last = Some(now);
        true
    }
}
