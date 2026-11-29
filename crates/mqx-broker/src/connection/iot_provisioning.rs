use mqx_iot::{
    Response,
    provisioning::{self, Device, Secrets, Service, Topic},
};
use tokio::sync::Semaphore;

use super::*;

static WORK: Semaphore = Semaphore::const_new(4);
const PROVIDER_TIMEOUT: Duration = Duration::from_secs(10);

impl<S: AsyncRead + AsyncWrite + Unpin> Wire<S> {
    pub(super) async fn while_fleet_publish(
        &mut self,
        request: impl Future<Output = Result<Step, BrokerError>>,
        live: &Live,
        shutdown: &mut watch::Receiver<bool>,
    ) -> Result<Step, BrokerError> {
        let mut request = pin!(request);
        loop {
            // `close` notifies all waiters; subscribe before inspecting `taken`.
            let closed = live.drained.notified();
            if live.taken.load(Ordering::Acquire) {
                return Ok(Step::End(End::Takeover));
            }
            if *shutdown.borrow() {
                return Ok(Step::End(End::Shutdown));
            }
            if self.eof {
                return Ok(Step::End(End::Eof));
            }
            let remaining = pipeline::PREFETCH_BYTES.saturating_sub(self.input.len());
            tokio::select! {
                biased;
                _ = shutdown.changed() => return Ok(Step::End(End::Shutdown)),
                _ = closed => {}
                result = self.progress(remaining), if remaining != 0 => result?,
                reply = &mut request => return reply,
            }
        }
    }
}

async fn await_provider(
    request: crate::FleetProviderFuture<'_>,
) -> Result<mqx_iot::certificates::ProviderIssue, Response> {
    tokio::time::timeout(PROVIDER_TIMEOUT, request)
        .await
        .map_err(|_| {
            Response::error(
                503,
                "ServiceUnavailableException",
                "Certificate provider invocation timed out",
            )
        })?
}

pub(super) fn reserved(topic: &str, mount: Option<&str>) -> bool {
    provisioning::reserved(topic)
        || mount.is_some_and(|mount| {
            ["$aws/certificates", "$aws/provisioning-templates"]
                .iter()
                .any(|prefix| {
                    if let Some(part) = prefix.strip_prefix(mount) {
                        topic
                            .strip_prefix(part)
                            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
                    } else {
                        mount
                            .strip_prefix(prefix)
                            .is_some_and(|rest| rest.starts_with('/'))
                    }
                })
        })
}

impl Active<'_> {
    pub(super) fn fleet_intercept(&self, topic: &str, info: &ConnectionInfo) -> bool {
        self.fleet_nonce.is_some()
            || self.broker.0.config.startup().iot.is_some()
                && reserved(topic, info.listener.mount_point.as_deref())
    }

    pub(super) async fn fleet_publish(
        &self,
        packet: mqx_codec::Publish,
        info: &ConnectionInfo,
        mqtt5: bool,
        expired: bool,
    ) -> Result<Step, BrokerError> {
        self.broker
            .0
            .traffic
            .add(Metric::PayloadReceived, packet.payload.len() as i64);
        let ack = |reason| match packet.packet_id {
            Some(id) if mqtt5 && packet.qos == QoS::ExactlyOnce => {
                Some(Frame::V5(Packet5::PubRec(v5::publish_ack(id, reason))))
            }
            Some(id) if mqtt5 => Some(Frame::V5(Packet5::PubAck(v5::publish_ack(id, reason)))),
            Some(id) if packet.qos != QoS::ExactlyOnce => Some(Frame::Legacy(Packet::PubAck(id))),
            _ => None,
        };
        let forbidden = || {
            if !mqtt5 && packet.qos == QoS::ExactlyOnce {
                Step::End(End::Unsupported)
            } else {
                ack(R::NOT_AUTHORIZED).map_or(Step::Continue, Step::Reply)
            }
        };
        let (
            Some(nonce),
            CertIdentity::IotBootstrap {
                target,
                service,
                provider,
            },
            Some(topic),
        ) = (
            self.fleet_nonce,
            &info.cert_identity,
            Topic::request(&packet.topic),
        )
        else {
            return Ok(forbidden());
        };
        if packet.retain
            || packet.qos == QoS::ExactlyOnce
            || packet.qos as u8 > info.listener.max_qos as u8
            || info.listener.mount_point.is_some()
        {
            return Ok(forbidden());
        }
        if expired {
            return Ok(ack(R::SUCCESS).map_or(Step::Continue, Step::Reply));
        }
        if self
            .broker
            .with_fleet_write(&self.live.lease, None, || ())
            .is_none()
        {
            return Ok(Step::End(End::Takeover));
        }
        if self.broker.0.config.startup().message_size_limit != 0
            && packet.payload.len() > self.broker.0.config.startup().message_size_limit
        {
            return Ok(ack(R::PACKET_TOO_LARGE).map_or(Step::Continue, Step::Reply));
        }
        let format = topic.format();
        let prepared = self
            .prepare_fleet(topic, packet.payload, target, service, provider.as_deref())
            .await;
        let response = match prepared {
            Ok((command, secret)) => {
                let Some(response) = self
                    .broker
                    .fleet_provision(&self.live.lease, nonce, command)
                    .await?
                else {
                    return Ok(Step::End(End::Takeover));
                };
                match secret {
                    Some(secret) => secret.complete(response),
                    None => response,
                }
            }
            Err(error) => error,
        };
        let (accepted, payload) = format.reply(response);
        let topic = format!(
            "{}/{}",
            packet.topic,
            if accepted { "accepted" } else { "rejected" }
        );
        Ok(Step::Fleet {
            topic,
            payload: payload.into(),
            id: packet.packet_id,
        })
    }

    async fn prepare_fleet(
        &self,
        topic: Topic<'_>,
        payload: Bytes,
        target: &str,
        service: &Arc<Service>,
        provider: Option<&dyn crate::IotFleetProvider>,
    ) -> Result<(Device, Option<Secrets>), Response> {
        let now = self.broker.now().as_secs();
        let Topic::Create { format, csr } = topic else {
            return service.prepare_mqtt(&topic, &payload, target, now);
        };
        let permit = WORK.try_acquire().map_err(|_| {
            Response::error(429, "ThrottlingException", "Fleet provisioning is busy")
        })?;
        let selected = self
            .broker
            .fleet_default_provider(&self.live.lease, service, csr)?;
        if let Some(definition) = selected {
            let provider = provider.ok_or_else(|| {
                Response::error(
                    503,
                    "ServiceUnavailableException",
                    "The selected certificate provider has no local binding",
                )
            })?;
            let request = service.mqtt_provider_csr(&Topic::Create { format, csr }, &payload)?;
            let subject = provisioning::bootstrap_arn(target)
                .and_then(crate::iot::certificate_principal)
                .ok_or_else(|| crate::iot::forbidden("The MQTT claim is not valid"))?;
            let issued = await_provider(provider.issue(
                &definition,
                &request,
                subject,
                &self.live.lease.id,
                now,
            ))
            .await?;
            let (command, secret) = service.prepare_provider_issue(target, definition, issued)?;
            return Ok((command, Some(secret)));
        }
        let service = service.clone();
        let target = target.to_owned();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            service.prepare_mqtt(&Topic::Create { format, csr }, &payload, &target, now)
        })
        .await
        .map_err(|_| {
            Response::error(
                503,
                "ServiceUnavailableException",
                "Certificate preparation could not complete",
            )
        })?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn fleet_publish_drops_pending_work_on_transport_eof() {
        let broker = Broker::new(BrokerConfig {
            allow_anonymous: true,
            ..BrokerConfig::default()
        });
        let claim = Claim {
            publisher: crate::iot::source("claim"),
            clean_start: true,
            bridge: false,
            max_qos: QoS::AtLeastOnce,
            will: None,
            v5: None,
            now: broker.now(),
            internal_bridge: None,
            dynamic_security_revision: None,
            verdicts: Vec::new(),
            username_verified: false,
            iot_authorization: None,
        };
        let ClaimResult::Accepted(live, _) = broker
            .claim(&SecurityHandle::default(), claim, None)
            .await
            .unwrap()
        else {
            panic!("claim was not accepted");
        };
        let (stream, client) = tokio::io::duplex(16);
        let mut wire = Wire::new(stream, broker.clone());
        let mut shutdown = broker.0.shutdown.subscribe();
        let (complete, decision) = tokio::sync::oneshot::channel::<()>();
        let mut publication = pin!(wire.while_fleet_publish(
            async move {
                decision.await.unwrap();
                Ok(Step::Continue)
            },
            &live,
            &mut shutdown,
        ));
        assert!(futures_util::poll!(&mut publication).is_pending());
        drop(client);
        assert!(matches!(publication.await.unwrap(), Step::End(End::Eof)));
        assert!(complete.is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn fleet_provider_timeout_releases_pending_work() {
        let (complete, decision) = tokio::sync::oneshot::channel();
        let response = await_provider(Box::pin(async move { decision.await.unwrap() })).await;
        let Err(error) = response else {
            panic!("a pending callback must time out");
        };
        assert_eq!(error.status, 503);
        assert!(complete.is_closed());
    }
}
