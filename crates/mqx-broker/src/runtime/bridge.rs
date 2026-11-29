use std::{
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use bytes::Bytes;
use mqx_cluster::MembershipControl;
use mqx_codec::{
    LastWill, PacketId, Publish, QoS,
    v5::{Property, Publish as Publish5, ReasonCode as R},
};

use super::{
    Broker, BrokerError, ClaimResult, Live, Log, Operation, Publication, Reply, SecurityHandle,
};
use crate::{
    inbox::{Ack, Message, Outbound, PublishProperty, Publisher},
    state::{BridgeState, Claim, SessionSettings, SubscriptionRequest},
};

/// In-process session identity for an outgoing bridge. Its live traffic
/// bypasses local authentication and ACLs, unlike a private-bit socket client.
pub struct BridgeIdentity<'a> {
    pub name: &'a str,
    pub client_id: &'a str,
    pub remote_client_id: &'a str,
    pub reuse_local_client_id: bool,
    pub reuse_remote_client_id: bool,
    pub username: Option<&'a str>,
    pub local_clean: bool,
    pub lazy: bool,
    pub mqtt5: bool,
    pub max_qos: QoS,
}

/// Epoch-fenced broker session. Only its owner runs an outgoing transport.
pub struct BridgeSession {
    broker: Broker,
    live: Arc<Live>,
    remote_client_id: Arc<str>,
    membership: Option<MembershipControl>,
    detached: bool,
}

impl Broker {
    pub async fn claim_bridge(
        &self,
        id: BridgeIdentity<'_>,
        security: &SecurityHandle,
    ) -> Result<Option<BridgeSession>, BrokerError> {
        if *self.0.shutdown.borrow() {
            return Ok(None);
        }
        if let Log::Replicated(log) = &self.0.log
            && log
                .cluster
                .read(|machine| machine.state.bridge_claimed(id.client_id, id.name))
        {
            return Ok(None);
        }
        let membership = self.cluster_membership();
        if membership
            .as_ref()
            .is_some_and(|membership| membership.lease_valid_until().is_none())
        {
            return Ok(None);
        }
        match self
            .claim(
                security,
                Claim {
                    publisher: Publisher {
                        id: Arc::from(id.client_id),
                        username: id.username.map(Arc::from),
                        security: 0,
                        dynamic_security: None,
                        external: None,
                        device_target: None,
                    },
                    clean_start: false,
                    bridge: true,
                    max_qos: id.max_qos,
                    will: None,
                    v5: id.mqtt5.then_some(SessionSettings {
                        session_expiry: u32::MAX,
                        receive_maximum: None,
                        will_delay: 0,
                        will_expiry: 0,
                        will_properties: Vec::new(),
                    }),
                    now: Duration::ZERO,
                    internal_bridge: Some(Box::new(BridgeState {
                        name: Arc::from(id.name),
                        remote_clientid: Arc::from(id.remote_client_id),
                        reuse_remote_clientid: id.reuse_remote_client_id,
                        reuse_local_clientid: id.reuse_local_client_id,
                        local_clean: id.local_clean,
                        lazy: id.lazy,
                        online: false,
                    })),
                    dynamic_security_revision: None,
                    verdicts: Vec::new(),
                    username_verified: false,
                    iot_authorization: None,
                },
                None,
            )
            .await?
        {
            ClaimResult::Accepted(live, _) => {
                let remote_client_id = match &self.0.log {
                    Log::Local { .. } => self
                        .0
                        .runtime
                        .lock()
                        .unwrap()
                        .local
                        .as_ref()
                        .unwrap()
                        .state
                        .bridge_remote_id(&live.lease),
                    Log::Replicated(log) => log
                        .cluster
                        .read(|machine| machine.state.bridge_remote_id(&live.lease)),
                }
                .unwrap_or_else(|| Arc::from(id.remote_client_id));
                Ok(Some(BridgeSession {
                    broker: self.clone(),
                    live,
                    remote_client_id,
                    membership,
                    detached: false,
                }))
            }
            ClaimResult::Stale
            | ClaimResult::Full
            | ClaimResult::Unauthorized
            | ClaimResult::StoragePressure => Ok(None),
        }
    }

    pub fn bridge_shutdown(&self) -> tokio::sync::watch::Receiver<bool> {
        self.0.shutdown.subscribe()
    }

    pub fn bridge_receive_maximum(&self) -> u16 {
        // Mosquitto copies an unlimited `max_inflight_messages 0` into the
        // bridge's MQTT 5 CONNECT (lib/send_connect.c: send__connect), which
        // every MQTT 5 broker refuses as a protocol error. Send the maximum.
        let maximum = self.0.config.startup().max_inflight_messages;
        if maximum == 0 {
            u16::MAX
        } else {
            u16::try_from(maximum).unwrap_or(u16::MAX)
        }
    }
}

impl BridgeSession {
    pub fn client_id(&self) -> &str {
        &self.live.lease.id
    }

    pub fn remote_client_id(&self) -> &str {
        &self.remote_client_id
    }

    pub fn active(&self) -> bool {
        self.leased() && !*self.broker.0.shutdown.borrow()
    }

    pub fn leased(&self) -> bool {
        !self.live.taken.load(Ordering::Acquire)
            && self
                .membership
                .as_ref()
                .is_none_or(|membership| membership.lease_valid_until().is_some())
    }

    pub async fn lost(&self) {
        let mut shutdown = self.broker.bridge_shutdown();
        tokio::select! {
            _ = async {
                if let Some(membership) = &self.membership {
                    membership.wait_lease_invalid().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {},
            _ = async {
                loop {
                    // Live::close broadcasts to drain waiters; unlike ready,
                    // this does not consume an outbound or lazy-start wake.
                    let closed = self.live.drained.notified();
                    if self.live.taken.load(Ordering::Acquire) {
                        return;
                    }
                    closed.await;
                }
            } => {},
            _ = shutdown.wait_for(|closed| *closed) => {},
        };
    }

    pub async fn wait_for_lazy_restart(&self, threshold: usize) {
        while self.live.bridge_queue_peak.load(Ordering::Relaxed) < threshold.max(1) {
            self.ready().await;
        }
        self.live.bridge_queue_peak.store(0, Ordering::Relaxed);
    }

    pub async fn ready(&self) {
        self.live.ready.notified().await;
    }

    pub async fn prepare(
        &self,
        filters: Vec<(String, QoS)>,
        will: Option<LastWill>,
        max_qos: QoS,
        clean_incoming: bool,
        receive_maximum: Option<u16>,
    ) -> Result<(), BrokerError> {
        {
            let mut outbox = self.live.outbox.lock().unwrap();
            outbox.packets.clear();
            outbox.packets.shrink_to(64);
            outbox.interrupted = false;
        }
        let now = self.broker.now();
        self.apply(Operation::BridgePrepare {
            filters: subscriptions(filters, false),
            will,
            max_qos,
            clean_incoming,
            receive_maximum,
            now,
        })
        .await?;
        Ok(())
    }

    pub async fn online(
        &self,
        max_qos: QoS,
        receive_maximum: Option<u16>,
    ) -> Result<(), BrokerError> {
        self.apply(Operation::BridgeOnline {
            max_qos,
            receive_maximum,
            now: self.broker.now(),
        })
        .await?;
        Ok(())
    }

    // src/handle_connack.c: handle__connack_properties. Only for a CONNACK
    // that changes the maximum QoS or Receive Maximum passed to `online`.
    pub async fn connack(
        &self,
        max_qos: QoS,
        receive_maximum: Option<u16>,
    ) -> Result<(), BrokerError> {
        self.apply(Operation::BridgeConnack {
            max_qos,
            receive_maximum,
        })
        .await?;
        Ok(())
    }

    pub async fn replay_retained(&self, filters: Vec<(String, QoS)>) -> Result<(), BrokerError> {
        self.apply(Operation::Subscribe(
            subscriptions(filters, true),
            self.broker.now(),
        ))
        .await?;
        Ok(())
    }

    pub async fn offline(&self, graceful: bool) -> Result<(), BrokerError> {
        self.apply(Operation::BridgeOffline {
            now: self.broker.now(),
            graceful,
        })
        .await?;
        Ok(())
    }

    pub async fn close(mut self, remove: bool) -> Result<(), BrokerError> {
        if remove && !self.live.taken.load(Ordering::Acquire) {
            self.apply(Operation::BridgeRemove).await?;
        }
        let result = self
            .broker
            .detach(self.live.lease.clone(), self.leased(), None)
            .await;
        self.detached = true;
        result
    }

    pub async fn notify(
        &self,
        topic: &str,
        qos: QoS,
        payload: &'static [u8],
    ) -> Result<(), BrokerError> {
        self.apply(Operation::BridgeNotify(Publication::legacy(
            Publish {
                dup: false,
                qos,
                retain: true,
                topic: topic.into(),
                packet_id: None,
                payload: Bytes::from_static(payload),
            },
            self.broker.now(),
        )))
        .await?;
        Ok(())
    }

    pub async fn packet_id(&self) -> Result<PacketId, BrokerError> {
        match self.apply(Operation::BridgeMid).await? {
            Reply::BridgeMid(id) => Ok(id),
            Reply::Full => Err(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "bridge packet identifiers are all in use",
            )
            .into()),
            _ => unreachable!("bridge mid command returns a packet id"),
        }
    }

    pub async fn release_packet_id(&self, id: PacketId) -> Result<(), BrokerError> {
        self.apply(Operation::BridgeReleaseMid(id)).await?;
        Ok(())
    }

    pub async fn next_outbound(
        &self,
        mqtt5: bool,
    ) -> Result<Option<mqx_codec::v5::Packet>, BrokerError> {
        use mqx_codec::v5::{Packet, PublishAck};
        let (delivery, id, dup, now) = loop {
            let Some(packet) = self.broker.next_outbound(&self.live).await? else {
                return Ok(None);
            };
            let expired = match packet {
                Outbound::Expired(id) => id,
                Outbound::Release(packet_id) => {
                    return Ok(Some(Packet::PubRel(PublishAck {
                        packet_id,
                        reason: R::SUCCESS,
                        properties: Vec::new(),
                    })));
                }
                Outbound::Publish { delivery, id, dup } => {
                    let now = self.broker.now();
                    if !delivery.message.expired(now) {
                        break (delivery, id, dup, now);
                    }
                    id
                }
            };
            if let Some(id) = expired {
                self.apply(Operation::Ack(id, Ack::Expired)).await?;
            }
        };
        let message = &delivery.message;
        let mut properties = if mqtt5 {
            message
                .properties
                .iter()
                .map(PublishProperty::wire)
                .collect()
        } else {
            Vec::new()
        };
        if mqtt5
            && let Some(ttl) = message
                .expires
                .and_then(|at| crate::remaining_wire_expiry(at, now))
        {
            properties.push(Property::MessageExpiryInterval(ttl));
        }
        Ok(Some(Packet::Publish(Publish5 {
            dup,
            qos: delivery.qos,
            retain: delivery.retain,
            topic: message.topic.to_string(),
            packet_id: id,
            properties,
            payload: message.payload.clone(),
        })))
    }

    pub async fn receive(&self, packet: Publish5) -> Result<R, BrokerError> {
        if packet.retain && !self.broker.0.config.startup().retain_available {
            return Err(BrokerError::ProtocolV5(R::RETAIN_NOT_SUPPORTED));
        }
        if self.broker.0.config.startup().iot.is_some() && crate::iot::reserved(&packet.topic) {
            return Ok(R::NOT_AUTHORIZED);
        }
        let now = self.broker.now();
        let mut expires = None;
        let properties = packet
            .properties
            .into_iter()
            .filter_map(|property| {
                if let Property::MessageExpiryInterval(interval) = property {
                    expires = Message::expiry(Duration::from_secs(now.as_secs()), interval);
                    None
                } else {
                    PublishProperty::take(property)
                }
            })
            .collect();
        let packet = Publish {
            dup: packet.dup,
            qos: packet.qos,
            retain: packet.retain,
            topic: packet.topic,
            packet_id: packet.packet_id,
            payload: packet.payload,
        };
        let publication = Publication {
            packet,
            properties,
            expires,
            now,
        };
        let birth = self.broker.0.config.startup().sparkplug_aware && publication.sparkplug_birth();
        match self
            .apply(Operation::receive(publication, false, birth))
            .await?
        {
            Reply::NoChange => Ok(R::SUCCESS),
            Reply::PublishReason(reason) => Ok(R(reason)),
            _ => unreachable!("internal bridge uses a durable inbox"),
        }
    }

    pub async fn release(&self, id: PacketId) -> Result<(), BrokerError> {
        self.apply(Operation::Release(id, self.broker.now()))
            .await?;
        Ok(())
    }

    pub async fn acknowledge(
        &self,
        id: PacketId,
        acknowledgment: BridgeAck,
    ) -> Result<(), BrokerError> {
        let kind = match acknowledgment {
            BridgeAck::PubAck => Ack::Acknowledged,
            BridgeAck::PubRec => Ack::Received,
            BridgeAck::PubComp => Ack::Completed,
            BridgeAck::Reject => Ack::Rejected,
            BridgeAck::Drop => Ack::Dropped,
        };
        // lib/handle_pubrec.c: handle__pubrec treats bridge contexts like
        // clients, so a PUBREC for a queued id must not mark it received.
        let operation = if kind == Ack::Received {
            self.broker.pubrec(&self.live, id)
        } else {
            Operation::Ack(id, kind)
        };
        self.apply(operation).await?;
        Ok(())
    }

    async fn apply(&self, operation: Operation) -> Result<Reply, BrokerError> {
        match self.broker.act(&self.live, operation).await? {
            Reply::Stale => Err(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "bridge lost ownership",
            )
            .into()),
            Reply::ProtocolError => Err(BrokerError::Protocol),
            reply => Ok(reply),
        }
    }
}

#[derive(Clone, Copy)]
pub enum BridgeAck {
    PubAck,
    PubRec,
    PubComp,
    Reject,
    Drop,
}

impl Drop for BridgeSession {
    fn drop(&mut self) {
        if !self.detached {
            self.broker
                .detach_cancelled(self.live.lease.clone(), false, None);
        }
    }
}

fn subscriptions(filters: Vec<(String, QoS)>, replay: bool) -> Vec<SubscriptionRequest> {
    filters
        .into_iter()
        .map(|(filter, qos)| SubscriptionRequest {
            filter,
            qos,
            no_local: true,
            retain_as_published: true,
            retain_handling: if replay { 0 } else { 2 },
            identifier: 0,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bridge_receive_maximum_is_nonzero_when_local_inflight_is_unlimited() {
        for (limit, expected) in [(0, u16::MAX), (16, 16), (usize::MAX, u16::MAX)] {
            let broker = Broker::new(crate::BrokerConfig {
                max_inflight_messages: limit,
                ..crate::BrokerConfig::default()
            });
            assert_eq!(broker.bridge_receive_maximum(), expected);
        }
    }

    #[tokio::test]
    async fn bridge_lost_is_notified_on_live_session_close() {
        let broker = Broker::new(crate::BrokerConfig::default());
        let bridge = broker
            .claim_bridge(
                BridgeIdentity {
                    name: "bridge",
                    client_id: "local-bridge",
                    remote_client_id: "remote-bridge",
                    reuse_local_client_id: false,
                    reuse_remote_client_id: false,
                    username: None,
                    local_clean: false,
                    lazy: true,
                    mqtt5: false,
                    max_qos: QoS::AtLeastOnce,
                },
                &SecurityHandle::default(),
            )
            .await
            .unwrap()
            .unwrap();
        let mut lost = std::pin::pin!(bridge.lost());
        assert!(futures_util::poll!(&mut lost).is_pending());
        bridge.live.bridge_queued(1);
        assert!(futures_util::poll!(&mut lost).is_pending());
        assert!(futures_util::poll!(std::pin::pin!(bridge.wait_for_lazy_restart(1))).is_ready());
        bridge.live.close();
        assert!(futures_util::poll!(&mut lost).is_ready());
    }

    #[tokio::test]
    async fn bridge_control_packet_ids_exhaust_and_recover_without_reuse_in_flight() {
        let broker = Broker::new(crate::BrokerConfig::default());
        let bridge = broker
            .claim_bridge(
                BridgeIdentity {
                    name: "bridge",
                    client_id: "local-bridge",
                    remote_client_id: "remote-bridge",
                    reuse_local_client_id: false,
                    reuse_remote_client_id: false,
                    username: None,
                    local_clean: false,
                    lazy: false,
                    mqtt5: true,
                    max_qos: QoS::ExactlyOnce,
                },
                &SecurityHandle::default(),
            )
            .await
            .unwrap()
            .unwrap();
        for raw in 1..=u16::MAX {
            assert_eq!(
                bridge.packet_id().await.unwrap(),
                PacketId::new(raw).unwrap()
            );
        }
        assert!(matches!(
            bridge.packet_id().await,
            Err(BrokerError::Io(error)) if error.kind() == std::io::ErrorKind::WouldBlock,
        ));
        let released = PacketId::new(31).unwrap();
        bridge.release_packet_id(released).await.unwrap();
        assert_eq!(bridge.packet_id().await.unwrap(), released);
    }
}
