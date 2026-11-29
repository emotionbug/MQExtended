//! Committed, lease-scoped AWS IoT MQTT lifecycle events.

use std::net::IpAddr;

use serde_json::{Value, json};

use super::*;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct LifecycleConnect {
    pub(crate) id: [u8; 16],
    pub(crate) ip: Option<IpAddr>,
    pub(crate) keep_alive: u16,
    #[serde(default)]
    pub(crate) socket: Option<crate::IotSocketInfo>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub(crate) enum LifecycleEnd {
    #[default]
    Unknown,
    Client,
    ClientError,
    Lost,
    Duplicate,
    Keepalive,
    Authorization,
    Server,
    Api,
}

impl LifecycleEnd {
    fn name(self) -> Option<&'static str> {
        Some(match self {
            Self::Unknown => return None,
            Self::Client => "CLIENT_INITIATED_DISCONNECT",
            Self::ClientError => "CLIENT_ERROR",
            Self::Lost => "CONNECTION_LOST",
            Self::Duplicate => "DUPLICATE_CLIENTID",
            Self::Keepalive => "MQTT_KEEP_ALIVE_TIMEOUT",
            Self::Authorization => "AUTH_ERROR",
            Self::Server => "SERVER_INITIATED_DISCONNECT",
            Self::Api => "API_INITIATED_DISCONNECT",
        })
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub(super) struct LifecycleSession {
    id: [u8; 16],
    exclusive_thing: Option<Box<str>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) source_ip: Option<IpAddr>,
}

impl State {
    fn lifecycle_principal(
        &self,
        target: &str,
        id: &str,
        now: Duration,
    ) -> Option<Option<Box<str>>> {
        if id.is_empty() || id.contains(['#', '+']) || aws::certificate_principal(target).is_none()
        {
            return None;
        }
        let (region, account) = self.config.iot.as_ref()?;
        let store = self.iot.as_deref()?;
        if !store.accepts_namespace(region, account) || !store.device_active(target, now.as_secs())
        {
            return None;
        }
        Some(store.exclusive_thing(target).map(Box::from))
    }

    pub(super) fn lifecycle_connect(
        &mut self,
        lease: &Lease,
        event: LifecycleConnect,
        now: Duration,
        effects: &mut Vec<Effect>,
    ) {
        if self.iot_lifecycle.contains_key(&lease.epoch) {
            return;
        }
        let Some(target) = self
            .claimed_session(lease)
            .and_then(|session| session.publisher.device_target.as_deref())
        else {
            return;
        };
        let Some(thing) = self.lifecycle_principal(target, &lease.id, now) else {
            return;
        };
        let lifecycle = LifecycleSession {
            id: event.id,
            exclusive_thing: thing,
            source_ip: event.ip,
        };
        let mut payload = lifecycle.payload(&lease.id, target, now, "connected");
        payload["versionNumber"] = json!(lease.epoch);
        if let Some(ip) = event.ip {
            payload["ipAddress"] = json!(ip.to_string());
        }
        self.iot_lifecycle.insert(lease.epoch, lifecycle);
        self.last_iot_epoch = self.last_iot_epoch.max(lease.epoch);
        self.persistence_changes += 1;
        self.record_iot_connack(lease, event.keep_alive, event.socket, now);
        self.log_iot_session(&lease.id, mqx_iot::logging::EventKind::Connect, now);
        self.publish_lifecycle("presence/connected", &lease.id, payload, now, effects);
    }

    pub(super) fn lifecycle_failed(
        &mut self,
        id: &str,
        target: &str,
        event: LifecycleConnect,
        now: Duration,
        effects: &mut Vec<Effect>,
    ) {
        let Some(thing) = self.lifecycle_principal(target, id, now) else {
            return;
        };
        self.log_iot_connect_denied(id, target, event.ip, now);
        let lifecycle = LifecycleSession {
            id: event.id,
            exclusive_thing: thing,
            source_ip: event.ip,
        };
        let mut payload = lifecycle.payload(id, target, now, "connect_failed");
        payload["connectFailureReason"] = json!("AUTHORIZATION_FAILED");
        if let Some(ip) = event.ip {
            payload["ipAddress"] = json!(ip.to_string());
        }
        self.publish_lifecycle("presence/connect_failed", id, payload, now, effects);
    }

    pub(super) fn lifecycle_disconnect(
        &mut self,
        id: &Arc<str>,
        now: Duration,
        reason: LifecycleEnd,
        effects: &mut Vec<Effect>,
    ) {
        if self.iot_lifecycle.is_empty() {
            return;
        }
        let Some(session) = self.sessions.get(id) else {
            return;
        };
        let epoch = session.epoch;
        let Some(lifecycle) = self.iot_lifecycle.get(&epoch) else {
            return;
        };
        let Some(target) = session.publisher.device_target.as_deref() else {
            return;
        };
        let mut payload = lifecycle.payload(id, target, now, "disconnected");
        payload["versionNumber"] = json!(epoch);
        self.log_iot_session(id, mqx_iot::logging::EventKind::Disconnect, now);
        self.iot_lifecycle.remove(&epoch);
        if let Some(reason_name) = reason.name() {
            payload["disconnectReason"] = json!(reason_name);
            payload["clientInitiatedDisconnect"] = json!(matches!(reason, LifecycleEnd::Client));
            self.record_iot_disconnect_reason(
                &Lease {
                    id: id.clone(),
                    epoch,
                },
                reason_name,
            );
        }
        self.publish_lifecycle("presence/disconnected", id, payload, now, effects);
    }

    pub(super) fn lifecycle_subscriptions(
        &mut self,
        id: &str,
        now: Duration,
        subscribed: bool,
        topics: Vec<String>,
        effects: &mut Vec<Effect>,
    ) {
        if topics.is_empty() {
            return;
        }
        let session = &self.sessions[id];
        let Some(lifecycle) = self.iot_lifecycle.get(&session.epoch) else {
            return;
        };
        let Some(target) = session.publisher.device_target.as_deref() else {
            return;
        };
        let (suffix, event) = if subscribed {
            ("subscriptions/subscribed", "subscribed")
        } else {
            ("subscriptions/unsubscribed", "unsubscribed")
        };
        let mut payload = lifecycle.payload(id, target, now, event);
        payload["topics"] = json!(topics);
        self.publish_lifecycle(suffix, id, payload, now, effects);
    }

    fn publish_lifecycle(
        &mut self,
        path: &str,
        id: &str,
        payload: Value,
        now: Duration,
        effects: &mut Vec<Effect>,
    ) {
        let topic = format!("$aws/events/{path}/{id}");
        if mqx_topic::validate_topic_name(&topic).is_err() {
            return;
        }
        let mut source = aws::source();
        source.id = Arc::from(aws::SERVICE_SOURCE);
        let payload = serde_json::to_vec(&payload).expect("JSON Value serializes");
        if payload.len() > 128 * 1024 {
            self.sys_counters.add(Metric::Dropped, 1);
            return;
        }
        self.publish_iot_alert(
            Message {
                source,
                topic: topic.into_boxed_str(),
                payload: Bytes::from(payload),
                qos: QoS::AtLeastOnce,
                retain: false,
                properties: Vec::new(),
                expires: None,
                broker_expires: None,
            }
            .published(now),
            VerdictContext::new(now),
            effects,
        );
    }
}

impl LifecycleSession {
    fn payload(&self, id: &str, target: &str, now: Duration, event: &str) -> Value {
        let mut payload = json!({
            "clientId": id,
            "principalIdentifier": aws::certificate_principal(target).expect("lifecycle principal is a certificate"),
            "sessionIdentifier": uuid(self.id),
            "timestamp": u64::try_from(now.as_millis()).unwrap_or(u64::MAX),
            "eventType": event,
        });
        if let Some(thing) = &self.exclusive_thing {
            payload["thingName"] = json!(thing);
        }
        payload
    }
}

fn uuid(mut bytes: [u8; 16]) -> String {
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let value = u128::from_be_bytes(bytes);
    format!(
        "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
        value >> 96,
        (value >> 80) & 0xffff,
        (value >> 64) & 0xffff,
        (value >> 48) & 0xffff,
        value & 0xffff_ffff_ffff
    )
}
