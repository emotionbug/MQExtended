use std::ops::Bound::{Excluded, Unbounded};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use mqx_iot::{Request, Response};
use serde_json::json;

use super::*;

const HISTORY_TTL: Duration = Duration::from_secs(30 * 60);

#[derive(Debug, Default, Serialize, Deserialize)]
pub(super) struct ConnectionHistory {
    records: BTreeMap<Arc<str>, ConnectionRecord>,
    expires: BTreeSet<(Duration, Arc<str>)>,
}

#[derive(Debug, Serialize, Deserialize)]
struct ConnectionRecord {
    epoch: Epoch,
    target: Arc<str>,
    at: Duration,
    persistent: bool,
    session_expiry: Option<u32>,
    disconnected: bool,
    keep_alive: Option<u16>,
    disconnect_reason: Option<Box<str>>,
    socket: Option<crate::IotSocketInfo>,
}

impl ConnectionHistory {
    fn remove(&mut self, id: &str) {
        if let Some((id, record)) = self.records.remove_entry(id)
            && record.disconnected
        {
            self.expires
                .remove(&(record.at.saturating_add(HISTORY_TTL), id));
        }
    }

    pub(super) fn next_expiry(&self) -> Option<Duration> {
        self.expires.first().map(|(at, _)| *at)
    }

    pub(super) fn expire(&mut self, now: Duration) {
        while self.next_expiry().is_some_and(|at| at <= now) {
            let (_, id) = self.expires.pop_first().unwrap();
            self.records.remove(&id);
        }
    }
}

impl State {
    pub(super) fn record_iot_claim(&mut self, id: &Arc<str>, now: Duration) {
        let session = &self.sessions[id];
        if let Some(target) = certificate_target(session) {
            let history = self.iot_connections.get_or_insert_with(Box::default);
            history.remove(id);
            history.records.insert(
                id.clone(),
                ConnectionRecord {
                    epoch: session.epoch,
                    target: target.clone(),
                    at: now,
                    persistent: session.persistent(),
                    session_expiry: session.v5.as_ref().map(|v5| v5.session_expiry),
                    disconnected: false,
                    keep_alive: None,
                    disconnect_reason: None,
                    socket: None,
                },
            );
        } else if let Some(history) = self
            .iot_connections
            .active_mut(|h| h.records.contains_key(id))
        {
            // A new non-IoT connection must never see history from that client ID.
            history.remove(id);
        }
    }

    pub(super) fn record_iot_disconnect(&mut self, id: &Arc<str>, now: Duration, api: bool) {
        let Some(history) = self
            .iot_connections
            .active_mut(|h| h.records.contains_key(id))
        else {
            return;
        };
        let session = &self.sessions[id];
        if let Some(record) = history.records.get_mut(id)
            && record.epoch == session.epoch
            && !record.disconnected
        {
            record.at = now;
            record.session_expiry = session.v5.as_ref().map(|v5| v5.session_expiry);
            record.disconnected = true;
            if api {
                record.disconnect_reason = Some("API_INITIATED_DISCONNECT".into());
            }
            history
                .expires
                .insert((now.saturating_add(HISTORY_TTL), id.clone()));
        }
    }

    pub(super) fn record_iot_connack(
        &mut self,
        lease: &Lease,
        keep_alive: u16,
        socket: Option<crate::IotSocketInfo>,
        now: Duration,
    ) {
        if let Some(record) = self.iot_connection_record(lease)
            && !record.disconnected
            && record.keep_alive.is_none()
        {
            record.keep_alive = Some(keep_alive);
            record.socket = socket;
            record.at = now;
        }
    }

    pub(super) fn record_iot_disconnect_reason(&mut self, id: &str, epoch: Epoch, reason: &str) {
        if let Some(record) = self
            .iot_connections
            .active_mut(|h| h.records.contains_key(id))
            .and_then(|history| history.records.get_mut(id))
            .filter(|record| record.epoch == epoch && record.disconnect_reason.is_none())
        {
            record.disconnect_reason = Some(reason.into());
        }
    }

    fn iot_connection_record(&mut self, lease: &Lease) -> Option<&mut ConnectionRecord> {
        self.iot_connections
            .active_mut(|h| h.records.contains_key(&lease.id))?
            .records
            .get_mut(&lease.id)
            .filter(|record| record.epoch == lease.epoch)
    }

    pub(super) fn apply_iot_connection(
        &mut self,
        request: Request,
        include_socket_information: bool,
        now: Duration,
        effects: &mut Vec<Effect>,
    ) -> Response {
        let Some(id) = request.path.get(1).filter(|id| valid_client_id(id)) else {
            return aws::invalid("Invalid MQTT client ID");
        };
        let suffix = match request.action.as_str() {
            "GetConnection" | "DeleteConnection" => &[][..],
            "ListSubscriptions" => &["subscriptions"][..],
            "SendDirectMessage" => &["messages"][..],
            _ => unreachable!("only connection actions are dispatched here"),
        };
        if request.mqtt
            || request
                .path
                .first()
                .is_none_or(|root| root != "connections")
            || !request.path[2..]
                .iter()
                .map(String::as_str)
                .eq(suffix.iter().copied())
            || (!request.body.is_empty() && request.action != "SendDirectMessage")
        {
            return aws::invalid("Invalid connection request");
        }
        let session = self
            .sessions
            .get(id.as_str())
            .filter(|s| managed(s) && s.expires.is_none_or(|at| at > now));
        match request.action.as_str() {
            "GetConnection" => {
                self.get_iot_connection(id, session, &request, include_socket_information, now)
            }
            "ListSubscriptions" => list_subscriptions(session, &request),
            "DeleteConnection" => {
                let (clean, prevent_will) = match delete_options(&request) {
                    Ok(options) => options,
                    Err(error) => return error,
                };
                let Some(session) = session else {
                    return not_found();
                };
                let id = session.publisher.id.clone();
                self.delete_iot_connection(id, now, clean, prevent_will, effects)
            }
            "SendDirectMessage" => {
                let Some(session) = session.filter(|s| s.owner.is_some()) else {
                    return not_found();
                };
                let lease = Lease {
                    id: session.publisher.id.clone(),
                    epoch: session.epoch,
                };
                self.send_iot_direct(request, &lease, now, effects)
            }
            _ => unreachable!(),
        }
    }

    fn get_iot_connection(
        &self,
        id: &str,
        session: Option<&Session>,
        request: &Request,
        include_socket_information: bool,
        now: Duration,
    ) -> Response {
        if let Err(error) = only_query(request, &["includeSocketInformation"]) {
            return error;
        }
        let connected = session.is_some_and(|s| s.owner.is_some());
        let history = self
            .iot_connections
            .as_ref()
            .and_then(|h| h.records.get(id))
            .filter(|record| {
                if connected {
                    session.is_some_and(|s| s.epoch == record.epoch) && !record.disconnected
                } else {
                    record.disconnected && now < record.at.saturating_add(HISTORY_TTL)
                }
            });
        if !connected && history.is_none() {
            return not_found();
        }
        let mut value = json!({"connected": connected, "clientId": id});
        if let Some(persistent) = session
            .map(Session::persistent)
            .or_else(|| history.map(|r| r.persistent))
        {
            value["cleanSession"] = json!(!persistent);
        }
        if let Some(expiry) = history
            .and_then(|r| r.session_expiry)
            .or_else(|| session.and_then(|s| s.v5.as_ref().map(|v5| v5.session_expiry)))
        {
            value["sessionExpiry"] = json!(expiry);
        }
        if let Some(record) = history {
            let time = u64::try_from(record.at.as_millis()).unwrap_or(u64::MAX);
            value[if connected {
                "connectedSince"
            } else {
                "disconnectedSince"
            }] = json!(time);
            if let Some(keep_alive) = record.keep_alive {
                value["keepAliveDuration"] = json!(keep_alive);
            }
            if !connected && let Some(reason) = &record.disconnect_reason {
                value["disconnectReason"] = json!(reason);
            }
            if include_socket_information && let Some(socket) = record.socket {
                value["sourceIp"] = json!(socket.source_addr.ip().to_string());
                value["sourcePort"] = json!(socket.source_addr.port());
                if let Some(target) = socket.target_addr {
                    value["targetIp"] = json!(target.ip().to_string());
                    value["targetPort"] = json!(target.port());
                }
            }
        }
        let target = session
            .and_then(|s| s.publisher.device_target.as_deref())
            .or_else(|| history.map(|r| r.target.as_ref()));
        if let Some(thing) = target.and_then(|target| self.iot.as_ref()?.attached_thing(target, id))
        {
            value["thingName"] = json!(thing);
        }
        Response::json(200, value)
    }

    fn delete_iot_connection(
        &mut self,
        id: Arc<str>,
        now: Duration,
        clean: bool,
        prevent_will: bool,
        effects: &mut Vec<Effect>,
    ) -> Response {
        let connected = self.sessions[&id].owner.is_some();
        if connected {
            self.lifecycle_disconnect(&id, now, LifecycleEnd::Api, effects);
            let session = self.sessions.get_mut(&id).unwrap();
            if let Some(owner) = session.owner.take() {
                Self::unindex_owner(
                    &mut self.active_nodes,
                    &mut self.active_users,
                    owner,
                    session,
                );
            }
            effects.push(Effect::Kick(session.epoch));
            self.record_iot_disconnect(&id, now, true);
        }
        let will = (connected || clean || prevent_will)
            .then(|| self.take_will(&id, now))
            .flatten()
            .filter(|_| !prevent_will);
        if clean {
            self.remove_session(&id);
            self.persistence_changes += 1;
        } else if connected {
            self.offline(id, now, true, effects);
        }
        if let Some(will) = will {
            self.publish_will(will, now, effects);
        }
        Response::empty(200)
    }

    fn send_iot_direct(
        &mut self,
        request: Request,
        lease: &Lease,
        now: Duration,
        effects: &mut Vec<Effect>,
    ) -> Response {
        let allowed = [
            "topic",
            "confirmation",
            "timeout",
            "contentType",
            "responseTopic",
            "x-amz-mqtt5-user-properties",
            "x-amz-mqtt5-payload-format-indicator",
            "x-amz-mqtt5-correlation-data",
        ];
        if let Err(error) = only_query(&request, &allowed) {
            return error;
        }
        let confirmation = match aws::confirmation_timeout(&request) {
            Ok(timeout) => timeout,
            Err(error) => return error,
        };
        let nonce = request.nonce;
        let message = match aws::direct_message(request, lease.epoch, confirmation, now) {
            Ok(message) => message,
            Err(error) => return error,
        };
        if publish_oversize(&self.config, message.payload.len()) {
            return Response::error(
                413,
                "RequestEntityTooLargeException",
                "MQTT payload exceeds the broker limit",
            );
        }
        if !self.iot_direct_allowed(lease, &message, now) {
            return Response::error(
                403,
                "ForbiddenException",
                "The receiver cannot receive this MQTT topic",
            );
        }
        let session = self.sessions.get_mut(&lease.id).unwrap();
        if confirmation.is_some() && session.max_qos == QoS::AtMostOnce {
            return aws::invalid("Delivery confirmation requires a receiver that supports QoS 1");
        }
        if session.inbox.is_some()
            && !self
                .queue_expiry
                .accepts(&self.config, message.payload.len())
        {
            return aws::throttled();
        }
        if self.retained.changed.position != 0 {
            message.identify(&mut self.last_publication);
        }
        let qos = message.qos;
        let packet = Delivery {
            message: Arc::new(message),
            qos,
            retain: false,
            dedup_id: None,
            subscription_identifier: 0,
        };
        // No subscription routing or rule evaluation; only the observed epoch
        // can consume this packet, and it must never be replayed on reconnect.
        deliver(
            session,
            packet,
            &self.config,
            effects,
            &mut self.sys_counters,
            &mut self.persistence_changes,
            !self.storage_pressure.is_empty(),
        );
        self.queue_expiry.update(session);
        if confirmation.is_some() {
            // The runtime constructs the external reply after observing PUBACK.
            Response::empty(200)
        } else {
            aws::direct_response(nonce, false)
        }
    }

    pub(super) fn iot_direct_allowed(
        &self,
        lease: &Lease,
        message: &Message,
        now: Duration,
    ) -> bool {
        let Some(session) = self.claimed_session(lease).filter(|s| managed(s)) else {
            return false;
        };
        let receiver = &session.publisher;
        let acl = self.acl_at(VerdictContext::new(now));
        message.source.security == lease.epoch
            && !message.expired(now)
            && aws::allows_republish(&message.topic)
            && receiver.external.is_none()
            && acl.file_or_dynamic_allows(receiver, &message.topic, Access::Read)
            && acl.session_check(session, &message.topic, Access::Read) == AclDecision::Allow
    }
}

fn managed(session: &Session) -> bool {
    certificate_target(session).is_some()
}

fn certificate_target(session: &Session) -> Option<&Arc<str>> {
    let target = session.publisher.device_target.as_ref()?;
    let (scope, id) = target.strip_prefix("arn:aws:iot:")?.rsplit_once(":cert/")?;
    (!session.bridge
        && session.internal_bridge.is_none()
        && scope.split_once(':').is_some()
        && id.len() == 64
        && id.bytes().all(|c| c.is_ascii_hexdigit()))
    .then_some(target)
}

fn valid_client_id(id: &str) -> bool {
    !id.is_empty()
        && !id.starts_with('$')
        && id.chars().take(129).count() <= 128
        && mqx_codec::validate_utf8(id.as_bytes()).is_ok()
}

fn not_found() -> Response {
    Response::error(
        404,
        "ResourceNotFoundException",
        "MQTT client connection not found",
    )
}

fn only_query(request: &Request, allowed: &[&str]) -> Result<(), Response> {
    if request
        .query
        .keys()
        .any(|name| !allowed.contains(&name.as_str()))
    {
        return Err(aws::invalid(
            "Query parameter is not supported for this operation",
        ));
    }
    Ok(())
}

fn boolean(request: &Request, name: &str) -> Result<bool, Response> {
    match request.query.get(name).map(String::as_str) {
        None | Some("false") => Ok(false),
        Some("true") => Ok(true),
        _ => Err(aws::invalid(
            "Expected true or false for a Boolean query parameter",
        )),
    }
}

fn delete_options(request: &Request) -> Result<(bool, bool), Response> {
    only_query(request, &["cleanSession", "preventWillMessage"])?;
    Ok((
        boolean(request, "cleanSession")?,
        boolean(request, "preventWillMessage")?,
    ))
}

fn list_subscriptions(session: Option<&Session>, request: &Request) -> Response {
    if let Err(error) = only_query(request, &["maxResults", "nextToken"]) {
        return error;
    }
    let limit = match request.query.get("maxResults") {
        None => 20,
        Some(value) => match value
            .parse::<usize>()
            .ok()
            .filter(|n| (1..=200).contains(n))
        {
            Some(n) => n,
            None => return aws::invalid("maxResults must be between 1 and 200"),
        },
    };
    let Some(session) = session else {
        return not_found();
    };
    let cursor = match request.query.get("nextToken") {
        Some(token) => {
            let Some(cursor) = decode_cursor(token, session.epoch) else {
                return aws::invalid("Invalid nextToken for this session");
            };
            cursor
        }
        None => String::new(),
    };
    let mut entries = session
        .filters
        .range::<str, _>((Excluded(cursor.as_str()), Unbounded));
    let mut last = "";
    let subscriptions: Vec<_> = entries
        .by_ref()
        .take(limit)
        .map(|(filter, entry)| {
            last = filter;
            json!({"topicFilter": filter, "qos": entry.subscription.qos as u8})
        })
        .collect();
    let mut response = json!({"subscriptions": subscriptions});
    if entries.next().is_some() {
        let mut token = Vec::with_capacity(8 + last.len());
        token.extend_from_slice(&session.epoch.to_be_bytes());
        token.extend_from_slice(last.as_bytes());
        response["nextToken"] = json!(URL_SAFE_NO_PAD.encode(token));
    }
    Response::json(200, response)
}

fn decode_cursor(token: &str, epoch: Epoch) -> Option<String> {
    if token.len() > 4 * 21_848 {
        return None;
    }
    let decoded = URL_SAFE_NO_PAD.decode(token).ok()?;
    let (owner, filter) = decoded.split_at_checked(8)?;
    if owner != epoch.to_be_bytes() || filter.is_empty() || filter.len() > usize::from(u16::MAX) {
        return None;
    }
    let filter = std::str::from_utf8(filter).ok()?;
    if validate_topic_filter(filter).is_err() {
        return None;
    }
    Some(filter.to_owned())
}

#[cfg(test)]
mod tests;
