//! AWS IoT's broker-owned MQTT namespace and its IoT Data REST wire shapes.

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use base64::{Engine, engine::general_purpose::STANDARD};
use mqx_codec::{QoS, validate_utf8};
use mqx_iot::{Request, Response};
use mqx_topic::validate_topic_name;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    BrokerError,
    inbox::{MAX_MESSAGE_AGE, Message, PublishProperty, Publisher},
    retained::Retained,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct MqttScope {
    region: String,
    account: String,
    nonce: [u8; 16],
}

impl MqttScope {
    pub(crate) fn new(scope: &(String, String)) -> Result<Self, BrokerError> {
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).map_err(BrokerError::ClientId)?;
        Ok(Self {
            region: scope.0.clone(),
            account: scope.1.clone(),
            nonce,
        })
    }

    pub(crate) fn request(self, topic: &str, body: &[u8], now: Duration) -> Option<Request> {
        mqx_iot::mqtt_request(
            topic,
            body,
            &self.region,
            &self.account,
            now.as_secs(),
            self.nonce,
        )
    }
}

pub(crate) fn shadow_topic(topic: &str) -> Option<(&str, &str)> {
    thing_service(topic, "shadow")
}

pub(crate) fn jobs_topic(topic: &str) -> Option<(&str, &str)> {
    thing_service(topic, "jobs")
}

fn thing_service<'a>(topic: &'a str, service: &str) -> Option<(&'a str, &'a str)> {
    let (thing, tail) = topic.strip_prefix("$aws/things/")?.split_once('/')?;
    let path = tail.strip_prefix(service)?;
    let path = if path.is_empty() {
        path
    } else {
        path.strip_prefix('/')?
    };
    Some((thing, path))
}

fn shadow_operation(path: &str) -> &str {
    path.strip_prefix("name/")
        .and_then(|named| named.split_once('/'))
        .map_or(path, |(_, op)| op)
}

pub(crate) fn shadow_request(path: &str) -> bool {
    matches!(shadow_operation(path), "get" | "update" | "delete")
}

pub(crate) fn shadow_reply(path: &str) -> bool {
    matches!(
        shadow_operation(path),
        "get/accepted"
            | "get/rejected"
            | "update/accepted"
            | "update/rejected"
            | "update/delta"
            | "update/documents"
            | "delete/accepted"
            | "delete/rejected"
    )
}

pub(crate) fn service_thing(topic: &str) -> Option<&str> {
    shadow_topic(topic)
        .or_else(|| jobs_topic(topic))
        .map(|(thing, _)| thing)
}

pub(crate) fn broadcast_thing(topic: &str) -> Option<&str> {
    if let Some((thing, path)) = shadow_topic(topic) {
        return shadow_reply(path).then_some(thing);
    }
    let (thing, path) = jobs_topic(topic)?;
    matches!(path, "notify" | "notify-next").then_some(thing)
}

pub(crate) fn job_reply_thing(topic: &str) -> Option<&str> {
    let (thing, path) = jobs_topic(topic)?;
    (path.ends_with("/accepted") || path.ends_with("/rejected")).then_some(thing)
}

pub(crate) fn topic_resource(scope: &(String, String), kind: &str, key: &str) -> String {
    ["arn:aws:iot:", &scope.0, ":", &scope.1, ":", kind, "/", key].concat()
}

pub(crate) fn basic_ingest(topic: &str) -> bool {
    topic == "$aws/rules" || topic.starts_with("$aws/rules/")
}

pub(crate) fn valid_ingest(topic: &str) -> bool {
    topic
        .strip_prefix("$aws/rules/")
        .map(|tail| tail.split('/').next().unwrap())
        .is_some_and(|name| {
            !name.is_empty()
                && name.len() <= 128
                && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
        })
}

pub(crate) fn event_topic(topic: &str) -> bool {
    topic == "$aws/events" || topic.starts_with("$aws/events/")
}

/// Parse only registered device certificate ARNs, not bootstrap or custom
/// authorizer markers. The Store separately verifies active registration.
pub(crate) fn certificate_principal(target: &str) -> Option<&str> {
    let mut parts = target.splitn(6, ':');
    if parts.next()? != "arn" || parts.next()? != "aws" || parts.next()? != "iot" {
        return None;
    }
    if parts.next()?.is_empty() || parts.next()?.is_empty() {
        return None;
    }
    let id = parts.next()?.strip_prefix("cert/")?;
    (id.len() == 64 && id.bytes().all(|byte| byte.is_ascii_hexdigit())).then_some(id)
}

pub(crate) fn reserved(topic: &str) -> bool {
    topic.starts_with("$aws/")
        && (shadow_topic(topic).is_some()
            || mqx_iot::jobs::reserved_mqtt(topic)
            || mqx_iot::provisioning::reserved(topic)
            || basic_ingest(topic)
            || event_topic(topic))
}

// A wire MQTT client ID cannot contain NUL, including certificate mappings.
pub(crate) const SERVICE_SOURCE: &str = "\0aws-iot-service";
pub(crate) const DIRECT_SOURCE: &str = "\0aws-iot-direct";

pub(crate) fn direct_nonce(message: &Message) -> Option<[u8; 16]> {
    if message.source.id.as_ref() != DIRECT_SOURCE {
        return None;
    }
    let mut nonce = [0; 16];
    let count = STANDARD
        .decode_slice(message.source.username.as_deref()?, &mut nonce)
        .ok()?;
    (count == nonce.len()).then_some(nonce)
}

pub(crate) fn retained_topic_visible(topic: &str) -> bool {
    visible_topic(topic) && !aws_topic(topic)
}

pub(crate) fn allows_republish(topic: &str) -> bool {
    retained_topic_visible(topic)
}

fn aws_topic(topic: &str) -> bool {
    topic == "$aws" || topic.starts_with("$aws/")
}

// These are broker publications, not actions performed as an anonymous MQTT login.
pub(crate) fn source(id: &'static str) -> Publisher {
    Publisher {
        id: Arc::from(id),
        username: None,
        security: 0,
        dynamic_security: None,
        external: None,
        device_target: None,
    }
}

pub(crate) fn invalid(message: &str) -> Response {
    Response::error(400, "InvalidRequestException", message)
}

pub(crate) fn unauthorized(message: &str) -> Response {
    Response::error(401, "UnauthorizedException", message)
}

pub(crate) fn forbidden(message: &str) -> Response {
    Response::error(403, "UnauthorizedException", message)
}

pub(crate) fn compatible_namespace(
    store: Option<&mqx_iot::Store>,
    scope: Option<&(String, String)>,
) -> bool {
    store
        .zip(scope)
        .is_none_or(|(store, (region, account))| store.accepts_namespace(region, account))
}

pub(crate) fn throttled() -> Response {
    Response::error(429, "ThrottlingException", "IoT rule action queue is full")
}

pub(crate) fn publish(request: Request) -> Result<Message, Response> {
    if request.query.keys().any(|name| {
        !matches!(
            name.as_str(),
            "qos"
                | "retain"
                | "messageExpiry"
                | "contentType"
                | "responseTopic"
                | "x-amz-mqtt5-payload-format-indicator"
                | "x-amz-mqtt5-correlation-data"
                | "x-amz-mqtt5-user-properties"
        )
    }) {
        return Err(invalid("Unsupported Publish parameter"));
    }
    let topic = request.path.get(1..).unwrap_or_default().join("/");
    if aws_topic(&topic) && !valid_ingest(&topic) {
        return Err(forbidden("This MQTT topic is owned by AWS IoT"));
    }
    if !valid_publish_topic(&topic) {
        return Err(invalid("Invalid MQTT topic"));
    }
    if request.body.len() > 128 * 1024 {
        return Err(invalid("MQTT payload exceeds 128 KiB"));
    }
    let query = |name| request.query.get(name).map(String::as_str);
    let qos = match query("qos") {
        None | Some("0") => QoS::AtMostOnce,
        Some("1") => QoS::AtLeastOnce,
        _ => return Err(invalid("qos must be 0 or 1")),
    };
    let retain = match query("retain") {
        None | Some("false") => false,
        Some("true") if !basic_ingest(&topic) => true,
        _ => return Err(invalid("Invalid retain value for the topic")),
    };
    let now = Duration::from_secs(request.now);
    let expires = if let Some(value) = query("messageExpiry") {
        let seconds = value
            .parse()
            .ok()
            .filter(|n| (1..=604_800).contains(n))
            .ok_or_else(|| invalid("messageExpiry must be between 1 and 604800 seconds"))?;
        Message::expiry(now, seconds)
    } else {
        None
    };
    let properties = publish_properties(&request)?;
    Ok(Message {
        source: source(""),
        topic: topic.into_boxed_str(),
        payload: request.body.into(),
        qos,
        retain,
        properties,
        expires,
        broker_expires: None,
    })
}

pub(crate) fn confirmation_timeout(request: &Request) -> Result<Option<Duration>, Response> {
    match request.query.get("confirmation").map(String::as_str) {
        None | Some("false") => Ok(None),
        Some("true") => {
            let seconds = match request.query.get("timeout") {
                None => 5,
                Some(value) => value
                    .parse()
                    .ok()
                    .filter(|n| (1..=15).contains(n))
                    .ok_or_else(|| invalid("timeout must be between 1 and 15 seconds"))?,
            };
            Ok(Some(Duration::from_secs(seconds)))
        }
        _ => Err(invalid("confirmation must be true or false")),
    }
}

pub(crate) fn direct_response(mut nonce: [u8; 16], confirmed: bool) -> Response {
    nonce[6] = (nonce[6] & 0x0f) | 0x40;
    nonce[8] = (nonce[8] & 0x3f) | 0x80;
    let id = u128::from_be_bytes(nonce);
    let trace = format!(
        "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
        id >> 96,
        (id >> 80) & 0xffff,
        (id >> 64) & 0xffff,
        (id >> 48) & 0xffff,
        id & 0xffff_ffff_ffff,
    );
    let message = if confirmed {
        "PUBACK received"
    } else {
        "Direct delivery requested"
    };
    Response::json(200, json!({"message": message, "traceId": trace}))
}

pub(crate) fn direct_message(
    mut request: Request,
    epoch: u64,
    confirmation: Option<Duration>,
    now: Duration,
) -> Result<Message, Response> {
    let topic = request
        .query
        .remove("topic")
        .filter(|topic| valid_publish_topic(topic) && !aws_topic(topic))
        .ok_or_else(|| invalid("Invalid or reserved direct message topic"))?;
    if request.body.len() > 128 * 1024 {
        return Err(Response::error(
            413,
            "RequestEntityTooLargeException",
            "MQTT payload exceeds 128 KiB",
        ));
    }
    let properties = publish_properties(&request)?;
    let mut source = source(DIRECT_SOURCE);
    // These fields are internal correlation metadata, not an MQTT login.
    source.security = epoch;
    source.username = confirmation.map(|_| Arc::from(STANDARD.encode(request.nonce)));
    Ok(Message {
        source,
        topic: topic.into_boxed_str(),
        payload: request.body.into(),
        qos: if confirmation.is_some() {
            QoS::AtLeastOnce
        } else {
            QoS::AtMostOnce
        },
        retain: false,
        properties,
        expires: None,
        // The request clock is in whole seconds; do not lose part of the
        // confirmation window to truncation before the request was admitted.
        broker_expires: Some(now.saturating_add(
            confirmation.map_or(Duration::from_secs(30), |wait| {
                wait + Duration::from_secs(1)
            }),
        )),
    })
}

fn publish_properties(request: &Request) -> Result<Vec<PublishProperty>, Response> {
    let query = |name| request.query.get(name).map(String::as_str);
    let mut properties = Vec::new();
    if let Some(value) = query("contentType") {
        if !mqtt_string(value) {
            return Err(invalid("Invalid MQTT content type"));
        }
        properties.push(PublishProperty::ContentType(value.into()));
    }
    if let Some(value) = query("responseTopic") {
        if !valid_publish_topic(value) || aws_topic(value) {
            return Err(invalid("Invalid MQTT response topic"));
        }
        properties.push(PublishProperty::ResponseTopic(value.into()));
    }
    if let Some(value) = query("x-amz-mqtt5-payload-format-indicator") {
        let format = match value {
            "UNSPECIFIED_BYTES" => 0,
            "UTF8_DATA" if std::str::from_utf8(&request.body).is_ok() => 1,
            _ => return Err(invalid("Invalid MQTT payload format")),
        };
        properties.push(PublishProperty::PayloadFormat(format));
    }
    if let Some(value) = query("x-amz-mqtt5-correlation-data") {
        let data = decode_property(value)?;
        properties.push(PublishProperty::CorrelationData(data.into()));
    }
    if let Some(value) = query("x-amz-mqtt5-user-properties") {
        let data = decode_property(value)?;
        let pairs: Vec<BTreeMap<String, String>> = serde_json::from_slice(&data)
            .map_err(|_| invalid("Invalid MQTT user-properties JSON"))?;
        for pair in pairs {
            if pair.len() != 1 {
                return Err(invalid(
                    "Each MQTT user property must be a single name/value pair",
                ));
            }
            let (name, value) = pair.into_iter().next().unwrap();
            if !mqtt_string(&name) || !mqtt_string(&value) {
                return Err(invalid("Invalid MQTT user property"));
            }
            properties.push(PublishProperty::User(name, value));
        }
    }
    Ok(properties)
}

fn decode_property(value: &str) -> Result<Vec<u8>, Response> {
    if value.len() > 4 * 21_846 {
        return Err(invalid("MQTT property is too large"));
    }
    STANDARD
        .decode(value)
        .ok()
        .filter(|b| b.len() <= usize::from(u16::MAX))
        .ok_or_else(|| invalid("Invalid base64 MQTT property"))
}

fn mqtt_string(value: &str) -> bool {
    value.len() <= usize::from(u16::MAX) && validate_utf8(value.as_bytes()).is_ok()
}

fn valid_publish_topic(topic: &str) -> bool {
    topic.len() <= 256
        && mqtt_string(topic)
        && validate_topic_name(topic).is_ok()
        && visible_topic(topic)
}

fn visible_topic(topic: &str) -> bool {
    !topic.starts_with("$SYS")
        && !topic.starts_with("$share")
        && !topic.starts_with(crate::control::PREFIX)
}

fn last_modified(message: &Message, stored_at: Option<Duration>) -> u64 {
    stored_at
        .or_else(|| {
            message
                .broker_expires
                .map(|expires| expires.saturating_sub(MAX_MESSAGE_AGE))
        })
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

pub(crate) fn get_retained(
    request: &Request,
    retained: &Retained,
    max_age: Option<Duration>,
) -> Response {
    if !request.query.is_empty() || !request.body.is_empty() {
        return invalid("GetRetainedMessage does not take query parameters or a body");
    }
    let topic = request.path.get(1..).unwrap_or_default().join("/");
    if !mqtt_string(&topic) || validate_topic_name(&topic).is_err() {
        return invalid("Invalid MQTT topic");
    }
    if retained_topic_visible(&topic)
        && let Some((message, stored_at)) = retained.get_stored(&topic)
        && !Retained::expired(
            message,
            stored_at,
            Duration::from_secs(request.now),
            max_age,
        )
    {
        let mut response = json!({
            "topic": topic,
            "qos": message.qos as u8,
            "payload": STANDARD.encode(&message.payload),
            "lastModifiedTime": last_modified(message, stored_at),
        });
        let user_properties: Vec<_> = message
            .properties
            .iter()
            .filter_map(|p| match p {
                PublishProperty::User(name, value) => Some(json!({(name): value})),
                _ => None,
            })
            .collect();
        if !user_properties.is_empty() {
            response["userProperties"] = Value::String(
                STANDARD
                    .encode(serde_json::to_vec(&user_properties).expect("JSON values serialize")),
            );
        }
        return Response::json(200, response);
    }
    Response::error(
        404,
        "ResourceNotFoundException",
        "Retained message not found",
    )
}

pub(crate) fn list_retained(
    request: &Request,
    retained: &Retained,
    max_age: Option<Duration>,
) -> Response {
    if !request.body.is_empty()
        || request
            .query
            .keys()
            .any(|name| !matches!(name.as_str(), "maxResults" | "nextToken"))
    {
        return invalid("Unsupported ListRetainedMessages request");
    }
    let limit = match request.query.get("maxResults") {
        Some(value) => match value
            .parse::<usize>()
            .ok()
            .filter(|n| (1..=200).contains(n))
        {
            Some(limit) => limit,
            None => return invalid("maxResults must be between 1 and 200"),
        },
        None => 100,
    };
    let cursor = match request.query.get("nextToken") {
        Some(token) => match decode_property(token)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
        {
            Some(topic) if validate_topic_name(&topic).is_ok() => topic,
            _ => return invalid("Invalid nextToken"),
        },
        None => String::new(),
    };
    let now = Duration::from_secs(request.now);
    let mut entries = retained
        .stored_after(&cursor)
        .filter(|(message, stored_at)| !Retained::expired(message, *stored_at, now, max_age));
    let mut last = "";
    let topics: Vec<_> = entries
        .by_ref()
        .take(limit)
        .map(|(message, stored_at)| {
            last = &message.topic;
            json!({
                "topic": message.topic,
                "qos": message.qos as u8,
                "payloadSize": message.payload.len(),
                "lastModifiedTime": last_modified(message, stored_at),
            })
        })
        .collect();
    let token = entries.next().map(|_| STANDARD.encode(last));
    Response::json(200, json!({"retainedTopics": topics, "nextToken": token}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retained_pages_resume_in_topic_order_after_restore() {
        let mut retained = Retained::default();
        for topic in [
            "a/b",
            "$aws/events/test",
            "a-",
            "a!",
            "$SYS/state",
            "a",
            "$other",
        ] {
            let message = Message {
                source: source("publisher"),
                topic: topic.into(),
                payload: bytes::Bytes::from_static(b"x"),
                qos: QoS::AtLeastOnce,
                retain: true,
                properties: Vec::new(),
                expires: (topic == "a!").then(|| Duration::from_secs(10)),
                broker_expires: None,
            }
            .published(Duration::from_millis(1500));
            retained.store(&message, Some(Duration::from_millis(1500)));
        }
        let snapshot = rmp_serde::to_vec(&retained).unwrap();
        let restored: Retained = rmp_serde::from_slice(&snapshot).unwrap();
        let mut request = Request {
            action: "ListRetainedMessages".into(),
            path: vec!["retainedTopics".into()],
            body: Vec::new(),
            region: "us-east-1".into(),
            account: "123456789012".into(),
            now: 10,
            query: BTreeMap::from([("maxResults".into(), "2".into())]),
            nonce: [0; 16],
            mqtt: false,
        };
        let page = |retained| {
            let response = list_retained(&request, retained, None);
            assert_eq!(response.status, 200);
            serde_json::from_slice::<Value>(&response.body).unwrap()
        };
        let first = page(&retained);
        assert_eq!(page(&restored), first);
        assert_eq!(first["retainedTopics"][0]["topic"], "$other");
        assert_eq!(first["retainedTopics"][1]["topic"], "a");
        assert_eq!(first["retainedTopics"][1]["lastModifiedTime"], 1500);
        let cursor = first["nextToken"].as_str().unwrap();
        request.query.insert("nextToken".into(), cursor.into());
        let response = list_retained(&request, &restored, None);
        let second: Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(second["retainedTopics"][0]["topic"], "a-");
        assert_eq!(second["retainedTopics"][1]["topic"], "a/b");
        assert!(second["nextToken"].is_null());

        let remove = Arc::new(Message {
            source: source("publisher"),
            topic: "a".into(),
            payload: bytes::Bytes::new(),
            qos: QoS::AtLeastOnce,
            retain: true,
            properties: Vec::new(),
            expires: None,
            broker_expires: None,
        });
        retained.clear_existing(&remove);
        assert_eq!(list_retained(&request, &retained, None).body, response.body);
        request.action = "GetRetainedMessage".into();
        request.path = vec!["retainedTopics".into(), "a".into(), "b".into()];
        request.query.clear();
        let response = get_retained(&request, &restored, None);
        assert_eq!(response.status, 200);
        let message: Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(
            message["lastModifiedTime"],
            second["retainedTopics"][1]["lastModifiedTime"]
        );
    }
}
