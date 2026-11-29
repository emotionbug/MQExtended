mod sitewise;

use std::{borrow::Cow, collections::BTreeMap, fmt::Write, str};

use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use chrono::{DateTime, SecondsFormat, Utc};
use http_body_util::Full;
use hyper::{Method, Request, http::uri::PathAndQuery};
use mqx_iot::rule_actions::{Action, Dimension, Epoch, Kind, measure_name};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::{
    DeliveryError,
    destination::{Binding, Resource},
    protocol,
};

const JSON_1_0: &str = "application/x-amz-json-1.0";
const JSON_1_1: &str = "application/x-amz-json-1.1";
const JSON: &str = "application/json";
const QUERY: &str = "application/x-www-form-urlencoded; charset=utf-8";
const MIB: usize = 1024 * 1024;
const UNRESERVED: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

pub(super) fn request(
    binding: &Binding,
    action: Action,
    mut payload: Vec<u8>,
    processed_at_ms: i64,
) -> Result<Request<Full<Bytes>>, DeliveryError> {
    let Resource::Extended {
        resource,
        secondary_resource,
        resource_arn,
        log_stream,
        ..
    } = &binding.resource
    else {
        return Err(DeliveryError::NotApproved);
    };
    let arn = || resource_arn.as_deref().ok_or(DeliveryError::NotApproved);
    let secondary = || {
        secondary_resource
            .as_deref()
            .ok_or(DeliveryError::NotApproved)
    };
    let mut builder = Request::builder();
    let mut method = Method::POST;
    let mut target = PathAndQuery::from_static("/");
    let (operation, content_type, body) = match action {
        Action::DynamoDb {
            hash_key_field,
            hash_key_value,
            hash_key_type,
            range_key_field,
            range_key_value,
            range_key_type,
            payload_field,
            ..
        } => {
            if payload.len() > 400 * 1024 {
                return Err(DeliveryError::Payload);
            }
            let mut item = BTreeMap::new();
            item.insert(
                hash_key_field,
                key(hash_key_value, hash_key_type.as_deref()),
            );
            if let (Some(field), Some(value)) = (range_key_field, range_key_value) {
                item.insert(field, key(value, range_key_type.as_deref()));
            }
            let attribute = match serde_json::from_slice::<Value>(&payload) {
                Ok(value) => ddb_value(value, 0)?,
                Err(_) => Attribute::B(STANDARD.encode(payload)),
            };
            item.insert(payload_field.unwrap_or_else(|| "payload".into()), attribute);
            (
                Some("DynamoDB_20120810.PutItem"),
                JSON_1_0,
                put_item(arn()?, item)?,
            )
        }
        Action::DynamoDbV2 { .. } => {
            if payload.len() > 400 * 1024 {
                return Err(DeliveryError::Payload);
            }
            let map: Map<String, Value> =
                serde_json::from_slice(&payload).map_err(|_| DeliveryError::Payload)?;
            if map.is_empty() {
                return Err(DeliveryError::Payload);
            }
            let item = ddb_map(map, 0)?;
            (
                Some("DynamoDB_20120810.PutItem"),
                JSON_1_0,
                put_item(arn()?, item)?,
            )
        }
        Action::Kinesis { partition_key, .. } => {
            if payload.len() + partition_key.len() > 10 * MIB {
                return Err(DeliveryError::Payload);
            }
            #[derive(Serialize)]
            #[serde(rename_all = "PascalCase")]
            struct PutRecord<'a> {
                #[serde(rename = "StreamARN")]
                stream_arn: &'a str,
                partition_key: String,
                data: String,
            }
            let wire = PutRecord {
                stream_arn: arn()?,
                partition_key,
                data: STANDARD.encode(payload),
            };
            (
                Some("Kinesis_20131202.PutRecord"),
                JSON_1_1,
                json_body(&wire)?,
            )
        }
        Action::Firehose { separator, .. } => {
            let suffix = separator.as_deref().unwrap_or_default().as_bytes();
            if payload.len() + suffix.len() > 1000 * 1024 {
                return Err(DeliveryError::Payload);
            }
            payload.extend_from_slice(suffix);
            #[derive(Serialize)]
            #[serde(rename_all = "PascalCase")]
            struct Record {
                data: String,
            }
            #[derive(Serialize)]
            #[serde(rename_all = "PascalCase")]
            struct PutRecord<'a> {
                delivery_stream_name: &'a str,
                record: Record,
            }
            let wire = PutRecord {
                delivery_stream_name: resource,
                record: Record {
                    data: STANDARD.encode(payload),
                },
            };
            (
                Some("Firehose_20150804.PutRecord"),
                JSON_1_1,
                json_body(&wire)?,
            )
        }
        Action::CloudwatchMetric {
            metric_value,
            metric_unit,
            metric_timestamp,
            ..
        } => {
            let timestamp = if let Some(value) = metric_timestamp {
                DateTime::<Utc>::from_timestamp(
                    value.parse().map_err(|_| DeliveryError::Action)?,
                    0,
                )
                .ok_or(DeliveryError::Action)?
            } else {
                processed_at(processed_at_ms)?
            }
            .to_rfc3339_opts(SecondsFormat::AutoSi, true);
            (
                None,
                QUERY,
                query(
                    "PutMetricData",
                    &[
                        ("Namespace", resource),
                        ("MetricData.member.1.MetricName", secondary()?),
                        ("MetricData.member.1.Value", &metric_value),
                        ("MetricData.member.1.Unit", &metric_unit),
                        ("MetricData.member.1.Timestamp", &timestamp),
                    ],
                ),
            )
        }
        Action::CloudwatchAlarm {
            state_reason,
            state_value,
            ..
        } => (
            None,
            QUERY,
            query(
                "SetAlarmState",
                &[
                    ("AlarmName", resource),
                    ("StateReason", &state_reason),
                    ("StateValue", &state_value),
                ],
            ),
        ),
        Action::CloudwatchLogs { batch_mode, .. } => {
            #[derive(Serialize)]
            #[serde(rename_all = "camelCase")]
            struct PutLogEvents<'a> {
                log_group_name: &'a str,
                log_stream_name: &'a str,
                log_events: Vec<LogEvent>,
            }
            let logs = log_stream.as_deref().ok_or(DeliveryError::NotApproved)?;
            let wire = PutLogEvents {
                log_group_name: resource,
                log_stream_name: logs,
                log_events: log_events(payload, batch_mode, processed_at_ms)?,
            };
            (
                Some("Logs_20140328.PutLogEvents"),
                JSON_1_1,
                json_body(&wire)?,
            )
        }
        Action::StepFunctions {
            execution_name_prefix,
            ..
        } => {
            if payload.len() > 256 * 1024 || !protocol::is_json(&payload) {
                return Err(DeliveryError::Payload);
            }
            let input = str::from_utf8(&payload).map_err(|_| DeliveryError::Payload)?;
            #[derive(Serialize)]
            #[serde(rename_all = "camelCase")]
            struct StartExecution<'a> {
                state_machine_arn: &'a str,
                input: &'a str,
                #[serde(skip_serializing_if = "Option::is_none")]
                name: Option<String>,
            }
            let wire = StartExecution {
                state_machine_arn: arn()?,
                input,
                name: execution_name_prefix.map(execution_name).transpose()?,
            };
            (
                Some("AWSStepFunctions.StartExecution"),
                JSON_1_0,
                json_body(&wire)?,
            )
        }
        Action::Timestream {
            dimensions,
            timestamp,
            ..
        } => (
            Some("Timestream_20181101.WriteRecords"),
            JSON_1_0,
            timestream(
                resource,
                secondary()?,
                dimensions,
                timestamp,
                &payload,
                processed_at_ms,
            )?,
        ),
        Action::OpenSearch { id, .. } => {
            // Both path components were validated as literal safe URI segments.
            target = protocol::path(format!("/{}/_doc/{id}", secondary()?))?;
            method = Method::PUT;
            if !payload.trim_ascii_start().starts_with(b"{") || !protocol::is_json(&payload) {
                return Err(DeliveryError::Payload);
            }
            (None, JSON, payload)
        }
        Action::Location {
            device_id,
            latitude,
            longitude,
            timestamp,
            ..
        } => {
            let latitude = latitude.parse::<f64>().map_err(|_| DeliveryError::Action)?;
            let longitude = longitude
                .parse::<f64>()
                .map_err(|_| DeliveryError::Action)?;
            let time = match timestamp {
                Some(ts) => epoch_date(&ts)?,
                None => processed_at(processed_at_ms)?,
            }
            .to_rfc3339_opts(SecondsFormat::AutoSi, true);
            target = protocol::path(format!("/tracking/v0/trackers/{resource}/positions"))?;
            #[derive(Serialize)]
            #[serde(rename_all = "PascalCase")]
            struct Position {
                device_id: String,
                position: [f64; 2],
                sample_time: String,
            }
            #[derive(Serialize)]
            #[serde(rename_all = "PascalCase")]
            struct Update {
                updates: [Position; 1],
            }
            let body = json_body(&Update {
                updates: [Position {
                    device_id,
                    position: [longitude, latitude],
                    sample_time: time,
                }],
            })?;
            (None, JSON, body)
        }
        Action::SiteWise {
            put_asset_property_value_entries: [entry],
            ..
        } => {
            target = PathAndQuery::from_static("/properties");
            (
                None,
                JSON,
                sitewise::body(entry, resource, secondary_resource.as_deref())?,
            )
        }
    };
    if let Some(operation) = operation {
        builder = builder.header("x-amz-target", operation);
    }
    protocol::finish(
        binding,
        &binding.authority,
        builder,
        method,
        target,
        body,
        content_type,
    )
}

fn json_body(value: &impl Serialize) -> Result<Vec<u8>, DeliveryError> {
    serde_json::to_vec(value).map_err(|_| DeliveryError::Payload)
}

#[derive(Serialize)]
#[serde(rename_all = "UPPERCASE")]
enum Attribute {
    B(String),
    S(String),
    N(String),
    Bool(bool),
    Null(bool),
    L(Vec<Attribute>),
    M(BTreeMap<String, Attribute>),
}

fn put_item(table_name: &str, item: BTreeMap<String, Attribute>) -> Result<Vec<u8>, DeliveryError> {
    #[derive(Serialize)]
    #[serde(rename_all = "PascalCase")]
    struct PutItem<'a> {
        table_name: &'a str,
        item: BTreeMap<String, Attribute>,
    }
    json_body(&PutItem { table_name, item })
}

fn key(value: String, kind: Option<&str>) -> Attribute {
    if kind == Some("NUMBER") {
        Attribute::N(value)
    } else {
        Attribute::S(value)
    }
}

fn ddb_map(
    map: Map<String, Value>,
    depth: usize,
) -> Result<BTreeMap<String, Attribute>, DeliveryError> {
    map.into_iter()
        .map(|(k, v)| {
            if k.is_empty() || k.len() >= 64 * 1024 {
                return Err(DeliveryError::Payload);
            }
            Ok((k, ddb_value(v, depth)?))
        })
        .collect()
}

fn ddb_value(value: Value, depth: usize) -> Result<Attribute, DeliveryError> {
    if depth > 32 {
        return Err(DeliveryError::Payload);
    }
    Ok(match value {
        Value::Null => Attribute::Null(true),
        Value::Bool(value) => Attribute::Bool(value),
        Value::Number(value) => Attribute::N(value.to_string()),
        Value::String(value) => Attribute::S(value),
        Value::Array(values) => Attribute::L(
            values
                .into_iter()
                .map(|value| ddb_value(value, depth + 1))
                .collect::<Result<Vec<_>, _>>()?,
        ),
        Value::Object(values) => Attribute::M(ddb_map(values, depth + 1)?),
    })
}

fn query(action: &str, fields: &[(&str, &str)]) -> Vec<u8> {
    let mut query = format!("Action={action}&Version=2010-08-01");
    for (name, value) in fields {
        write!(query, "&{name}={}", utf8_percent_encode(value, UNRESERVED))
            .expect("writing to a String cannot fail");
    }
    query.into_bytes()
}

fn processed_at(ms: i64) -> Result<DateTime<Utc>, DeliveryError> {
    if ms <= 0 {
        return Err(DeliveryError::Payload);
    }
    DateTime::from_timestamp_millis(ms).ok_or(DeliveryError::Payload)
}

fn epoch_date(ts: &Epoch) -> Result<DateTime<Utc>, DeliveryError> {
    let value: i64 = ts.value.parse().map_err(|_| DeliveryError::Action)?;
    let split = |denominator: i64, multiplier: u32| {
        DateTime::from_timestamp(
            value / denominator,
            (value % denominator) as u32 * multiplier,
        )
    };
    match ts.unit.as_deref().unwrap_or("MILLISECONDS") {
        "SECONDS" => DateTime::from_timestamp(value, 0),
        "MILLISECONDS" => split(1000, 1_000_000),
        "MICROSECONDS" => split(1_000_000, 1000),
        "NANOSECONDS" => split(1_000_000_000, 1),
        _ => None,
    }
    .ok_or(DeliveryError::Action)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LogEvent {
    timestamp: i64,
    message: String,
}

fn log_events(
    payload: Vec<u8>,
    batch: bool,
    timestamp: i64,
) -> Result<Vec<LogEvent>, DeliveryError> {
    if payload.len() > MIB {
        return Err(DeliveryError::Payload);
    }
    let mut events: Vec<LogEvent> = if batch {
        serde_json::from_slice(&payload).map_err(|_| DeliveryError::Payload)?
    } else {
        let ms = processed_at(timestamp)?.timestamp_millis();
        let message = String::from_utf8(payload).map_err(|_| DeliveryError::Payload)?;
        vec![LogEvent {
            timestamp: ms,
            message,
        }]
    };
    if events.is_empty()
        || events.len() > 10_000
        || events
            .iter()
            .any(|event| event.timestamp < 0 || event.message.is_empty())
        || events
            .iter()
            .map(|event| event.message.len() + 26)
            .sum::<usize>()
            > MIB
    {
        return Err(DeliveryError::Payload);
    }
    events.sort_by_key(|event| event.timestamp);
    if events[events.len() - 1].timestamp - events[0].timestamp > 86_400_000 {
        return Err(DeliveryError::Payload);
    }
    Ok(events)
}

fn execution_name(mut prefix: String) -> Result<String, DeliveryError> {
    use openssl::rand::rand_bytes;
    let mut bytes = [0_u8; 16];
    rand_bytes(&mut bytes).map_err(|_| DeliveryError::Signing)?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    prefix.reserve(36);
    for (i, b) in bytes.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            prefix.push('-');
        }
        write!(prefix, "{b:02x}").expect("writing to a String cannot fail");
    }
    Ok(prefix)
}

fn timestream(
    database: &str,
    table: &str,
    dimensions: Vec<Dimension>,
    timestamp: Option<Epoch>,
    payload: &[u8],
    processed_at_ms: i64,
) -> Result<Vec<u8>, DeliveryError> {
    #[derive(Serialize)]
    #[serde(rename_all = "PascalCase")]
    struct Record {
        measure_name: String,
        measure_value: Cow<'static, str>,
        measure_value_type: &'static str,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "PascalCase")]
    struct WireDimension {
        name: String,
        value: String,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "PascalCase")]
    struct CommonAttributes {
        time: String,
        time_unit: Cow<'static, str>,
        dimensions: Vec<WireDimension>,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "PascalCase")]
    struct WriteRecords<'a> {
        database_name: &'a str,
        table_name: &'a str,
        common_attributes: CommonAttributes,
        records: Vec<Record>,
    }
    let data: Map<String, Value> =
        serde_json::from_slice(payload).map_err(|_| DeliveryError::Payload)?;
    if data.is_empty() || data.len() > 100 {
        return Err(DeliveryError::Payload);
    }
    let (time, unit) = match timestamp {
        Some(ts) => (ts.value, Cow::Owned(ts.unit.ok_or(DeliveryError::Action)?)),
        None => (
            processed_at(processed_at_ms)?
                .timestamp_millis()
                .to_string(),
            Cow::Borrowed("MILLISECONDS"),
        ),
    };
    let mut records = Vec::with_capacity(data.len());
    for (name, value) in data {
        if !measure_name(&name) || dimensions.iter().any(|d| d.name == name) {
            return Err(DeliveryError::Payload);
        }
        let (kind, value) = match value {
            Value::String(s) => ("VARCHAR", Cow::Owned(s)),
            Value::Bool(b) => ("BOOLEAN", Cow::Borrowed(if b { "true" } else { "false" })),
            Value::Number(n) if n.is_i64() => ("BIGINT", Cow::Owned(n.to_string())),
            Value::Number(n) if n.is_f64() => ("DOUBLE", Cow::Owned(n.to_string())),
            Value::Object(_) | Value::Array(_) => ("VARCHAR", Cow::Owned(value.to_string())),
            _ => return Err(DeliveryError::Payload),
        };
        if value.len() > 2048 {
            return Err(DeliveryError::Payload);
        }
        records.push(Record {
            measure_name: name,
            measure_value: value,
            measure_value_type: kind,
        });
    }
    let dimensions = dimensions
        .into_iter()
        .map(|d| WireDimension {
            name: d.name,
            value: d.value,
        })
        .collect();
    json_body(&WriteRecords {
        database_name: database,
        table_name: table,
        records,
        common_attributes: CommonAttributes {
            time,
            time_unit: unit,
            dimensions,
        },
    })
}

pub(super) fn discovery_ttl(data: &[u8], pinned_authority: &str) -> Result<u64, DeliveryError> {
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct ResultBody<'a> {
        #[serde(borrow)]
        endpoints: Vec<Endpoint<'a>>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Endpoint<'a> {
        address: &'a str,
        cache_period_in_minutes: u64,
    }
    let response: ResultBody<'_> =
        serde_json::from_slice(data).map_err(|_| DeliveryError::Exchange)?;
    response
        .endpoints
        .into_iter()
        .find(|endpoint| {
            endpoint.address == pinned_authority && endpoint.cache_period_in_minutes != 0
        })
        .map(|endpoint| endpoint.cache_period_in_minutes.min(1440) * 60)
        .ok_or(DeliveryError::NotApproved)
}

pub(super) fn validate_reply(kind: Kind, data: &[u8]) -> Result<(), DeliveryError> {
    match kind {
        Kind::CloudwatchLogs => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct ResultBody {
                rejected_log_events_info: Option<Value>,
            }
            let result: ResultBody =
                serde_json::from_slice(data).map_err(|_| DeliveryError::Exchange)?;
            if result
                .rejected_log_events_info
                .is_some_and(|info| match info {
                    Value::Object(map) => !map.is_empty(),
                    _ => true,
                })
            {
                return Err(DeliveryError::Rejected);
            }
        }
        Kind::Location => {
            #[derive(Deserialize)]
            #[serde(rename_all = "PascalCase")]
            struct ResultBody {
                errors: Vec<Value>,
            }
            let result: ResultBody =
                serde_json::from_slice(data).map_err(|_| DeliveryError::Exchange)?;
            if !result.errors.is_empty() {
                return Err(DeliveryError::Rejected);
            }
        }
        Kind::SiteWise => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct ResultBody {
                error_entries: Vec<serde::de::IgnoredAny>,
            }
            let result: ResultBody =
                serde_json::from_slice(data).map_err(|_| DeliveryError::Exchange)?;
            if !result.error_entries.is_empty() {
                return Err(DeliveryError::Rejected);
            }
        }
        _ => unreachable!("other connector success responses are status-only"),
    }
    Ok(())
}
