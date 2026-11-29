//! Typed rule action properties shared by the rule compiler and delivery worker.

pub mod sitewise;

use serde::Deserialize;
use serde_json::Value;

use super::{Template, Version, role_arn};

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
pub enum Kind {
    #[serde(rename = "dynamoDB")]
    DynamoDb,
    #[serde(rename = "dynamoDBv2")]
    DynamoDbV2,
    #[serde(rename = "kinesis")]
    Kinesis,
    #[serde(rename = "firehose")]
    Firehose,
    #[serde(rename = "cloudwatchMetric")]
    CloudwatchMetric,
    #[serde(rename = "cloudwatchAlarm")]
    CloudwatchAlarm,
    #[serde(rename = "cloudwatchLogs")]
    CloudwatchLogs,
    #[serde(rename = "stepFunctions")]
    StepFunctions,
    #[serde(rename = "timestream")]
    Timestream,
    #[serde(rename = "openSearch")]
    OpenSearch,
    #[serde(rename = "location")]
    Location,
    #[serde(rename = "iotSiteWise")]
    SiteWise,
}

impl Kind {
    pub fn action_name(self) -> &'static str {
        match self {
            Self::DynamoDb => "dynamoDB",
            Self::DynamoDbV2 => "dynamoDBv2",
            Self::Kinesis => "kinesis",
            Self::Firehose => "firehose",
            Self::CloudwatchMetric => "cloudwatchMetric",
            Self::CloudwatchAlarm => "cloudwatchAlarm",
            Self::CloudwatchLogs => "cloudwatchLogs",
            Self::StepFunctions => "stepFunctions",
            Self::Timestream => "timestream",
            Self::OpenSearch => "openSearch",
            Self::Location => "location",
            Self::SiteWise => "iotSiteWise",
        }
    }

    pub fn valid_destination(self, resource: &str, secondary: Option<&str>) -> bool {
        let secondary_ok = match self {
            Self::CloudwatchMetric => secondary.is_some_and(|s| readable(s, 255)),
            Self::Timestream => secondary.is_some_and(timestream_name),
            Self::OpenSearch => secondary.is_some_and(index_name),
            Self::SiteWise => secondary.is_none_or(sitewise::identifier),
            _ => secondary.is_none(),
        };
        secondary_ok
            && match self {
                Self::DynamoDb | Self::DynamoDbV2 => ascii_name(resource, 3, 255, b"_.-"),
                Self::Kinesis => ascii_name(resource, 1, 128, b"_.-"),
                Self::Firehose => ascii_name(resource, 1, 64, b"_.-"),
                Self::CloudwatchMetric => metric_namespace_valid(resource),
                Self::CloudwatchAlarm => readable(resource, 255),
                Self::CloudwatchLogs => ascii_name(resource, 1, 512, b"_-./#"),
                Self::StepFunctions => ascii_name(resource, 1, 80, b"_-"),
                Self::Timestream => timestream_name(resource),
                Self::OpenSearch => search_endpoint(resource),
                Self::Location => {
                    ascii_name(resource, 1, 100, b"_.-") && !matches!(resource, "." | "..")
                }
                Self::SiteWise => {
                    if secondary.is_some() {
                        sitewise::identifier(resource)
                    } else {
                        sitewise::alias(resource)
                    }
                }
            }
    }
}

#[derive(Deserialize)]
#[serde(rename_all_fields = "camelCase", deny_unknown_fields)]
pub enum Action {
    #[serde(rename = "dynamoDB")]
    DynamoDb {
        role_arn: String,
        table_name: String,
        operation: Option<String>,
        hash_key_field: String,
        hash_key_value: String,
        hash_key_type: Option<String>,
        range_key_field: Option<String>,
        range_key_value: Option<String>,
        range_key_type: Option<String>,
        payload_field: Option<String>,
    },
    #[serde(rename = "dynamoDBv2")]
    DynamoDbV2 { role_arn: String, put_item: PutItem },
    #[serde(rename = "kinesis")]
    Kinesis {
        role_arn: String,
        stream_name: String,
        partition_key: String,
    },
    #[serde(rename = "firehose")]
    Firehose {
        role_arn: String,
        delivery_stream_name: String,
        separator: Option<String>,
        #[serde(default)]
        batch_mode: bool,
    },
    #[serde(rename = "cloudwatchMetric")]
    CloudwatchMetric {
        role_arn: String,
        metric_namespace: String,
        metric_name: String,
        metric_value: String,
        metric_unit: String,
        metric_timestamp: Option<String>,
    },
    #[serde(rename = "cloudwatchAlarm")]
    CloudwatchAlarm {
        role_arn: String,
        alarm_name: String,
        state_reason: String,
        state_value: String,
    },
    #[serde(rename = "cloudwatchLogs")]
    CloudwatchLogs {
        role_arn: String,
        log_group_name: String,
        #[serde(default)]
        batch_mode: bool,
    },
    #[serde(rename = "stepFunctions")]
    StepFunctions {
        role_arn: String,
        state_machine_name: String,
        execution_name_prefix: Option<String>,
    },
    #[serde(rename = "timestream")]
    Timestream {
        role_arn: String,
        database_name: String,
        table_name: String,
        dimensions: Vec<Dimension>,
        timestamp: Option<Epoch>,
    },
    #[serde(rename = "openSearch")]
    OpenSearch {
        role_arn: String,
        endpoint: String,
        index: String,
        r#type: String,
        id: String,
    },
    #[serde(rename = "location")]
    Location {
        role_arn: String,
        tracker_name: String,
        device_id: String,
        latitude: String,
        longitude: String,
        timestamp: Option<Epoch>,
    },
    #[serde(rename = "iotSiteWise")]
    SiteWise {
        role_arn: String,
        put_asset_property_value_entries: [sitewise::Entry; 1],
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PutItem {
    pub table_name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dimension {
    pub name: String,
    pub value: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Epoch {
    pub value: String,
    pub unit: Option<String>,
}

impl Action {
    pub fn destination(&self) -> (Kind, &str, &str, Option<&str>) {
        match self {
            Self::DynamoDb {
                role_arn,
                table_name,
                ..
            } => (Kind::DynamoDb, role_arn, table_name, None),
            Self::DynamoDbV2 { role_arn, put_item } => {
                (Kind::DynamoDbV2, role_arn, &put_item.table_name, None)
            }
            Self::Kinesis {
                role_arn,
                stream_name,
                ..
            } => (Kind::Kinesis, role_arn, stream_name, None),
            Self::Firehose {
                role_arn,
                delivery_stream_name,
                ..
            } => (Kind::Firehose, role_arn, delivery_stream_name, None),
            Self::CloudwatchMetric {
                role_arn,
                metric_namespace,
                metric_name,
                ..
            } => (
                Kind::CloudwatchMetric,
                role_arn,
                metric_namespace,
                Some(metric_name),
            ),
            Self::CloudwatchAlarm {
                role_arn,
                alarm_name,
                ..
            } => (Kind::CloudwatchAlarm, role_arn, alarm_name, None),
            Self::CloudwatchLogs {
                role_arn,
                log_group_name,
                ..
            } => (Kind::CloudwatchLogs, role_arn, log_group_name, None),
            Self::StepFunctions {
                role_arn,
                state_machine_name,
                ..
            } => (Kind::StepFunctions, role_arn, state_machine_name, None),
            Self::Timestream {
                role_arn,
                database_name,
                table_name,
                ..
            } => (Kind::Timestream, role_arn, database_name, Some(table_name)),
            Self::OpenSearch {
                role_arn,
                endpoint,
                index,
                ..
            } => (Kind::OpenSearch, role_arn, endpoint, Some(index)),
            Self::Location {
                role_arn,
                tracker_name,
                ..
            } => (Kind::Location, role_arn, tracker_name, None),
            Self::SiteWise {
                role_arn,
                put_asset_property_value_entries: [entry],
            } => {
                let (resource, secondary) = entry.destination().unwrap_or_default();
                (Kind::SiteWise, role_arn, resource, secondary)
            }
        }
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        self.check(|_, value, _, valid| {
            if valid(value) {
                Ok(())
            } else {
                Err("invalid resolved rule action field")
            }
        })?;
        self.check_dynamo_attributes(false)
    }

    fn check_dynamo_attributes(&self, templates_allowed: bool) -> Result<(), &'static str> {
        if let Self::DynamoDb {
            hash_key_field,
            hash_key_value,
            hash_key_type,
            range_key_field,
            range_key_value,
            range_key_type,
            payload_field,
            ..
        } = self
        {
            let mut names = [
                Some(hash_key_field.as_str()),
                range_key_field.as_deref(),
                Some(payload_field.as_deref().unwrap_or("payload")),
            ];
            names.sort_unstable();
            let dynamic = |s: &str| templates_allowed && s.contains("${");
            if names
                .windows(2)
                .any(|n| n[0].is_some_and(|s| !dynamic(s)) && n[0] == n[1])
                || !key_value(
                    hash_key_value,
                    hash_key_type.as_deref(),
                    2048,
                    templates_allowed,
                )
                || range_key_value.as_deref().is_some_and(|s| {
                    !key_value(s, range_key_type.as_deref(), 1024, templates_allowed)
                })
            {
                return Err("invalid DynamoDB key or payload attribute");
            }
        }
        Ok(())
    }

    pub(super) fn compile(
        &self,
        version: Version,
    ) -> Result<Vec<(Field, Template, usize)>, &'static str> {
        let mut templates = Vec::new();
        self.check(|field, value, limit, valid| {
            if value.len() > super::MAX_TEMPLATE_BYTES
                || value.contains('\0')
                || value.contains("@{")
            {
                return Err("invalid action value or unsupported substitution syntax");
            }
            if let Some(template) = Template::parse(value, version)? {
                templates.push((field, template, limit));
            } else if !valid(value) {
                return Err("invalid rule action field");
            }
            Ok(())
        })?;
        self.check_dynamo_attributes(true)?;
        Ok(templates)
    }

    fn check(
        &self,
        mut field: impl FnMut(Field, &str, usize, fn(&str) -> bool) -> Result<(), &'static str>,
    ) -> Result<(), &'static str> {
        let (_, role, _, _) = self.destination();
        if !role_arn(role) {
            return Err("roleArn must be an IAM role ARN without substitutions");
        }
        macro_rules! check {
            ($key:literal, $s:expr, $max:expr, $valid:expr) => {
                field(Field::Top($key), $s, $max, $valid)?
            };
            (? $key:literal, $s:expr, $max:expr, $valid:expr) => {
                if let Some(s) = $s.as_deref() {
                    check!($key, s, $max, $valid);
                }
            };
        }
        match self {
            Self::DynamoDb {
                table_name,
                operation,
                hash_key_field,
                hash_key_value,
                hash_key_type,
                range_key_field,
                range_key_value,
                range_key_type,
                payload_field,
                ..
            } => {
                if range_key_field.is_some() != range_key_value.is_some()
                    || range_key_type.is_some() && range_key_field.is_none()
                {
                    return Err("DynamoDB range key needs both a field and a value");
                }
                check!("tableName", table_name, 255, |s| Kind::DynamoDb
                    .valid_destination(s, None));
                if operation.as_deref().is_some_and(|s| s != "INSERT") {
                    return Err("DynamoDB supports only the INSERT operation");
                }
                check!("hashKeyField", hash_key_field, 255, |s| readable(s, 255));
                check!("hashKeyValue", hash_key_value, 2048, |s| readable(s, 2048));
                check!(? "hashKeyType", hash_key_type, 6, key_type);
                check!(? "rangeKeyField", range_key_field, 255, |s| readable(s, 255));
                check!(? "rangeKeyValue", range_key_value, 1024, |s| readable(s, 1024));
                check!(? "rangeKeyType", range_key_type, 6, key_type);
                check!(? "payloadField", payload_field, 255, |s| readable(s, 255));
            }
            Self::DynamoDbV2 { put_item, .. } => field(
                Field::Nested("putItem", "tableName"),
                &put_item.table_name,
                255,
                |s| Kind::DynamoDbV2.valid_destination(s, None),
            )?,
            Self::Kinesis {
                stream_name,
                partition_key,
                ..
            } => {
                check!("streamName", stream_name, 128, |s| Kind::Kinesis
                    .valid_destination(s, None));
                check!("partitionKey", partition_key, 1024, |s| readable(s, 1024)
                    && s.chars().count() <= 256);
            }
            Self::Firehose {
                delivery_stream_name,
                separator,
                batch_mode,
                ..
            } => {
                if *batch_mode
                    || separator
                        .as_deref()
                        .is_some_and(|s| !matches!(s, "," | "\t" | "\n" | "\r\n"))
                {
                    return Err("Firehose supports single records and literal separators only");
                }
                check!("deliveryStreamName", delivery_stream_name, 64, |s| {
                    Kind::Firehose.valid_destination(s, None)
                });
            }
            Self::CloudwatchMetric {
                metric_namespace,
                metric_name,
                metric_value,
                metric_unit,
                metric_timestamp,
                ..
            } => {
                check!(
                    "metricNamespace",
                    metric_namespace,
                    255,
                    metric_namespace_valid
                );
                check!("metricName", metric_name, 255, |s| readable(s, 255));
                check!("metricValue", metric_value, 64, |s| number(
                    s,
                    2_f64.powi(360)
                ));
                check!("metricUnit", metric_unit, 32, metric_unit_valid);
                check!(? "metricTimestamp", metric_timestamp, 20, |s| s.parse::<i64>().is_ok_and(|n| n >= 0));
            }
            Self::CloudwatchAlarm {
                alarm_name,
                state_reason,
                state_value,
                ..
            } => {
                check!("alarmName", alarm_name, 255, |s| Kind::CloudwatchAlarm
                    .valid_destination(s, None));
                check!("stateReason", state_reason, 1023, |s| readable(s, 1023));
                check!("stateValue", state_value, 17, |s| matches!(
                    s,
                    "OK" | "ALARM" | "INSUFFICIENT_DATA"
                ));
            }
            Self::CloudwatchLogs { log_group_name, .. } => {
                check!("logGroupName", log_group_name, 512, |s| {
                    Kind::CloudwatchLogs.valid_destination(s, None)
                })
            }
            Self::StepFunctions {
                state_machine_name,
                execution_name_prefix,
                ..
            } => {
                check!("stateMachineName", state_machine_name, 80, |s| {
                    Kind::StepFunctions.valid_destination(s, None)
                });
                check!(? "executionNamePrefix", execution_name_prefix, 44, |s| ascii_name(s, 1, 44, b"_-"));
            }
            Self::Timestream {
                database_name,
                table_name,
                dimensions,
                timestamp,
                ..
            } => {
                check!("databaseName", database_name, 256, timestream_name);
                check!("tableName", table_name, 256, timestream_name);
                if dimensions.is_empty() || dimensions.len() > 128 {
                    return Err("Timestream requires 1–128 dimensions");
                }
                let mut names = std::collections::BTreeSet::new();
                for (i, dimension) in dimensions.iter().enumerate() {
                    if !measure_name(&dimension.name)
                        || dimension.name.contains("${")
                        || !names.insert(dimension.name.as_str())
                    {
                        return Err("invalid or duplicate Timestream dimension name");
                    }
                    field(Field::Dimension(i), &dimension.value, 2048, |s| {
                        readable(s, 2048)
                    })?;
                }
                if let Some(ts) = timestamp {
                    if ts.unit.is_none() {
                        return Err("Timestream timestamp requires a unit");
                    }
                    check_epoch(ts, &mut field)?;
                }
            }
            Self::OpenSearch {
                endpoint,
                index,
                r#type,
                id,
                ..
            } => {
                check!("endpoint", endpoint, 253 + 8, search_endpoint);
                check!("index", index, 255, index_name);
                check!("type", r#type, 4, |s| s == "_doc");
                check!("id", id, 512, |s| ascii_name(s, 1, 512, b"_.-~")
                    && !matches!(s, "." | ".."));
            }
            Self::Location {
                tracker_name,
                device_id,
                latitude,
                longitude,
                timestamp,
                ..
            } => {
                check!("trackerName", tracker_name, 100, |s| Kind::Location
                    .valid_destination(s, None));
                check!("deviceId", device_id, 100, |s| ascii_name(
                    s, 1, 100, b"_.-:"
                ));
                check!("latitude", latitude, 64, |s| number(s, 90.0));
                check!("longitude", longitude, 64, |s| number(s, 180.0));
                if let Some(ts) = timestamp {
                    check_epoch(ts, &mut field)?;
                }
            }
            Self::SiteWise {
                put_asset_property_value_entries: [entry],
                ..
            } => entry.check(&mut field)?,
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(super) enum Field {
    Top(&'static str),
    Nested(&'static str, &'static str),
    Dimension(usize),
    SiteWiseEntry(&'static str),
    SiteWiseSample(usize, Option<&'static str>, &'static str),
}

impl Field {
    pub(super) fn set(self, config: &mut Value, value: String) {
        let slot = match self {
            Self::Top(name) => &mut config[name],
            Self::Nested(parent, child) => &mut config[parent][child],
            Self::Dimension(i) => &mut config["dimensions"][i]["value"],
            Self::SiteWiseEntry(name) => &mut config["putAssetPropertyValueEntries"][0][name],
            Self::SiteWiseSample(index, parent, name) => {
                let sample =
                    &mut config["putAssetPropertyValueEntries"][0]["propertyValues"][index];
                match parent {
                    Some(parent) => &mut sample[parent][name],
                    None => &mut sample[name],
                }
            }
        };
        *slot = Value::String(value);
    }
}

fn check_epoch(
    ts: &Epoch,
    field: &mut impl FnMut(Field, &str, usize, fn(&str) -> bool) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    field(Field::Nested("timestamp", "value"), &ts.value, 20, |s| {
        s.parse::<i64>().is_ok_and(|n| n >= 0)
    })?;
    if let Some(unit) = &ts.unit {
        field(Field::Nested("timestamp", "unit"), unit, 12, |s| {
            matches!(
                s,
                "SECONDS" | "MILLISECONDS" | "MICROSECONDS" | "NANOSECONDS"
            )
        })?;
    }
    Ok(())
}

fn ascii_name(s: &str, min: usize, max: usize, punctuation: &[u8]) -> bool {
    (min..=max).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || punctuation.contains(&b))
}

fn readable(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control)
}

fn number(s: &str, limit: f64) -> bool {
    s.len() <= 64 && s.parse::<f64>().is_ok_and(|n| n.abs() <= limit)
}

fn key_type(s: &str) -> bool {
    matches!(s, "STRING" | "NUMBER")
}

fn key_value(s: &str, kind: Option<&str>, max: usize, templates_allowed: bool) -> bool {
    if templates_allowed && (s.contains("${") || kind.is_some_and(|s| s.contains("${"))) {
        return true;
    }
    if kind == Some("NUMBER")
        && (!number(s, 1e126) || serde_json::from_str::<serde_json::Number>(s).is_err())
    {
        return false;
    }
    readable(s, max)
}

fn metric_namespace_valid(s: &str) -> bool {
    readable(s, 255) && !s.starts_with(':') && !s.starts_with("AWS/")
}

fn metric_unit_valid(s: &str) -> bool {
    matches!(
        s,
        "Seconds"
            | "Microseconds"
            | "Milliseconds"
            | "Bytes"
            | "Kilobytes"
            | "Megabytes"
            | "Gigabytes"
            | "Terabytes"
            | "Bits"
            | "Kilobits"
            | "Megabits"
            | "Gigabits"
            | "Terabits"
            | "Percent"
            | "Count"
            | "Bytes/Second"
            | "Kilobytes/Second"
            | "Megabytes/Second"
            | "Gigabytes/Second"
            | "Terabytes/Second"
            | "Bits/Second"
            | "Kilobits/Second"
            | "Megabits/Second"
            | "Gigabits/Second"
            | "Terabits/Second"
            | "Count/Second"
            | "None"
    )
}

fn timestream_name(s: &str) -> bool {
    ascii_name(s, 1, 256, b"_.-")
}

pub fn measure_name(s: &str) -> bool {
    readable(s, 256)
        && !s.contains(':')
        && !s.starts_with("ts_")
        && !s.starts_with("measure_value")
        && !matches!(s, "time" | "measure_name")
}

fn index_name(s: &str) -> bool {
    !matches!(s, "." | "..")
        && !s.starts_with(['_', '-'])
        && !s.is_empty()
        && s.len() <= 255
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.-".contains(&b))
}

fn search_endpoint(s: &str) -> bool {
    let Some(host) = s.strip_prefix("https://") else {
        return false;
    };
    let Some((domain, rest)) = host.split_once('.') else {
        return false;
    };
    let Some((region, suffix)) = rest.split_once('.') else {
        return false;
    };
    let expected = if region.starts_with("cn-") {
        "es.amazonaws.com.cn"
    } else {
        "es.amazonaws.com"
    };
    domain.starts_with("search-")
        && super::dns_label(domain)
        && super::region(region)
        && suffix == expected
}
