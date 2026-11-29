pub mod extended;

use std::net::Ipv4Addr;

use http::Uri;
use serde::Deserialize;
use serde_json::Value;

use super::sql::{Expr, Input, Version, text};

const MAX_TEMPLATE_BYTES: usize = 4096;
const MAX_TEMPLATE_PARTS: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Republish,
    S3,
    Sqs,
    Sns,
    Lambda,
    Http,
    Extended(extended::Kind),
}

#[derive(Clone)]
pub(super) struct Action {
    kind: Kind,
    templates: Vec<(extended::Field, Template, usize)>,
    original_size: usize,
}

pub(super) enum Target {
    Republish { topic: String, qos: u8 },
    External { action: Value, size: usize },
}

impl Target {
    pub(super) fn size(&self) -> usize {
        match self {
            Self::Republish { topic, .. } => topic.len(),
            Self::External { size, .. } => *size,
        }
    }
}

impl Action {
    pub(super) fn parse(action: &Value, version: Version) -> Result<Self, &'static str> {
        let original = action;
        let action = action.as_object().ok_or("an action must be an object")?;
        let (name, config) = action
            .iter()
            .next()
            .ok_or("an action must select one action type")?;
        if action.len() != 1 {
            return Err("an action must select one action type");
        }
        let kind = match name.as_str() {
            "republish" => Kind::Republish,
            "s3" => Kind::S3,
            "sqs" => Kind::Sqs,
            "sns" => Kind::Sns,
            "lambda" => Kind::Lambda,
            "http" => Kind::Http,
            _ => {
                if action_has_null(config) {
                    return Err("optional rule action fields must be omitted, not null");
                }
                let parsed = extended::Action::deserialize(original)
                    .map_err(|_| "unsupported rule action or properties")?;
                let templates = parsed.compile(version)?;
                return Ok(Self {
                    kind: Kind::Extended(parsed.destination().0),
                    templates,
                    original_size: action_size(original),
                });
            }
        };
        let config = config
            .as_object()
            .ok_or("action configuration must be an object")?;
        let fields: &[&str] = match kind {
            Kind::Republish => &["topic", "roleArn", "qos"],
            Kind::S3 => &["bucketName", "key", "roleArn", "cannedAcl"],
            Kind::Sqs => &["queueUrl", "roleArn", "useBase64"],
            Kind::Sns => &["targetArn", "roleArn", "messageFormat"],
            Kind::Lambda => &["functionArn"],
            Kind::Http => &["url", "confirmationUrl", "enableBatching"],
            Kind::Extended(_) => unreachable!("extended action checked above"),
        };
        if config.keys().any(|key| !fields.contains(&key.as_str())) {
            return Err("unsupported field in rule action configuration");
        }
        if fields.contains(&"roleArn")
            && !config
                .get("roleArn")
                .and_then(Value::as_str)
                .is_some_and(role_arn)
        {
            return Err("roleArn must be an IAM role ARN without substitutions");
        }
        if config
            .get("qos")
            .is_some_and(|qos| !matches!(qos.as_u64(), Some(0 | 1)))
        {
            return Err("republish qos must be 0 or 1");
        }
        if config
            .get("useBase64")
            .is_some_and(|value| !value.is_boolean())
        {
            return Err("useBase64 must be boolean");
        }
        if config
            .get("messageFormat")
            .is_some_and(|value| !matches!(value.as_str(), Some("RAW" | "JSON")))
        {
            return Err("messageFormat must be RAW or JSON");
        }
        if config.get("cannedAcl").is_some_and(|value| {
            !matches!(
                value.as_str(),
                Some(
                    "private"
                        | "public-read"
                        | "public-read-write"
                        | "aws-exec-read"
                        | "authenticated-read"
                        | "bucket-owner-read"
                        | "bucket-owner-full-control"
                )
            )
        }) {
            return Err("unsupported S3 cannedAcl");
        }
        if config
            .get("enableBatching")
            .is_some_and(|value| value.as_bool() != Some(false))
        {
            return Err("HTTP action batching is unsupported");
        }
        let mut templates = Vec::new();
        for &field in kind.targets() {
            let Some(value) = config.get(field) else {
                if field == "confirmationUrl" {
                    continue;
                }
                return Err("missing required target field in rule action");
            };
            let raw = value.as_str().ok_or("action target must be a string")?;
            if raw.is_empty()
                || raw.len() > MAX_TEMPLATE_BYTES
                || raw.contains("@{")
                || raw.contains('\0')
            {
                return Err("invalid action target or unsupported substitution syntax");
            }
            if let Some(template) = Template::parse(raw, version)? {
                if field == "topic" && reserved_topic(raw) {
                    return Err("republish to the $aws and $SYS namespaces is unsupported");
                }
                templates.push((extended::Field::Top(field), template, field_limit(field)));
            } else if !valid_target(field, raw) {
                return Err("invalid or unsupported rule action target");
            }
        }
        if kind == Kind::Http {
            if let Some(confirmation) = config.get("confirmationUrl") {
                if templates.is_empty()
                    && !confirmation_matches(
                        config["url"].as_str().unwrap(),
                        confirmation.as_str().unwrap(),
                    )
                {
                    return Err("confirmationUrl must cover the action URL on the same origin");
                }
            } else if !templates.is_empty() {
                return Err("a dynamic HTTP action URL requires confirmationUrl");
            }
        }
        Ok(Self {
            kind,
            templates,
            original_size: if kind == Kind::Republish {
                0
            } else {
                action_size(original)
            },
        })
    }

    pub(super) fn is_republish(&self) -> bool {
        self.kind == Kind::Republish
    }

    pub(super) fn resolve(&self, original: &Value, input: &Input<'_>) -> Option<Target> {
        if self.is_republish() {
            let config = &original["republish"];
            let topic = if let Some((_, template, limit)) = self.templates.first() {
                let topic = template.resolve(input, *limit)?;
                valid_target("topic", &topic).then_some(topic)?
            } else {
                let topic = config["topic"].as_str()?;
                input.payload.charge(topic.len())?;
                topic.to_owned()
            };
            return Some(Target::Republish {
                topic,
                qos: config["qos"].as_u64().unwrap_or(0) as u8,
            });
        }
        let name = self.kind.name();
        input.payload.charge(self.original_size)?;
        let mut action = original.clone();
        for (field, template, limit) in &self.templates {
            let result = template.resolve(input, *limit)?;
            if !matches!(self.kind, Kind::Extended(_)) {
                let extended::Field::Top(field) = field else {
                    unreachable!()
                };
                if !valid_target(field, &result) {
                    return None;
                }
            }
            field.set(&mut action[name], result);
        }
        if matches!(self.kind, Kind::Extended(_)) && !self.templates.is_empty() {
            extended::Action::deserialize(&action)
                .ok()?
                .validate()
                .ok()?;
        }
        let config = action[name].as_object()?;
        if self.kind == Kind::Http
            && !self.templates.is_empty()
            && config.get("confirmationUrl").is_some_and(|c| {
                !confirmation_matches(config["url"].as_str().unwrap(), c.as_str().unwrap())
            })
        {
            return None;
        }
        let size = if self.templates.is_empty() {
            self.original_size
        } else {
            action_size(&action)
        };
        Some(Target::External { action, size })
    }
}

fn action_size(value: &Value) -> usize {
    match value {
        Value::Object(object) => {
            2 + object
                .iter()
                .map(|(k, v)| k.len() + action_size(v) + 4)
                .sum::<usize>()
        }
        Value::Array(array) => 2 + array.iter().map(|v| 1 + action_size(v)).sum::<usize>(),
        Value::String(s) => s.len() + 2,
        _ => 5,
    }
}

fn action_has_null(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Object(object) => object.values().any(action_has_null),
        Value::Array(array) => array.iter().any(action_has_null),
        _ => false,
    }
}

impl Kind {
    fn targets(self) -> &'static [&'static str] {
        match self {
            Self::Republish => &["topic"],
            Self::S3 => &["bucketName", "key"],
            Self::Sqs => &["queueUrl"],
            Self::Sns => &["targetArn"],
            Self::Lambda => &["functionArn"],
            Self::Http => &["url", "confirmationUrl"],
            Self::Extended(_) => unreachable!("extended actions enumerate their own fields"),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Republish => "republish",
            Self::S3 => "s3",
            Self::Sqs => "sqs",
            Self::Sns => "sns",
            Self::Lambda => "lambda",
            Self::Http => "http",
            Self::Extended(kind) => kind.action_name(),
        }
    }
}

#[derive(Clone)]
struct Template(Vec<Part>);

#[derive(Clone)]
enum Part {
    Text(String),
    Expr(Expr),
}

impl Template {
    fn parse(mut source: &str, version: Version) -> Result<Option<Self>, &'static str> {
        let mut parts = Vec::new();
        while let Some((prefix, tail)) = source.split_once("${") {
            if parts.len() >= MAX_TEMPLATE_PARTS {
                return Err("too many substitutions in action target");
            }
            if !prefix.is_empty() {
                parts.push(Part::Text(prefix.to_owned()));
            }
            let (expr, tail) = Expr::template(tail, version)?;
            parts.push(Part::Expr(expr));
            source = tail;
        }
        if parts.is_empty() {
            return Ok(None);
        }
        if !source.is_empty() {
            parts.push(Part::Text(source.to_owned()));
        }
        Ok(Some(Self(parts)))
    }

    fn resolve(&self, input: &Input<'_>, limit: usize) -> Option<String> {
        let mut output = String::new();
        for part in &self.0 {
            let remaining = limit - output.len();
            let value = match part {
                Part::Text(value) => value,
                Part::Expr(expr) => {
                    let value = expr.eval(input)?;
                    output.push_str(&text(&value, remaining, input)?);
                    continue;
                }
            };
            if value.len() > remaining {
                return None;
            }
            input.payload.charge(value.len())?;
            output.push_str(value);
        }
        Some(output)
    }
}

fn field_limit(field: &str) -> usize {
    match field {
        "bucketName" => 63,
        "url" | "confirmationUrl" => 2000,
        "topic" | "key" | "queueUrl" | "targetArn" | "functionArn" => 1024,
        _ => unreachable!(),
    }
}

fn valid_target(field: &str, value: &str) -> bool {
    if value.is_empty() || value.len() > field_limit(field) || value.chars().any(char::is_control) {
        return false;
    }
    match field {
        "topic" => !reserved_topic(value) && mqx_topic::validate_topic_name(value).is_ok(),
        "bucketName" => bucket_name(value),
        "key" => {
            !value.contains(['\\', '%'])
                && !value.split('/').any(|part| matches!(part, "" | "." | ".."))
        }
        "queueUrl" => queue_url(value),
        "targetArn" => service_arn(value, "sns").is_some_and(|resource| name(resource, 256)),
        "functionArn" => service_arn(value, "lambda").is_some_and(|resource| {
            let Some(resource) = resource.strip_prefix("function:") else {
                return false;
            };
            if let Some((function, qualifier)) = resource.split_once(':') {
                name(function, 64) && (name(qualifier, 128) || qualifier == "$LATEST")
            } else {
                name(resource, 64)
            }
        }),
        "url" => https_uri(value).is_some(),
        "confirmationUrl" => crate::destinations::confirmation_uri(value).is_some(),
        _ => unreachable!(),
    }
}

fn reserved_topic(topic: &str) -> bool {
    if !topic.starts_with('$') {
        return false;
    }
    // Reject the direct and the AWS-escaped spellings, even after substitution.
    let namespace = topic
        .trim_start_matches('$')
        .split('/')
        .next()
        .unwrap_or_default();
    matches!(namespace, "aws" | "SYS")
}

fn bucket_name(value: &str) -> bool {
    value.len() >= 3
        && value.parse::<Ipv4Addr>().is_err()
        && value.split('.').all(dns_label)
        && !["xn--", "sthree-", "amzn-s3-demo-"]
            .iter()
            .any(|prefix| value.starts_with(prefix))
        && !["-s3alias", "--ol-s3", ".mrap", "--x-s3", "--table-s3"]
            .iter()
            .any(|suffix| value.ends_with(suffix))
}

fn role_arn(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("arn:") else {
        return false;
    };
    let Some((partition, rest)) = rest.split_once(":iam::") else {
        return false;
    };
    if !matches!(partition, "aws" | "aws-cn" | "aws-us-gov") {
        return false;
    }
    let Some((account, path)) = rest.split_once(":role/") else {
        return false;
    };
    account_number(account)
        && path.len() <= 576
        && path.split('/').all(|segment| {
            !matches!(segment, "" | "." | "..")
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_+=,.@-".contains(&b))
        })
}

fn service_arn<'a>(value: &'a str, service: &str) -> Option<&'a str> {
    let mut parts = value.splitn(6, ':');
    if parts.next()? != "arn" {
        return None;
    }
    let partition = parts.next()?;
    if parts.next()? != service {
        return None;
    }
    let region_name = parts.next()?;
    if !region(region_name)
        || partition != region_partition(region_name)
        || !account_number(parts.next()?)
    {
        return None;
    }
    parts.next()
}

fn account_number(value: &str) -> bool {
    value.len() == 12 && value.bytes().all(|b| b.is_ascii_digit())
}

fn region(value: &str) -> bool {
    let suffix = if let Some(suffix) = value.strip_prefix("us-gov-") {
        suffix
    } else {
        let Some((prefix, suffix)) = value.split_once('-') else {
            return false;
        };
        if !matches!(
            prefix,
            "cn" | "af" | "ap" | "ca" | "eu" | "il" | "me" | "mx" | "sa" | "us"
        ) {
            return false;
        }
        suffix
    };
    suffix.split_once('-').is_some_and(|(area, number)| {
        (1..=16).contains(&area.len())
            && area.bytes().all(|b| b.is_ascii_lowercase())
            && (1..=2).contains(&number.len())
            && !number.starts_with('0')
            && number.bytes().all(|b| b.is_ascii_digit())
    })
}

fn region_partition(value: &str) -> &'static str {
    if value.starts_with("cn-") {
        "aws-cn"
    } else if value.starts_with("us-gov-") {
        "aws-us-gov"
    } else {
        "aws"
    }
}

fn name(value: &str, limit: usize) -> bool {
    !value.is_empty()
        && value.len() <= limit
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn dns_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub(crate) fn https_uri(value: &str) -> Option<Uri> {
    if !value
        .bytes()
        .all(|b| b.is_ascii_graphic() && !matches!(b, b'#' | b'\\'))
    {
        return None;
    }
    let authority_text = value.strip_prefix("https://")?.split(['/', '?']).next()?;
    let uri: Uri = value.parse().ok()?;
    let authority = uri.authority()?;
    let host = authority.host();
    if authority_text.contains('@')
        || authority.as_str() != authority_text
        || host.len() > 253
        || !host.split('.').all(dns_label)
        || host.bytes().all(|b| b == b'.' || b.is_ascii_digit())
            && host.parse::<Ipv4Addr>().is_err()
    {
        return None;
    }
    let port = authority_text.strip_prefix(host)?;
    if !port.is_empty() {
        let digits = port.strip_prefix(':')?;
        if digits.starts_with('0')
            || !digits.bytes().all(|b| b.is_ascii_digit())
            || authority.port_u16()? == 0
        {
            return None;
        }
    }
    if !uri
        .path()
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"/-._~".contains(&b))
        || uri.path().contains("//")
        || uri.path().split('/').any(|part| matches!(part, "." | ".."))
        || uri.query().is_some_and(|query| !valid_query(query))
    {
        return None;
    }
    Some(uri)
}

fn valid_query(query: &str) -> bool {
    let mut bytes = query.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            if !bytes.next().is_some_and(|n| n.is_ascii_hexdigit())
                || !bytes.next().is_some_and(|n| n.is_ascii_hexdigit())
            {
                return false;
            }
        } else if !b.is_ascii_alphanumeric() && !b"-._~!$&'()*+,;=:@/?".contains(&b) {
            return false;
        }
    }
    true
}

fn queue_url(value: &str) -> bool {
    let Some(uri) = https_uri(value) else {
        return false;
    };
    if uri.query().is_some() || uri.port().is_some() {
        return false;
    }
    let Some(host) = uri.host().and_then(|host| host.strip_prefix("sqs.")) else {
        return false;
    };
    let (region_name, china) = if let Some(region) = host.strip_suffix(".amazonaws.com.cn") {
        (region, true)
    } else if let Some(region) = host.strip_suffix(".amazonaws.com") {
        (region, false)
    } else {
        return false;
    };
    let Some((account, queue)) = uri
        .path()
        .strip_prefix('/')
        .and_then(|path| path.split_once('/'))
    else {
        return false;
    };
    region(region_name)
        && china == (region_partition(region_name) == "aws-cn")
        && account_number(account)
        && name(queue, 80)
}

fn confirmation_matches(url: &str, confirmation: &str) -> bool {
    crate::destinations::confirmation_uri(confirmation)
        .is_some_and(|base| crate::destinations::within_scope(url, &base))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::sql::Payload;
    use serde_json::json;

    const ROLE: &str = "arn:aws:iam::123456789012:role/iot";

    #[test]
    fn extended_actions_validate_and_resolve_nested_substitutions() {
        let payload = Payload::new(br#"{"table":"readings","site":"windfarm","value":41}"#);
        let input = Input {
            payload: &payload,
            topic: "devices/1",
            account: "123456789012",
            client_id: "device-1",
            now: 1700000000,
            version: Version::V2,
        };
        let action = json!({ "dynamoDBv2": {"roleArn":ROLE, "putItem":{"tableName":"${table}"}} });
        let parsed = Action::parse(&action, Version::V2).unwrap();
        let Target::External { action, .. } = parsed.resolve(&action, &input).unwrap() else {
            panic!("not external")
        };
        assert_eq!(action["dynamoDBv2"]["putItem"]["tableName"], "readings");
        let action = json!({ "timestream": {
            "roleArn":ROLE, "databaseName":"devices", "tableName":"${table}",
            "dimensions":[{"name":"site", "value":"${site}"}],
            "timestamp":{"value":"${timestamp()}", "unit":"MILLISECONDS"}
        } });
        let parsed = Action::parse(&action, Version::V2).unwrap();
        let Target::External { action, .. } = parsed.resolve(&action, &input).unwrap() else {
            panic!("not external")
        };
        assert_eq!(action["timestream"]["dimensions"][0]["value"], "windfarm");
        assert_eq!(action["timestream"]["timestamp"]["value"], "1700000000000");
        let action = json!({ "iotSiteWise": {
            "roleArn":ROLE, "putAssetPropertyValueEntries":[{"propertyAlias":"/${site}/rpm",
                "propertyValues":[{"value":{"integerValue":"${get(*, 'value')}"},"timestamp":{"timeInSeconds":"1700000000"}}]
            }]
        } });
        let parsed = Action::parse(&action, Version::V2).unwrap();
        let Target::External { action, .. } = parsed.resolve(&action, &input).unwrap() else {
            panic!("not external")
        };
        let entry = &action["iotSiteWise"]["putAssetPropertyValueEntries"][0];
        assert_eq!(entry["propertyAlias"], "/windfarm/rpm");
        assert_eq!(entry["propertyValues"][0]["value"]["integerValue"], "41");
    }

    #[test]
    fn rule_creation_rejects_unimplemented_shapes_and_inert_names() {
        for action in [
            json!({"dynamoDB":{"roleArn":ROLE,"tableName":"readings","hashKeyValue":"${key}","hashKeyField":"key","operation":"UPDATE"}}),
            json!({"dynamoDBv2":{"roleArn":ROLE,"putItem":{"tableName":"readings","returnValues":"ALL_OLD"}}}),
            json!({"firehose":{"roleArn":ROLE,"deliveryStreamName":"readings","batchMode":true}}),
            json!({"firehose":{"roleArn":ROLE,"deliveryStreamName":"readings","separator":null}}),
            json!({"cloudwatchMetric":{"roleArn":ROLE,"metricNamespace":"IoT","metricName":"value","metricValue":"NaN","metricUnit":"Count"}}),
            json!({"location":{"roleArn":ROLE,"trackerName":"..","deviceId":"A","latitude":"1","longitude":"1"}}),
            json!({"openSearch":{"roleArn":ROLE,"endpoint":"https://search-test.us-east-1.es.amazonaws.com","index":"readings","type":"old","id":"1"}}),
            json!({"iotSiteWise":{"roleArn":ROLE,"putAssetPropertyValueEntries":[]}}),
            json!({"iotSiteWise":{"roleArn":ROLE,"putAssetPropertyValueEntries":[{"propertyAlias":"a","propertyValues":[{
                "value":{"integerValue":"1","stringValue":"a"},
                "timestamp":{"timeInSeconds":"1700000000"}
            }]}]}}),
            json!({"elasticsearch":{}}),
            json!({"iotEvents":{}}),
            json!({"iotAnalytics":{}}),
            json!({"influxDB":{}}),
            json!({"salesforce":{}}),
            json!({"kafka":{}}),
        ] {
            assert!(Action::parse(&action, Version::V2).is_err(), "{action}");
        }
    }
}
