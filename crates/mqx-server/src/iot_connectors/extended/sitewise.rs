use mqx_iot::rule_actions::sitewise::{Entry, Sample, SampleValue};
use serde::Serialize;

use super::{DeliveryError, execution_name, json_body};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WriteEntry<'a> {
    entry_id: String,
    #[serde(flatten)]
    destination: Destination<'a>,
    property_values: Vec<WriteSample>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum Destination<'a> {
    Alias {
        #[serde(rename = "propertyAlias")]
        property_alias: &'a str,
    },
    Id {
        #[serde(rename = "assetId")]
        asset_id: &'a str,
        #[serde(rename = "propertyId")]
        property_id: &'a str,
    },
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WriteSample {
    value: WireValue,
    timestamp: Timestamp,
    #[serde(skip_serializing_if = "Option::is_none")]
    quality: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Timestamp {
    time_in_seconds: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    offset_in_nanos: Option<u32>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase", untagged)]
enum WireValue {
    Bool {
        #[serde(rename = "booleanValue")]
        value: bool,
    },
    Int {
        #[serde(rename = "integerValue")]
        value: i32,
    },
    Float {
        #[serde(rename = "doubleValue")]
        value: f64,
    },
    Text {
        #[serde(rename = "stringValue")]
        value: String,
    },
}

pub(super) fn body(
    entry: Entry,
    resource: &str,
    secondary: Option<&str>,
) -> Result<Vec<u8>, DeliveryError> {
    #[derive(Serialize)]
    struct Request<'a> {
        entries: [WriteEntry<'a>; 1],
    }
    let entry_id = match entry.entry_id {
        Some(value) => value,
        None => execution_name(String::new())?,
    };
    let destination = if let Some(property_id) = secondary {
        Destination::Id {
            asset_id: resource,
            property_id,
        }
    } else {
        Destination::Alias {
            property_alias: resource,
        }
    };
    let property_values = entry
        .property_values
        .into_iter()
        .map(sample)
        .collect::<Result<_, _>>()?;
    json_body(&Request {
        entries: [WriteEntry {
            entry_id,
            destination,
            property_values,
        }],
    })
}

fn parse_number<T: std::str::FromStr>(value: &str) -> Result<T, DeliveryError> {
    value.parse().map_err(|_| DeliveryError::Action)
}

fn sample(sample: Sample) -> Result<WriteSample, DeliveryError> {
    let value = match sample.value {
        SampleValue::Bool { boolean_value } => WireValue::Bool {
            value: parse_number(&boolean_value)?,
        },
        SampleValue::Integer { integer_value } => WireValue::Int {
            value: parse_number(&integer_value)?,
        },
        SampleValue::Double { double_value } => WireValue::Float {
            value: parse_number(&double_value)?,
        },
        SampleValue::String { string_value } => WireValue::Text {
            value: string_value,
        },
    };
    let timestamp = Timestamp {
        time_in_seconds: parse_number(&sample.timestamp.time_in_seconds)?,
        offset_in_nanos: sample
            .timestamp
            .offset_in_nanos
            .as_deref()
            .map(parse_number)
            .transpose()?,
    };
    Ok(WriteSample {
        value,
        timestamp,
        quality: sample.quality,
    })
}
