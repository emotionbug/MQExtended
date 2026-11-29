use serde::Deserialize;
use uuid::Uuid;

use super::{Field, ascii_name, number, readable};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Entry {
    pub entry_id: Option<String>,
    pub asset_id: Option<String>,
    pub property_id: Option<String>,
    pub property_alias: Option<String>,
    pub property_values: Vec<Sample>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Sample {
    pub value: SampleValue,
    pub timestamp: Timestamp,
    pub quality: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged, rename_all_fields = "camelCase", deny_unknown_fields)]
pub enum SampleValue {
    Bool { boolean_value: String },
    Integer { integer_value: String },
    Double { double_value: String },
    String { string_value: String },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Timestamp {
    pub time_in_seconds: String,
    pub offset_in_nanos: Option<String>,
}

impl Entry {
    pub(super) fn destination(&self) -> Option<(&str, Option<&str>)> {
        match (
            self.property_alias.as_deref(),
            self.asset_id.as_deref(),
            self.property_id.as_deref(),
        ) {
            (Some(alias), None, None) => Some((alias, None)),
            (None, Some(asset), Some(property)) => Some((asset, Some(property))),
            _ => None,
        }
    }

    pub(super) fn check(
        &self,
        field: &mut impl FnMut(Field, &str, usize, fn(&str) -> bool) -> Result<(), &'static str>,
    ) -> Result<(), &'static str> {
        let Some((resource, property)) = self.destination() else {
            return Err("SiteWise entry needs a propertyAlias or both assetId and propertyId");
        };
        if let Some(property) = property {
            field(Field::SiteWiseEntry("assetId"), resource, 36, identifier)?;
            field(Field::SiteWiseEntry("propertyId"), property, 36, identifier)?;
        } else {
            field(Field::SiteWiseEntry("propertyAlias"), resource, 1000, alias)?;
        }
        if let Some(id) = &self.entry_id {
            field(Field::SiteWiseEntry("entryId"), id, 64, |s| {
                ascii_name(s, 1, 64, b"_-")
            })?;
        }
        if !(1..=10).contains(&self.property_values.len()) {
            return Err("SiteWise entry needs 1–10 propertyValues");
        }
        for (index, sample) in self.property_values.iter().enumerate() {
            let (name, value, limit, valid): (_, _, _, fn(&str) -> bool) = match &sample.value {
                SampleValue::Bool { boolean_value } => ("booleanValue", boolean_value, 5, |s| {
                    matches!(s, "true" | "false")
                }),
                SampleValue::Integer { integer_value } => {
                    ("integerValue", integer_value, 11, |s| {
                        s.parse::<i32>().is_ok()
                    })
                }
                SampleValue::Double { double_value } => {
                    ("doubleValue", double_value, 64, |s| number(s, f64::MAX))
                }
                SampleValue::String { string_value } => {
                    ("stringValue", string_value, 1024, |s| readable(s, 1024))
                }
            };
            field(
                Field::SiteWiseSample(index, Some("value"), name),
                value,
                limit,
                valid,
            )?;
            field(
                Field::SiteWiseSample(index, Some("timestamp"), "timeInSeconds"),
                &sample.timestamp.time_in_seconds,
                16,
                |s| {
                    s.parse::<i64>()
                        .is_ok_and(|time| (1..=9_223_372_036_854_774).contains(&time))
                },
            )?;
            if let Some(nanos) = &sample.timestamp.offset_in_nanos {
                field(
                    Field::SiteWiseSample(index, Some("timestamp"), "offsetInNanos"),
                    nanos,
                    9,
                    |s| s.parse::<u32>().is_ok_and(|value| value < 1_000_000_000),
                )?;
            }
            if let Some(quality) = &sample.quality {
                field(
                    Field::SiteWiseSample(index, None, "quality"),
                    quality,
                    9,
                    |s| matches!(s, "GOOD" | "BAD" | "UNCERTAIN"),
                )?;
            }
        }
        Ok(())
    }
}

pub(super) fn identifier(value: &str) -> bool {
    value.len() == 36
        && value.bytes().all(|b| !b.is_ascii_uppercase())
        && Uuid::parse_str(value).is_ok_and(|uuid| !uuid.is_nil())
}

pub(super) fn alias(value: &str) -> bool {
    readable(value, 1000)
}
