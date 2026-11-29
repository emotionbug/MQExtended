use std::collections::BTreeMap;

use ring::digest::{Context, SHA256};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{Event, Request, Response};

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u16)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(crate) enum EventType {
    Thing = 0,
    ThingGroup = 1,
    ThingType = 2,
    ThingGroupMembership = 3,
    ThingGroupHierarchy = 4,
    ThingTypeAssociation = 5,
    Job = 6,
    JobExecution = 7,
    Policy = 8,
    Certificate = 9,
    CaCertificate = 10,
}

impl EventType {
    const ALL: [Self; 11] = [
        Self::Thing,
        Self::ThingGroup,
        Self::ThingType,
        Self::ThingGroupMembership,
        Self::ThingGroupHierarchy,
        Self::ThingTypeAssociation,
        Self::Job,
        Self::JobExecution,
        Self::Policy,
        Self::Certificate,
        Self::CaCertificate,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::Thing => "THING",
            Self::ThingGroup => "THING_GROUP",
            Self::ThingType => "THING_TYPE",
            Self::ThingGroupMembership => "THING_GROUP_MEMBERSHIP",
            Self::ThingGroupHierarchy => "THING_GROUP_HIERARCHY",
            Self::ThingTypeAssociation => "THING_TYPE_ASSOCIATION",
            Self::Job => "JOB",
            Self::JobExecution => "JOB_EXECUTION",
            Self::Policy => "POLICY",
            Self::Certificate => "CERTIFICATE",
            Self::CaCertificate => "CA_CERTIFICATE",
        }
    }

    fn supported(self) -> bool {
        matches!(
            self,
            Self::Thing
                | Self::ThingGroup
                | Self::ThingType
                | Self::ThingGroupMembership
                | Self::ThingGroupHierarchy
                | Self::ThingTypeAssociation
                | Self::Job
                | Self::JobExecution
        )
    }
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub(crate) struct Store {
    enabled: u16,
    created_at: Option<u64>,
    modified_at: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct UpdateConfigurations {
    event_configurations: Option<BTreeMap<EventType, Configuration>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    #[serde(rename = "Enabled")]
    enabled: Option<bool>,
}

pub(crate) fn action(method: &str, path: &[String]) -> Option<&'static str> {
    match (method, path) {
        ("GET", [resource]) if resource == "event-configurations" => {
            Some("DescribeEventConfigurations")
        }
        ("PATCH", [resource]) if resource == "event-configurations" => {
            Some("UpdateEventConfigurations")
        }
        _ => None,
    }
}

impl Store {
    pub(crate) fn apply(&mut self, r: &Request) -> Response {
        match r.action.as_str() {
            "DescribeEventConfigurations" => self.describe(),
            "UpdateEventConfigurations" => self.update(r),
            _ => invalid("Unknown event configuration action"),
        }
    }

    pub(crate) fn enabled(&self, family: EventType) -> bool {
        family.supported() && self.enabled & event_bit(family) != 0
    }

    fn describe(&self) -> Response {
        let configurations: serde_json::Map<_, _> = EventType::ALL
            .into_iter()
            .map(|family| {
                (
                    family.name().into(),
                    json!({"Enabled": self.enabled(family)}),
                )
            })
            .collect();
        let mut result = json!({"eventConfigurations": configurations});
        if let Some(timestamp) = self.created_at {
            result["creationDate"] = json!(timestamp);
        }
        if let Some(timestamp) = self.modified_at {
            result["lastModifiedDate"] = json!(timestamp);
        }
        Response::json(200, result)
    }

    fn update(&mut self, r: &Request) -> Response {
        if r.body.is_empty() {
            return Response::empty(200);
        }
        if r.body.len() > 4096 || r.body.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
            return invalid("Event configuration must be a JSON object of at most 4096 bytes");
        }
        let Ok(input) = serde_json::from_slice::<UpdateConfigurations>(&r.body) else {
            return invalid(
                "Invalid event configuration; use eventConfigurations with AWS event types and boolean Enabled values",
            );
        };
        let mut enabled = self.enabled;
        for (family, config) in input.event_configurations.into_iter().flatten() {
            if let Some(value) = config.enabled {
                if value && !family.supported() {
                    return invalid(&format!("{} events are not supported", family.name()));
                }
                if value {
                    enabled |= event_bit(family);
                } else {
                    enabled &= !event_bit(family);
                }
            }
        }
        if self.enabled != enabled {
            self.enabled = enabled;
            self.created_at.get_or_insert(r.now);
            self.modified_at = Some(r.now);
        }
        Response::empty(200)
    }
}

fn event_bit(family: EventType) -> u16 {
    1 << family as u16
}

fn invalid(message: &str) -> Response {
    Response::error(400, "InvalidRequestException", message)
}

#[derive(Clone, Copy)]
pub(crate) enum Operation {
    Created,
    Updated,
    Deleted,
    Added,
    Removed,
}

impl Operation {
    fn labels(self) -> (&'static str, &'static str) {
        match self {
            Self::Created => ("created", "CREATED"),
            Self::Updated => ("updated", "UPDATED"),
            Self::Deleted => ("deleted", "DELETED"),
            Self::Added => ("added", "ADDED"),
            Self::Removed => ("removed", "REMOVED"),
        }
    }
}

pub(crate) struct Emitter<'a, 'out> {
    pub(crate) request: &'a Request,
    config: &'a Store,
    output: &'out mut Vec<Event>,
}

impl<'a, 'out> Emitter<'a, 'out> {
    pub(crate) fn new(
        config: &'a Store,
        request: &'a Request,
        output: &'out mut Vec<Event>,
    ) -> Self {
        Self {
            config,
            request,
            output,
        }
    }

    pub(crate) fn emit(
        &mut self,
        family: EventType,
        operation: Operation,
        build: impl FnOnce(&Request) -> (String, Value),
    ) {
        if !self.config.enabled(family) {
            return;
        }
        let (path, mut payload) = build(self.request);
        let (suffix, operation) = operation.labels();
        let topic = format!("$aws/events/{path}/{suffix}");
        let event_id = derived_id(b"mqx-iot-event-v1", &self.request.nonce, &[&topic]);
        payload["eventType"] = json!(format!("{}_EVENT", family.name()));
        payload["eventId"] = json!(event_id);
        payload["operation"] = json!(operation);
        payload["timestamp"] = json!(self.request.now.saturating_mul(1000));
        self.output.push(Event {
            topic,
            payload: serde_json::to_vec(&payload).expect("event payload is JSON"),
            qos: 1,
            retain: false,
        });
    }
}

pub(crate) fn derived_id(domain: &[u8], nonce: &[u8; 16], parts: &[&str]) -> uuid::Uuid {
    let mut hash = Context::new(&SHA256);
    hash.update(domain);
    hash.update(nonce);
    for part in parts {
        hash.update(&(part.len() as u64).to_be_bytes());
        hash.update(part.as_bytes());
    }
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&hash.finish().as_ref()[..16]);
    uuid::Builder::from_random_bytes(bytes).into_uuid()
}

/// Recognize only control-plane registry publication topics.
pub fn registry_event_topic(topic: &str) -> bool {
    let Some(path) = topic.strip_prefix("$aws/events/") else {
        return false;
    };
    let mut levels = path.split('/');
    let Some(family) = levels.next() else {
        return false;
    };
    let relationship = match family {
        "thing" | "thingType" | "thingGroup" => None,
        "thingTypeAssociation" => Some(("thing", "thingType")),
        "thingGroupMembership" => Some(("thingGroup", "thing")),
        "thingGroupHierarchy" => Some(("thingGroup", "childThingGroup")),
        _ => return false,
    };
    let valid_name = |name: Option<&str>| name.is_some_and(crate::registry::valid_name);
    let valid = if let Some((first, second)) = relationship {
        levels.next() == Some(first)
            && valid_name(levels.next())
            && levels.next() == Some(second)
            && valid_name(levels.next())
            && matches!(levels.next(), Some("added" | "removed"))
    } else {
        valid_name(levels.next())
            && matches!(levels.next(), Some("created" | "updated" | "deleted"))
    };
    valid && levels.next().is_none()
}

/// Recognize AWS Jobs monitoring publications, not device-specific Jobs RPC topics.
pub fn job_event_topic(topic: &str) -> bool {
    let Some(path) = topic.strip_prefix("$aws/events/") else {
        return false;
    };
    let mut levels = path.split('/');
    let (family, id, operation) = (levels.next(), levels.next(), levels.next());
    if levels.next().is_some() || !id.is_some_and(crate::jobs::valid_job) {
        return false;
    }
    match family {
        Some("job") => matches!(
            operation,
            Some(
                "completed"
                    | "canceled"
                    | "deleted"
                    | "cancellation_in_progress"
                    | "deletion_in_progress"
            )
        ),
        Some("jobExecution") => matches!(
            operation,
            Some(
                "succeeded"
                    | "failed"
                    | "rejected"
                    | "canceled"
                    | "timed_out"
                    | "removed"
                    | "deleted"
            )
        ),
        _ => false,
    }
}
