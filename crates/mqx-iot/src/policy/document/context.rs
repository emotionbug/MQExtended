use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

pub(in crate::policy) type ThingMetadata<'a> = (Option<&'a str>, &'a BTreeMap<String, String>);

#[derive(Clone, Copy, Default)]
pub(crate) struct Context<'a> {
    client_id: Option<&'a str>,
    thing: Option<&'a str>,
    metadata: Option<ThingMetadata<'a>>,
    attached: Option<bool>,
    include_socket_information: Option<bool>,
}

impl<'a> Context<'a> {
    pub(crate) fn custom(client_id: Option<&'a str>) -> Self {
        Self {
            client_id,
            ..Self::default()
        }
    }

    pub(in crate::policy) fn native(
        thing: Option<&'a str>,
        client_id: Option<&'a str>,
        metadata: Option<ThingMetadata<'a>>,
    ) -> Self {
        let attached = client_id.map(|id| Some(id) == thing);
        Self {
            thing,
            client_id,
            metadata: if attached == Some(true) {
                metadata
            } else {
                None
            },
            attached,
            include_socket_information: None,
        }
    }

    // An explicit binding in the HTTPS credentials provider is not a MQTT connection.
    pub(in crate::policy) fn certificate_api(thing: Option<&'a str>) -> Self {
        Self {
            thing,
            ..Self::default()
        }
    }

    pub(in crate::policy) fn get_connection(include_socket_information: bool) -> Self {
        Self {
            include_socket_information: Some(include_socket_information),
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
pub(super) enum Key {
    ClientId,
    ThingName,
    ThingTypeName,
    Attached,
    Attribute(String),
    IncludeSocketInformation,
}

const ATTR_PREFIX: &str = "iot:Connection.Thing.Attributes[";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Input<'a> {
    Present(&'a str),
    Absent,
    Unavailable,
}

impl<'a> Input<'a> {
    pub(super) fn value(self) -> Option<&'a str> {
        match self {
            Self::Present(value) => Some(value),
            Self::Absent | Self::Unavailable => None,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum Mode {
    Exact,
    // The simulation reports keys which could make a nonmatching statement apply.
    Diagnose,
    // Credentials-provider denies cannot be bypassed by omitting MQTT-only inputs.
    ConservativeDeny,
}

impl Mode {
    pub(super) fn substitutable(self, input: Input<'_>) -> bool {
        match input {
            Input::Present(_) => false,
            Input::Absent => matches!(self, Self::Diagnose),
            Input::Unavailable => !matches!(self, Self::Exact),
        }
    }
}

impl Key {
    pub(super) fn parse(name: &str) -> Result<Self, &'static str> {
        for key in [
            Self::ClientId,
            Self::ThingName,
            Self::ThingTypeName,
            Self::Attached,
            Self::IncludeSocketInformation,
        ] {
            if name.eq_ignore_ascii_case(key.name()) {
                return Ok(key);
            }
        }
        if name
            .get(..ATTR_PREFIX.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(ATTR_PREFIX))
            && let Some(attr) = name[ATTR_PREFIX.len()..].strip_suffix(']')
            && !attr.is_empty()
            && !attr
                .chars()
                .any(|c| c.is_control() || matches!(c, '[' | ']' | '{' | '}'))
        {
            return Ok(Self::Attribute(attr.to_owned()));
        }
        Err("Unsupported policy context key")
    }

    fn name(&self) -> &'static str {
        match self {
            Self::ClientId => "iot:ClientId",
            Self::ThingName => "iot:Connection.Thing.ThingName",
            Self::ThingTypeName => "iot:Connection.Thing.ThingTypeName",
            Self::Attached => "iot:Connection.Thing.IsAttached",
            Self::Attribute(_) => ATTR_PREFIX,
            Self::IncludeSocketInformation => "iot:IncludeSocketInformation",
        }
    }

    pub(super) fn input<'a>(&self, cx: Context<'a>) -> Input<'a> {
        let value = match self {
            Self::ClientId => return cx.client_id.map_or(Input::Unavailable, Input::Present),
            Self::IncludeSocketInformation => {
                return cx
                    .include_socket_information
                    .map_or(Input::Unavailable, |include| {
                        Input::Present(if include { "true" } else { "false" })
                    });
            }
            Self::ThingName => cx.thing,
            Self::ThingTypeName => cx.metadata.and_then(|(name, _)| name),
            Self::Attached => cx
                .attached
                .map(|attached| if attached { "true" } else { "false" }),
            Self::Attribute(key) => cx
                .metadata
                .and_then(|(_, attrs)| attrs.get(key))
                .map(String::as_str),
        };
        value.map_or_else(
            || {
                if cx.attached.is_some() {
                    Input::Absent
                } else {
                    Input::Unavailable
                }
            },
            Input::Present,
        )
    }

    pub(super) fn record_missing(&self, cx: Context<'_>, keys: &mut BTreeSet<String>) {
        if self.input(cx).value().is_none() {
            keys.insert(match self {
                Self::Attribute(name) => format!("{ATTR_PREFIX}{name}]"),
                _ => self.name().to_owned(),
            });
        }
    }
}
