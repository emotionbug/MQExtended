use std::{borrow::Cow, collections::BTreeMap};

use mqx_iot::authorizers::{
    Definition, Http, NAME_FIELD, PUBLISH_HEADER_FIELDS, PUBLISH_QUERY_FIELDS, SIGNATURE_FIELD,
};
use percent_encoding::percent_decode_str;

pub(super) struct Query {
    raw: String,
    fields: BTreeMap<String, (String, std::ops::Range<usize>)>,
}

impl Query {
    pub(super) fn parse(raw: &str) -> Option<Self> {
        let mut fields = BTreeMap::new();
        if raw.len() > 65_535 {
            return None;
        }
        let mut at = 0;
        if !raw.is_empty() {
            for component in raw.split('&') {
                if fields.len() >= 64 {
                    return None;
                }
                let (key, value) = component.split_once('=')?;
                let key = decode(key)?.into_owned();
                let value = decode(value)?.into_owned();
                if key.is_empty()
                    || key.len() > 256
                    || key.chars().any(char::is_control)
                    || fields
                        .insert(key, (value, at..at + component.len()))
                        .is_some()
                {
                    return None;
                }
                at += component.len() + 1;
            }
        }
        Some(Self {
            raw: raw.to_owned(),
            fields,
        })
    }

    pub(super) fn keys(&self) -> impl Iterator<Item = &str> {
        self.fields.keys().map(String::as_str)
    }

    fn field(&self, name: &str) -> Option<&str> {
        self.fields.get(name).map(|(value, _)| value.as_str())
    }

    fn context(&self, filter: impl Fn(&str) -> bool) -> Option<String> {
        let mut ranges: Vec<_> = self
            .fields
            .iter()
            .filter_map(|(name, (_, range))| filter(name).then_some(range.clone()))
            .collect();
        ranges.sort_unstable_by_key(|range| range.start);
        let mut query = String::new();
        for range in ranges {
            let separator = if query.is_empty() { '?' } else { '&' };
            query.push(separator);
            query.push_str(&self.raw[range]);
        }
        (!query.is_empty()).then_some(query)
    }
}

fn decode(value: &str) -> Option<Cow<'_, str>> {
    for (i, bytes) in value.as_bytes().iter().enumerate() {
        if *bytes == b'%'
            && !value
                .as_bytes()
                .get(i + 1..i + 3)
                .is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit))
        {
            return None;
        }
    }
    percent_decode_str(value).decode_utf8().ok()
}

pub(super) fn aws_field(name: &str) -> bool {
    [
        "authorization",
        "x-amz-algorithm",
        "x-amz-credential",
        "x-amz-date",
        "x-amz-expires",
        "x-amz-signature",
        "x-amz-signedheaders",
        "x-amz-security-token",
        "x-amz-region-set",
        "x-amz-content-sha256",
    ]
    .iter()
    .any(|field| name.eq_ignore_ascii_case(field))
}

#[derive(Default)]
enum Header {
    #[default]
    Invalid,
    Unique(String),
}

pub(super) struct Input {
    headers: BTreeMap<String, Header>,
    query: Option<Query>,
}

pub(super) struct Credentials<'a> {
    pub(super) token: Option<&'a str>,
    pub(super) signature: Option<Cow<'a, str>>,
}

impl Input {
    pub(super) fn mqtt(raw: Option<&str>) -> Option<Self> {
        let query = match raw {
            Some(raw) => Some(Query::parse(raw)?),
            None => None,
        };
        if query
            .as_ref()
            .is_some_and(|query| query.keys().any(aws_field))
        {
            return None;
        }
        Some(Self {
            headers: BTreeMap::new(),
            query,
        })
    }

    pub(super) fn http<'a>(
        raw: Option<&str>,
        fields: impl Iterator<Item = (&'a str, &'a [u8])>,
    ) -> Option<Self> {
        let mut input = Self::mqtt(raw)?;
        for (name, value) in fields {
            if aws_field(name) {
                return None;
            }
            let name = name.to_ascii_lowercase();
            let header = std::str::from_utf8(value)
                .ok()
                .map_or(Header::Invalid, |value| {
                    Header::Unique(value.trim_matches([' ', '\t']).to_owned())
                });
            input
                .headers
                .entry(name)
                .and_modify(|value| *value = Header::Invalid)
                .or_insert(header);
        }
        Some(input)
    }

    fn field(&self, name: &str) -> Option<Option<&str>> {
        let query = self.query.as_ref().and_then(|query| query.field(name));
        match self.headers.get(&name.to_ascii_lowercase()) {
            None => Some(query),
            Some(Header::Unique(header)) if query.is_none() => Some(Some(header)),
            _ => None,
        }
    }

    pub(super) fn name(&self) -> Option<Option<&str>> {
        self.field(NAME_FIELD)
    }

    pub(super) fn credential_fields(&self) -> Option<bool> {
        Some(self.name()?.is_some() || self.field(SIGNATURE_FIELD)?.is_some())
    }

    pub(super) fn credentials(&self, definition: &Definition) -> Option<Credentials<'_>> {
        let token = if let Some(key) = definition.token_key.as_deref() {
            self.field(key)?
        } else {
            None
        };
        let signature = match self.field(SIGNATURE_FIELD)? {
            // AWS browser clients URL-encode the signature even in a header.
            // Query fields have already been decoded; never decode them twice.
            Some(raw) if self.headers.contains_key(SIGNATURE_FIELD) => Some(decode(raw)?),
            value => value.map(Cow::Borrowed),
        };
        Some(Credentials { token, signature })
    }

    pub(super) fn context(&self, definition: &Definition) -> Http {
        let credential = |name: &str| {
            matches!(name, NAME_FIELD | SIGNATURE_FIELD)
                || definition.token_key.as_deref() == Some(name)
        };
        // Do not proxy cookies, inbound IAM auth, proxy fields, websocket keys,
        // or arbitrary custom headers/query strings to a remote function.
        let headers = self
            .headers
            .iter()
            .filter_map(|(name, value)| {
                if (matches!(
                    name.as_str(),
                    NAME_FIELD
                        | SIGNATURE_FIELD
                        | "host"
                        | "content-type"
                        | "sec-websocket-protocol"
                ) || definition
                    .token_key
                    .as_deref()
                    .is_some_and(|key| key.eq_ignore_ascii_case(name)))
                    && let Header::Unique(value) = value
                {
                    return Some((name.clone(), value.clone()));
                }
                None
            })
            .collect();
        let query_string = self.query.as_ref().and_then(|query| {
            query.context(|name| {
                credential(name) || matches!(name, "qos" | "retain" | "messageExpiry")
            })
        });
        Http {
            headers,
            query_string,
        }
    }

    pub(super) fn publish_query(
        &self,
        definition: &Definition,
    ) -> Option<BTreeMap<String, String>> {
        let mut publish = BTreeMap::new();
        if let Some(query) = &self.query {
            for (name, (value, _)) in &query.fields {
                if matches!(name.as_str(), NAME_FIELD | SIGNATURE_FIELD)
                    || definition.token_key.as_deref() == Some(name)
                {
                    continue;
                }
                if !PUBLISH_QUERY_FIELDS.contains(&name.as_str()) {
                    return None;
                }
                publish.insert(name.clone(), value.clone());
            }
        }
        for name in PUBLISH_HEADER_FIELDS {
            match self.headers.get(*name) {
                Some(Header::Unique(value)) => {
                    publish.insert((*name).into(), value.clone());
                }
                Some(Header::Invalid) => return None,
                None => (),
            }
        }
        Some(publish)
    }
}
