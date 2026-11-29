use std::borrow::Cow;
use std::fmt;
use std::ops::Bound;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::digest::{Context, SHA256};
use serde::de::{self, DeserializeOwned, Deserializer, MapAccess, Visitor};
use serde_json::{Map, Value, json};

use super::{Details, valid_thing};
use crate::{Request, Response};

pub(super) type Object = Map<String, Value>;
pub(super) type Result<T, E = Failure> = std::result::Result<T, E>;

pub(super) struct Failure {
    status: u16,
    kind: &'static str,
    code: &'static str,
    message: Cow<'static, str>,
    // Only duplicate-resource and optimistic-write errors carry extra fields.
    extras: Option<Box<Object>>,
}

impl Failure {
    pub(super) fn new(
        status: u16,
        kind: &'static str,
        code: &'static str,
        message: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self {
            status,
            kind,
            code,
            message: message.into(),
            extras: None,
        }
    }

    pub(super) fn invalid(message: impl Into<Cow<'static, str>>) -> Self {
        Self::new(400, "InvalidRequestException", "InvalidRequest", message)
    }

    pub(super) fn not_found(resource: &'static str) -> Self {
        Self::new(
            404,
            "ResourceNotFoundException",
            "ResourceNotFound",
            format!("{resource} not found"),
        )
    }

    pub(super) fn limit(message: &'static str) -> Self {
        Self::new(410, "LimitExceededException", "RequestThrottled", message)
    }

    pub(super) fn transition(message: &'static str) -> Self {
        Self::new(
            409,
            "InvalidStateTransitionException",
            "InvalidStateTransition",
            message,
        )
    }

    pub(super) fn with(mut self, field: &'static str, value: Value) -> Self {
        self.extras
            .get_or_insert_with(Default::default)
            .insert(field.into(), value);
        self
    }

    pub(super) fn response(self, r: &Request, token: Option<&str>) -> Response {
        let mut body = self.extras.map_or_else(Object::new, |extras| *extras);
        body.insert("message".into(), json!(self.message));
        if r.mqtt {
            body.insert("code".into(), json!(self.code));
            envelope(&mut body, r, token);
        }
        let mut response = Response::json(self.status, Value::Object(body));
        response
            .headers
            .insert("x-amzn-errortype".into(), self.kind.into());
        response
    }
}

pub(super) fn envelope(body: &mut Object, r: &Request, token: Option<&str>) {
    body.insert("timestamp".into(), json!(r.now));
    if let Some(token) = token {
        body.insert("clientToken".into(), json!(token));
    }
}

// Parsing the envelope as a generic JSON Value would silently pick the last occurrence of
// duplicate request fields, including optimistic write guards.
struct RequestObject;

impl<'de> Visitor<'de> for RequestObject {
    type Value = Object;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON request object with unique fields")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> std::result::Result<Object, A::Error> {
        let mut fields = Object::new();
        while let Some((key, value)) = access.next_entry()? {
            if fields.insert(key, value).is_some() {
                return Err(de::Error::custom("duplicate request field"));
            }
        }
        Ok(fields)
    }
}

pub(super) fn parse(r: &Request) -> Result<Object> {
    if r.body.len() > 128 * 1024 {
        return Err(Failure::invalid("Jobs request exceeds 128 KiB"));
    }
    if r.body.is_empty() {
        return Ok(Object::new());
    }
    let mut decoder = serde_json::Deserializer::from_slice(&r.body);
    decoder
        .deserialize_map(RequestObject)
        .and_then(|fields| {
            decoder.end()?;
            Ok(fields)
        })
        .map_err(|e| {
            if e.is_data() {
                Failure::invalid("Jobs request must be a JSON object with unique fields")
            } else {
                Failure::new(
                    400,
                    "InvalidRequestException",
                    "InvalidJson",
                    "Invalid JSON",
                )
            }
        })
}

pub(super) struct Input<'a> {
    pub(super) r: &'a Request,
    pub(super) body: Object,
}

impl<'a> Input<'a> {
    pub(super) fn check(&self, queries: &[&str], fields: &[&str]) -> Result<()> {
        if let Some(key) = self
            .r
            .query
            .keys()
            .find(|key| !queries.contains(&key.as_str()))
        {
            return Err(Failure::invalid(format!(
                "Unsupported Jobs query parameter: {key}"
            )));
        }
        if let Some(key) = self.body.keys().find(|key| !fields.contains(&key.as_str())) {
            return Err(Failure::invalid(format!(
                "Unsupported Jobs request field: {key}"
            )));
        }
        Ok(())
    }

    pub(super) fn take<T: DeserializeOwned>(&mut self, key: &'static str) -> Result<Option<T>> {
        self.body
            .remove(key)
            .map(|value| {
                serde_json::from_value(value)
                    .map_err(|_| Failure::invalid(format!("Invalid {key}")))
            })
            .transpose()
    }

    pub(super) fn query(&self, key: &str) -> Option<&'a str> {
        self.r.query.get(key).map(String::as_str)
    }

    pub(super) fn query_flag(&self, key: &'static str, default: bool) -> Result<bool> {
        match self.query(key) {
            None => Ok(default),
            Some("true") => Ok(true),
            Some("false") => Ok(false),
            _ => Err(Failure::invalid(format!("{key} must be a boolean"))),
        }
    }

    pub(super) fn query_number(&self, key: &'static str) -> Result<Option<i64>> {
        self.query(key).map(|s| parse_number(s, key)).transpose()
    }

    pub(super) fn number(&mut self, key: &'static str) -> Result<Option<i64>> {
        // The IoT Jobs MQTT workflow examples send expectedVersion as a string.
        if self.r.mqtt
            && key == "expectedVersion"
            && let Some(Value::String(s)) = self.body.get(key)
        {
            return parse_number(s, key).map(Some);
        }
        self.take::<i64>(key)?
            .map(|n| check_number(n, key))
            .transpose()
    }

    pub(super) fn details(&mut self) -> Result<Option<Details>> {
        let details: Option<Details> = self.take("statusDetails")?;
        if let Some(details) = &details {
            // Local storage budget (including UTF-8 bytes), independent of the envelope cap.
            if details
                .iter()
                .any(|(key, value)| !valid_thing(key) || !valid_text(value, 1024))
                || details
                    .iter()
                    .map(|(k, v)| k.len() + v.len())
                    .sum::<usize>()
                    > 8192
            {
                return Err(Failure::invalid("Invalid or oversized statusDetails"));
            }
        }
        Ok(details)
    }
}

pub(super) fn valid_text(s: &str, max_chars: usize) -> bool {
    !s.is_empty() && s.chars().count() <= max_chars && !s.chars().any(char::is_control)
}

pub(super) fn parse_number(value: &str, key: &'static str) -> Result<i64> {
    let n = value
        .parse::<i64>()
        .map_err(|_| Failure::invalid(format!("Invalid {key}")))?;
    check_number(n, key)
}

fn check_number(value: i64, key: &'static str) -> Result<i64> {
    if value < 1 {
        return Err(Failure::invalid(format!("{key} must be positive")));
    }
    Ok(value)
}

pub(super) fn arn(r: &Request, resource: &str, name: &str) -> String {
    format!("arn:aws:iot:{}:{}:{resource}/{name}", r.region, r.account)
}

const HASH_BYTES: usize = 32;
const CURSOR_BYTES: usize = HASH_BYTES + 128;

pub(super) struct Page {
    limit: usize,
    scope: Context,
    after: Option<String>,
}

impl Page {
    pub(super) fn read(input: &Input<'_>) -> Result<Self> {
        let limit = match input.query_number("maxResults")? {
            None => 250,
            Some(n @ 1..=250) => n as usize,
            _ => return Err(Failure::invalid("maxResults must be between 1 and 250")),
        };
        let r = input.r;
        let mut scope = Context::new(&SHA256);
        scope.update(b"mqx-iot-jobs-page-v1");
        for part in [&r.region, &r.account, &r.action]
            .into_iter()
            .chain(&r.path)
        {
            hash_string(&mut scope, part);
        }
        scope.update(b"filters");
        for (key, value) in r
            .query
            .iter()
            .filter(|(k, _)| !matches!(k.as_str(), "maxResults" | "nextToken"))
        {
            hash_string(&mut scope, key);
            hash_string(&mut scope, value);
        }
        let mut page = Self {
            limit,
            scope,
            after: None,
        };
        if let Some(token) = input.query("nextToken") {
            page.after = Some(
                page.decode(token)
                    .ok_or_else(|| Failure::invalid("Invalid nextToken"))?,
            );
        }
        Ok(page)
    }

    fn digest(&self, key: &str) -> ring::digest::Digest {
        let mut scope = self.scope.clone();
        hash_string(&mut scope, key);
        scope.finish()
    }

    fn decode(&self, token: &str) -> Option<String> {
        let mut raw = [0; CURSOR_BYTES];
        let len = URL_SAFE_NO_PAD.decode_slice(token, &mut raw).ok()?;
        let key = std::str::from_utf8(raw.get(HASH_BYTES..len)?).ok()?;
        (valid_thing(key) && self.digest(key).as_ref() == &raw[..HASH_BYTES])
            .then(|| key.to_owned())
    }

    fn encode(&self, key: &str) -> String {
        let mut raw = [0; CURSOR_BYTES];
        let len = HASH_BYTES + key.len();
        raw[..HASH_BYTES].copy_from_slice(self.digest(key).as_ref());
        raw[HASH_BYTES..len].copy_from_slice(key.as_bytes());
        URL_SAFE_NO_PAD.encode(&raw[..len])
    }

    pub(super) fn bounds(&self) -> (Bound<&str>, Bound<&str>) {
        (
            self.after
                .as_deref()
                .map_or(Bound::Unbounded, Bound::Excluded),
            Bound::Unbounded,
        )
    }

    // Keyset pages remain deterministic as rows are inserted/deleted. A cursor never grants access.
    pub(super) fn render<'a, T>(
        &self,
        key: &str,
        mut rows: impl Iterator<Item = (&'a str, T)>,
        mut render: impl FnMut(&str, T) -> Value,
    ) -> Value {
        let mut last = None;
        let items: Vec<_> = rows
            .by_ref()
            .take(self.limit)
            .map(|(key, row)| {
                last = Some(key);
                render(key, row)
            })
            .collect();
        let mut response = json!({(key): items});
        if let Some(last) = last.filter(|_| rows.next().is_some()) {
            response["nextToken"] = json!(self.encode(last));
        }
        response
    }
}

fn hash_string(context: &mut Context, value: &str) {
    context.update(&(value.len() as u64).to_be_bytes());
    context.update(value.as_bytes());
}
