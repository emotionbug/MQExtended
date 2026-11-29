use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
use std::ops::Bound::{Excluded, Unbounded};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::{Event, Request, Response};

const GET: &str = "GetThingShadow";
const UPDATE: &str = "UpdateThingShadow";
const DELETE: &str = "DeleteThingShadow";
const LIST: &str = "ListNamedShadowsForThing";
const SHADOW_LIMIT: usize = 8 * 1024;
// The 8 KiB quota is for desired + reported, not the envelope or whitespace.
const PAYLOAD_LIMIT: usize = 128 * 1024;
const VERSION_LIFETIME: u64 = 48 * 60 * 60;
const MAX_EXPIRATIONS_PER_WRITE: usize = 64;
const MAX_SHADOW_RECORDS: usize = 65_536;
const MAX_DEPTH: usize = 6;
const MAX_PAGE: usize = 100;

type Object = Map<String, Value>;
type Things = BTreeMap<String, BTreeMap<String, Record>>;
type Accounts = BTreeMap<String, BTreeMap<String, Things>>;
type Tombstone = (u64, String, String, String, String);

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(from = "SnapshotStore")]
pub(super) struct Store {
    // Partition by account and region; string keys work in both JSON and MessagePack.
    accounts: Accounts,
    #[serde(skip)]
    tombstones: BTreeSet<Tombstone>,
    #[serde(skip)]
    records: usize,
}

#[derive(Deserialize)]
struct SnapshotStore {
    accounts: Accounts,
}

impl From<SnapshotStore> for Store {
    fn from(SnapshotStore { accounts }: SnapshotStore) -> Self {
        // Rebuild the derived index without changing the stored snapshot format.
        let mut tombstones = BTreeSet::new();
        let mut records = 0;
        for (account, regions) in &accounts {
            for (region, things) in regions {
                for (thing, shadows) in things {
                    records += shadows.len();
                    for (name, record) in shadows {
                        if let Record::Deleted { at, .. } = record {
                            tombstones.insert((
                                *at,
                                account.clone(),
                                region.clone(),
                                thing.clone(),
                                name.clone(),
                            ));
                        }
                    }
                }
            }
        }
        Self {
            accounts,
            tombstones,
            records,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum Record {
    Live(Box<Document>),
    Deleted { version: u64, at: u64 },
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct Document {
    desired: Section,
    reported: Section,
    version: u64,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct Section {
    state: Object,
    metadata: Object,
}

pub(super) fn action(method: &str, path: &[String]) -> Option<&'static str> {
    match path {
        [root, _, shadow] if root == "things" && shadow == "shadow" => match method {
            "GET" => Some(GET),
            "POST" => Some(UPDATE),
            "DELETE" => Some(DELETE),
            _ => None,
        },
        [api, root, shadow, list, _]
            if method == "GET"
                && api == "api"
                && root == "things"
                && shadow == "shadow"
                && list == LIST =>
        {
            Some(LIST)
        }
        _ => None,
    }
}

type MqttRoute = (&'static str, Vec<String>, BTreeMap<String, String>);

pub(super) fn mqtt(topic: &str) -> Option<MqttRoute> {
    let mut levels = topic.split('/');
    if levels.next()? != "$aws" || levels.next()? != "things" {
        return None;
    }
    let thing = levels.next()?;
    if levels.next()? != "shadow" {
        return None;
    }
    let (name, verb) = match levels.next()? {
        "name" => (Some(levels.next()?), levels.next()?),
        verb => (None, verb),
    };
    if levels.next().is_some()
        || !valid_name(thing, false)
        || name.is_some_and(|name| !valid_name(name, true))
    {
        return None;
    }
    let action = match verb {
        "get" => GET,
        "update" => UPDATE,
        "delete" => DELETE,
        _ => return None,
    };
    let query = name
        .map(|name| BTreeMap::from([("name".to_owned(), name.to_owned())]))
        .unwrap_or_default();
    Some((
        action,
        vec!["things".into(), thing.into(), "shadow".into()],
        query,
    ))
}

#[derive(Clone, Copy)]
struct Target<'a> {
    thing: &'a str,
    name: Option<&'a str>,
}

impl<'a> Target<'a> {
    fn key(self) -> &'a str {
        self.name.unwrap_or("")
    }

    fn tombstone(self, r: &Request, at: u64) -> Tombstone {
        (
            at,
            r.account.clone(),
            r.region.clone(),
            self.thing.to_owned(),
            self.key().to_owned(),
        )
    }

    fn topic(self, suffix: &str) -> String {
        let thing = self.thing;
        match self.name {
            Some(name) => format!("$aws/things/{thing}/shadow/name/{name}/{suffix}"),
            None => format!("$aws/things/{thing}/shadow/{suffix}"),
        }
    }

    fn emit(self, events: &mut Vec<Event>, suffix: &str, payload: Vec<u8>) {
        events.push(Event {
            topic: self.topic(suffix),
            payload,
            qos: 1,
            retain: false,
        });
    }

    fn missing(self) -> Failure {
        Failure {
            status: 404,
            kind: "ResourceNotFoundException",
            message: self.name.map_or_else(
                || Cow::Borrowed("Thing not found"),
                |name| Cow::Owned(format!("No shadow exists with name: '{name}'")),
            ),
        }
    }
}

fn valid_name(value: &str, shadow: bool) -> bool {
    let max = if shadow { 64 } else { 128 };
    !value.is_empty()
        && value.len() <= max
        && value.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-') || shadow && b == b'$'
        })
}

struct Failure {
    status: u16,
    kind: &'static str,
    message: Cow<'static, str>,
}

impl Failure {
    fn new(status: u16, kind: &'static str, message: &'static str) -> Self {
        Self {
            status,
            kind,
            message: Cow::Borrowed(message),
        }
    }

    fn invalid(message: &'static str) -> Self {
        Self::new(400, "InvalidRequestException", message)
    }

    fn too_large() -> Self {
        Self::new(
            413,
            "RequestEntityTooLargeException",
            "The payload exceeds the maximum size allowed",
        )
    }

    fn version(expected: Option<u64>, current: u64) -> Result<(), Self> {
        if expected.is_some_and(|expected| expected != current) {
            return Err(Self::new(409, "ConflictException", "Version conflict"));
        }
        Ok(())
    }

    fn response(self, client_token: Option<&str>) -> Response {
        #[derive(Serialize)]
        struct Rejection<'a> {
            code: u16,
            message: &'a str,
            #[serde(rename = "clientToken", skip_serializing_if = "Option::is_none")]
            client_token: Option<&'a str>,
        }

        let body = serialize(&Rejection {
            code: self.status,
            message: &self.message,
            client_token,
        });
        let mut response = reply(self.status, body);
        response
            .headers
            .insert("x-amzn-errortype".into(), self.kind.into());
        response
    }
}

fn parse(r: &Request) -> Result<Object, Failure> {
    if r.body.len() > PAYLOAD_LIMIT {
        return Err(Failure::too_large());
    }
    if (r.body.is_empty() && r.action != UPDATE) || (r.action == GET && !r.mqtt) {
        return Ok(Object::new());
    }
    let text = std::str::from_utf8(&r.body).map_err(|_| {
        Failure::new(
            415,
            "UnsupportedDocumentEncodingException",
            "Unsupported document encoding; supported encoding is UTF-8",
        )
    })?;
    serde_json::from_str(text).map_err(|err| {
        if err.to_string().starts_with("recursion limit exceeded") {
            Failure::invalid("JSON contains too many levels of nesting; maximum is 6")
        } else {
            Failure::invalid("Invalid JSON")
        }
    })
}

fn client_token(payload: &Object) -> Result<Option<&str>, Failure> {
    match payload.get("clientToken") {
        None => Ok(None),
        Some(token) => token
            .as_str()
            .filter(|s| s.len() <= 64)
            .map(Some)
            .ok_or_else(|| Failure::invalid("Invalid clientToken")),
    }
}

fn version(payload: &Object) -> Result<Option<u64>, Failure> {
    match payload.get("version") {
        None => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| Failure::invalid("Invalid version")),
    }
}

fn validate_state(state: &Value) -> Result<(), Failure> {
    if state.is_null() {
        return Ok(());
    }
    let state = state
        .as_object()
        .ok_or_else(|| Failure::invalid("State node must be an object"))?;
    for (name, value) in state {
        let error = match name.as_str() {
            "desired" => "Desired node must be an object",
            "reported" => "Reported node must be an object",
            _ => return Err(Failure::invalid("State contains an invalid node")),
        };
        if !value.is_null() && !value.is_object() {
            return Err(Failure::invalid(error));
        }
        validate_value(value, 1, false)?;
    }
    Ok(())
}

fn validate_value(value: &Value, depth: usize, in_array: bool) -> Result<(), Failure> {
    if (value.is_array() || value.is_object()) && depth > MAX_DEPTH {
        return Err(Failure::invalid(
            "JSON contains too many levels of nesting; maximum is 6",
        ));
    }
    match value {
        Value::Array(values) => {
            for child in values {
                validate_value(child, depth + 1, true)?;
            }
        }
        Value::Object(values) => {
            for child in values.values() {
                validate_value(child, depth + 1, in_array)?;
            }
        }
        Value::Null if in_array => {
            return Err(Failure::invalid("Arrays cannot contain null values"));
        }
        _ => {}
    }
    Ok(())
}

// Count compact JSON for the two sections without allocating a second serialized document.
struct StateBudget(usize);

impl Write for StateBudget {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 = self
            .0
            .checked_sub(bytes.len())
            .ok_or_else(|| io::Error::from(io::ErrorKind::FileTooLarge))?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn check_size<'a>(sections: impl IntoIterator<Item = &'a Object>) -> Result<(), Failure> {
    let mut budget = StateBudget(SHADOW_LIMIT);
    for section in sections {
        if !section.is_empty() {
            serde_json::to_writer(&mut budget, section).map_err(|_| Failure::too_large())?;
        }
    }
    Ok(())
}

fn stamp(value: &Value, now: u64) -> Value {
    match value {
        Value::Object(values) => Value::Object(
            values
                .iter()
                .map(|(key, value)| (key.clone(), stamp(value, now)))
                .collect(),
        ),
        Value::Array(values) => {
            Value::Array(values.iter().map(|value| stamp(value, now)).collect())
        }
        _ => json!({"timestamp": now}),
    }
}

fn merge(state: &mut Object, meta: &mut Object, patch: &Object, now: u64) -> Object {
    let mut changed = Object::new();
    for (key, value) in patch {
        if value.is_null() {
            state.remove(key);
            meta.remove(key);
            continue;
        }
        let patch_meta = if let Value::Object(patch) = value {
            let state = state
                .entry(key)
                .or_insert_with(|| Value::Object(Object::new()));
            let meta = meta
                .entry(key)
                .or_insert_with(|| Value::Object(Object::new()));
            if !state.is_object() {
                *state = Value::Object(Object::new());
                *meta = Value::Object(Object::new());
            }
            Value::Object(merge(
                state.as_object_mut().expect("object state"),
                meta.as_object_mut().expect("object metadata"),
                patch,
                now,
            ))
        } else {
            let patch_meta = stamp(value, now);
            state.insert(key.clone(), value.clone());
            meta.insert(key.clone(), patch_meta.clone());
            patch_meta
        };
        changed.insert(key.clone(), patch_meta);
    }
    changed
}

impl Document {
    fn patch(&mut self, patch: &Value, now: u64) -> Object {
        let mut metadata = Object::new();
        for (name, section) in [
            ("desired", &mut self.desired),
            ("reported", &mut self.reported),
        ] {
            match patch.get(name) {
                _ if patch.is_null() => *section = Section::default(),
                Some(Value::Null) => *section = Section::default(),
                Some(Value::Object(patch)) => {
                    let changed = merge(&mut section.state, &mut section.metadata, patch, now);
                    metadata.insert(name.to_owned(), Value::Object(changed));
                }
                _ => {}
            }
        }
        metadata
    }

    fn delta(&self) -> (Object, Object) {
        difference(
            &self.desired.state,
            Some(&self.reported.state),
            &self.desired.metadata,
        )
    }

    fn snapshot<'a>(&'a self, delta: Option<&'a (Object, Object)>) -> Snapshot<'a> {
        Snapshot {
            state: Parts::new(
                &self.desired.state,
                &self.reported.state,
                delta.map(|d| &d.0),
            ),
            metadata: Parts::new(
                &self.desired.metadata,
                &self.reported.metadata,
                delta.map(|d| &d.1),
            ),
            version: self.version,
        }
    }
}

fn difference(
    desired: &Object,
    reported: Option<&Object>,
    desired_meta: &Object,
) -> (Object, Object) {
    let mut delta = Object::new();
    let mut delta_meta = Object::new();
    for (key, want) in desired {
        let actual = reported.and_then(|reported| reported.get(key));
        if let (Value::Object(want), Some(Value::Object(actual)), Some(Value::Object(meta))) =
            (want, actual, desired_meta.get(key))
        {
            let (sub, sub_meta) = difference(want, Some(actual), meta);
            if !sub.is_empty() {
                delta.insert(key.clone(), Value::Object(sub));
                delta_meta.insert(key.clone(), Value::Object(sub_meta));
            }
        } else if actual != Some(want) {
            delta.insert(key.clone(), want.clone());
            if let Some(meta) = desired_meta.get(key) {
                delta_meta.insert(key.clone(), meta.clone());
            }
        }
    }
    (delta, delta_meta)
}

#[derive(Serialize)]
struct Parts<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    desired: Option<&'a Object>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reported: Option<&'a Object>,
    #[serde(skip_serializing_if = "Option::is_none")]
    delta: Option<&'a Object>,
}

impl<'a> Parts<'a> {
    fn new(desired: &'a Object, reported: &'a Object, delta: Option<&'a Object>) -> Self {
        Self {
            desired: (!desired.is_empty()).then_some(desired),
            reported: (!reported.is_empty()).then_some(reported),
            delta: delta.filter(|delta| !delta.is_empty()),
        }
    }
}

#[derive(Serialize)]
struct Snapshot<'a> {
    state: Parts<'a>,
    metadata: Parts<'a>,
    version: u64,
}

#[derive(Serialize)]
struct Envelope<'a, T> {
    #[serde(flatten)]
    data: T,
    timestamp: u64,
    #[serde(rename = "clientToken", skip_serializing_if = "Option::is_none")]
    client_token: Option<&'a str>,
}

#[derive(Serialize)]
struct Documents<'a> {
    previous: Option<Snapshot<'a>>,
    current: Snapshot<'a>,
}

#[derive(Serialize)]
struct UpdateReply<S, M> {
    state: S,
    metadata: M,
    version: u64,
}

#[derive(Serialize)]
struct Deleted {
    version: u64,
}

fn serialize(value: &impl Serialize) -> Vec<u8> {
    serde_json::to_vec(value).expect("shadow wire types serialize as JSON")
}

fn reply(status: u16, payload: Vec<u8>) -> Response {
    let mut response = Response::empty(status);
    response
        .headers
        .insert("content-type".into(), "application/json".into());
    response.body = payload;
    response
}

impl Store {
    pub(super) fn apply(&mut self, r: &Request, events: &mut Vec<Event>) -> Response {
        if r.action == LIST {
            let thing = r.path[4].as_str();
            return self.list(r, thing).unwrap_or_else(|err| err.response(None));
        }
        let target = Target {
            thing: &r.path[1],
            name: r.query.get("name").map(String::as_str),
        };
        let (accepted, rejected) = match r.action.as_str() {
            GET => ("get/accepted", "get/rejected"),
            UPDATE => ("update/accepted", "update/rejected"),
            DELETE => ("delete/accepted", "delete/rejected"),
            _ => unreachable!("only shadow actions reach the shadow store"),
        };
        let reject = |failure: Failure, token: Option<&str>, events: &mut Vec<Event>| {
            let response = failure.response(token);
            if r.mqtt {
                target.emit(events, rejected, response.body.clone());
            }
            response
        };
        let payload = match parse(r) {
            Ok(payload) => payload,
            Err(err) => return reject(err, None, events),
        };
        let token = match client_token(&payload) {
            Ok(token) => token,
            Err(err) => return reject(err, None, events),
        };
        let result = (|| {
            if !valid_name(target.thing, false) {
                return Err(Failure::invalid("Invalid thingName"));
            }
            if target.name.is_some_and(|name| !valid_name(name, true)) {
                return Err(Failure::invalid("Invalid shadowName"));
            }
            match r.action.as_str() {
                GET => self.get(r, target, token),
                UPDATE => self.update(r, target, &payload, token, events),
                DELETE => self.delete(r, target, version(&payload)?, token),
                _ => unreachable!(),
            }
        })();
        match result {
            Ok(body) => {
                if r.action != GET {
                    self.expire_tombstones(r.now);
                }
                if r.mqtt && r.action != UPDATE {
                    target.emit(events, accepted, body.clone());
                }
                reply(200, body)
            }
            Err(err) => reject(err, token, events),
        }
    }

    fn expire_tombstones(&mut self, now: u64) {
        for _ in 0..MAX_EXPIRATIONS_PER_WRITE {
            let Some((at, ..)) = self.tombstones.first() else {
                break;
            };
            if now.saturating_sub(*at) < VERSION_LIFETIME {
                break;
            }
            let (_, account, region, thing, name) = self.tombstones.pop_first().unwrap();
            let regions = self.accounts.get_mut(&account).expect("indexed account");
            let things = regions.get_mut(&region).expect("indexed region");
            let shadows = things.get_mut(&thing).expect("indexed thing");
            shadows.remove(&name);
            self.records -= 1;
            if shadows.is_empty() {
                things.remove(&thing);
                if things.is_empty() {
                    regions.remove(&region);
                    if regions.is_empty() {
                        self.accounts.remove(&account);
                    }
                }
            }
        }
    }

    fn shadows(&self, r: &Request, thing: &str) -> Option<&BTreeMap<String, Record>> {
        self.accounts.get(&r.account)?.get(&r.region)?.get(thing)
    }

    fn live(&self, r: &Request, target: Target<'_>) -> Result<&Document, Failure> {
        match self
            .shadows(r, target.thing)
            .and_then(|shadows| shadows.get(target.key()))
        {
            Some(Record::Live(doc)) => Ok(doc),
            _ => Err(target.missing()),
        }
    }

    fn get(
        &self,
        r: &Request,
        target: Target<'_>,
        token: Option<&str>,
    ) -> Result<Vec<u8>, Failure> {
        let doc = self.live(r, target)?;
        let delta = doc.delta();
        Ok(serialize(&Envelope {
            data: doc.snapshot(Some(&delta)),
            timestamp: r.now,
            client_token: token,
        }))
    }

    fn update(
        &mut self,
        r: &Request,
        target: Target<'_>,
        payload: &Object,
        token: Option<&str>,
        events: &mut Vec<Event>,
    ) -> Result<Vec<u8>, Failure> {
        let patch = payload
            .get("state")
            .ok_or_else(|| Failure::invalid("Missing required node: state"))?;
        validate_state(patch)?;
        let record = self
            .shadows(r, target.thing)
            .and_then(|shadows| shadows.get(target.key()));
        let (previous, current_version) = match record {
            Some(Record::Live(doc)) => (Some(doc), doc.version),
            Some(Record::Deleted { version, at })
                if r.now.saturating_sub(*at) < VERSION_LIFETIME =>
            {
                (None, *version)
            }
            _ => (None, 0),
        };
        Failure::version(version(payload)?, current_version)?;
        // A successful write also reclaims expired tombstones. At capacity a
        // new record may take one of those slots, but must not evict a live
        // shadow or a tombstone whose version can still be reused.
        if record.is_none()
            && self.records >= MAX_SHADOW_RECORDS
            && !self
                .tombstones
                .first()
                .is_some_and(|(at, ..)| r.now.saturating_sub(*at) >= VERSION_LIFETIME)
        {
            return Err(Failure::new(
                429,
                "ThrottlingException",
                "Local shadow storage limit reached",
            ));
        }
        // Bound the patch before expanding its per-leaf metadata, then bound the merged state.
        check_size(
            ["desired", "reported"]
                .into_iter()
                .filter_map(|key| patch.get(key)?.as_object()),
        )?;
        let mut current = previous.cloned().unwrap_or_default();
        current.version = current_version.checked_add(1).ok_or_else(|| {
            Failure::new(500, "InternalFailureException", "Internal service failure")
        })?;
        let metadata = current.patch(patch, r.now);
        check_size([&current.desired.state, &current.reported.state])?;

        let body = serialize(&Envelope {
            data: UpdateReply {
                state: patch,
                metadata,
                version: current.version,
            },
            timestamp: r.now,
            client_token: token,
        });
        if r.mqtt {
            target.emit(events, "update/accepted", body.clone());
        }
        let (delta, metadata) = current.delta();
        if !delta.is_empty() {
            target.emit(
                events,
                "update/delta",
                serialize(&Envelope {
                    data: UpdateReply {
                        state: delta,
                        metadata,
                        version: current.version,
                    },
                    timestamp: r.now,
                    client_token: token,
                }),
            );
        }
        target.emit(
            events,
            "update/documents",
            serialize(&Envelope {
                data: Documents {
                    previous: previous.map(|doc| doc.snapshot(None)),
                    current: current.snapshot(None),
                },
                timestamp: r.now,
                client_token: token,
            }),
        );
        match record {
            Some(Record::Deleted { at, .. }) => {
                let tombstone = target.tombstone(r, *at);
                self.tombstones.remove(&tombstone);
            }
            None => self.records += 1,
            Some(Record::Live(_)) => {}
        }
        self.accounts
            .entry(r.account.clone())
            .or_default()
            .entry(r.region.clone())
            .or_default()
            .entry(target.thing.to_owned())
            .or_default()
            .insert(target.key().to_owned(), Record::Live(current));
        Ok(body)
    }

    fn delete(
        &mut self,
        r: &Request,
        target: Target<'_>,
        expected: Option<u64>,
        token: Option<&str>,
    ) -> Result<Vec<u8>, Failure> {
        let record = self
            .accounts
            .get_mut(&r.account)
            .and_then(|regions| regions.get_mut(&r.region))
            .and_then(|things| things.get_mut(target.thing))
            .and_then(|shadows| shadows.get_mut(target.key()))
            .ok_or_else(|| target.missing())?;
        let Record::Live(doc) = record else {
            return Err(target.missing());
        };
        let version = doc.version;
        Failure::version(expected, version)?;
        *record = Record::Deleted { version, at: r.now };
        self.tombstones.insert(target.tombstone(r, r.now));
        Ok(serialize(&Envelope {
            data: Deleted { version },
            timestamp: r.now,
            client_token: token,
        }))
    }

    fn list(&self, r: &Request, thing: &str) -> Result<Response, Failure> {
        if !valid_name(thing, false) {
            return Err(Failure::invalid("Invalid thingName"));
        }
        let size = r.query.get("pageSize").map_or(Ok(MAX_PAGE), |value| {
            value
                .parse::<usize>()
                .ok()
                .filter(|size| (1..=MAX_PAGE).contains(size))
                .ok_or_else(|| Failure::invalid("pageSize must be between 1 and 100"))
        })?;
        let after = r
            .query
            .get("nextToken")
            .map(|token| decode_cursor(r, thing, token))
            .transpose()?;
        let mut names = self
            .shadows(r, thing)
            .into_iter()
            .flat_map(|shadows| {
                shadows.range::<str, _>((Excluded(after.as_deref().unwrap_or("")), Unbounded))
            })
            .filter_map(|(name, record)| {
                matches!(record, Record::Live(_)).then_some(name.as_str())
            });
        let results: Vec<_> = names.by_ref().take(size).collect();
        let mut response = json!({"results": results, "timestamp": r.now});
        if let (Some(last), Some(_)) = (results.last(), names.next()) {
            response["nextToken"] =
                json!(URL_SAFE_NO_PAD.encode(serialize(&(&r.account, &r.region, thing, last))));
        }
        Ok(Response::json(200, response))
    }
}

fn decode_cursor(r: &Request, thing: &str, token: &str) -> Result<String, Failure> {
    let invalid = || Failure::invalid("Invalid nextToken");
    if token.len() > 1024 {
        return Err(invalid());
    }
    let bytes = URL_SAFE_NO_PAD.decode(token).map_err(|_| invalid())?;
    let (account, region, token_thing, name): (String, String, String, String) =
        serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    if account == r.account && region == r.region && token_thing == thing && valid_name(&name, true)
    {
        Ok(name)
    } else {
        Err(invalid())
    }
}

#[cfg(test)]
mod tests;
