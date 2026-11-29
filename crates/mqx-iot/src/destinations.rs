//! Committed ownership and activation state for HTTPS rule destinations.
//! Plaintext challenge tokens and operator TLS settings live outside this store.

use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Bound,
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use http::Uri;
use ring::digest;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::rules::action::https_uri;
use crate::{Dispatch, Request, Response};

const CREATE: &str = "CreateTopicRuleDestination";
const GET: &str = "GetTopicRuleDestination";
const LIST: &str = "ListTopicRuleDestinations";
const UPDATE: &str = "UpdateTopicRuleDestination";
const DELETE: &str = "DeleteTopicRuleDestination";
const CONFIRM: &str = "ConfirmTopicRuleDestination";
const MAX_DESTINATIONS: usize = 256;
const MAX_URL_BYTES: usize = 2000;
const CHALLENGE_TTL_SECONDS: u64 = 300;
const PROOF: &str = "__mqxDestinationProof";
const BINDING: &str = "__mqxDestinationBinding";
const DELIVERED: &str = "__mqxDestinationDelivered";

pub fn handles(operation: &str) -> bool {
    matches!(operation, CREATE | GET | LIST | UPDATE | DELETE | CONFIRM)
}

pub(super) fn action(method: &str, path: &[String]) -> Option<&'static str> {
    let (first, rest) = path.split_first()?;
    match (method, first.as_str(), rest) {
        ("POST", "destinations", []) => Some(CREATE),
        ("GET", "destinations", []) => Some(LIST),
        ("PATCH", "destinations", []) => Some(UPDATE),
        ("GET", "destinations", [_]) => Some(GET),
        ("DELETE", "destinations", [_]) => Some(DELETE),
        ("GET", "confirmdestination", [_]) => Some(CONFIRM),
        _ => None,
    }
}

pub(super) fn resource(
    operation: &str,
    path: &[String],
    region: &str,
    account: &str,
) -> Option<String> {
    let arn = match operation {
        GET | DELETE | UPDATE => path.get(1),
        CONFIRM => path.get(2),
        _ => None,
    }?;
    valid_arn(arn, region, account).then(|| arn.clone())
}

pub fn valid_arn(arn: &str, region: &str, account: &str) -> bool {
    let Some((scope, id)) = arn.rsplit_once('/') else {
        return false;
    };
    scope
        .strip_prefix("arn:aws:iot:")
        .and_then(|scope| scope.split_once(':'))
        .and_then(|(r, rest)| rest.split_once(':').map(|(a, kind)| (r, a, kind)))
        == Some((region, account, "ruledestination/http"))
        && valid_id(id)
}

fn valid_id(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')
            }
        })
}

fn created_arn(r: &Request) -> String {
    let mut id = r.nonce;
    id[6] = (id[6] & 0x0f) | 0x40;
    id[8] = (id[8] & 0x3f) | 0x80;
    format!(
        "arn:aws:iot:{}:{}:ruledestination/http/{}",
        r.region,
        r.account,
        Uuid::from_bytes(id)
    )
}

/// A canonical, exact HTTPS confirmation URL has no credentials, query, or fragment.
/// Paths use the same unreserved alphabet as HTTP rule targets, so aliases cannot
/// bypass the managed destination check in the rule delivery path.
pub fn confirmation_uri(text: &str) -> Option<Uri> {
    if text.len() > MAX_URL_BYTES || text.contains(['?', '#', '@', '%', '\\']) {
        return None;
    }
    https_uri(text)
}

/// Parse an HTTPS rule action URL with the same restrictions as scope checks.
pub fn data_uri(text: &str) -> Option<Uri> {
    https_uri(text)
}

/// Check a data URL against the confirmed base, comparing origin and path segments
/// rather than a raw string prefix. The action's query is not part of its scope.
pub fn within_scope(url: &str, base: &Uri) -> bool {
    let Some(url) = data_uri(url) else {
        return false;
    };
    let base_path = base.path().trim_end_matches('/');
    url.host() == base.host()
        && url.port_u16().unwrap_or(443) == base.port_u16().unwrap_or(443)
        && url
            .path()
            .strip_prefix(base_path)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

pub fn http_fields(dispatch: &Dispatch) -> Option<(&str, Option<&str>)> {
    let http = dispatch.action.get("http")?;
    Some((
        http.get("url")?.as_str()?,
        http.get("confirmationUrl").and_then(Value::as_str),
    ))
}

pub fn token_digest(token: &str) -> Option<[u8; 32]> {
    // Our challenges are exactly 32 random bytes encoded as base64url without padding.
    let mut decoded = [0; 33];
    if token.len() != 43 || URL_SAFE_NO_PAD.decode_slice(token, &mut decoded).ok()? != 32 {
        return None;
    }
    Some(
        digest::digest(&digest::SHA256, token.as_bytes())
            .as_ref()
            .try_into()
            .expect("SHA-256"),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct CreateBody {
    destination_configuration: Configuration,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Configuration {
    http_url_configuration: HttpConfiguration,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct HttpConfiguration {
    confirmation_url: String,
}

pub fn create_url(body: &[u8]) -> Result<String, Response> {
    let input: CreateBody = serde_json::from_slice(body)
        .map_err(|_| invalid("Exactly one HTTP URL destination configuration is supported"))?;
    let url = input
        .destination_configuration
        .http_url_configuration
        .confirmation_url;
    confirmation_uri(&url).ok_or_else(|| invalid("Expected an exact HTTPS confirmation URL"))?;
    Ok(url)
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Update {
    Enabled,
    Disabled,
    InProgress,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateBody {
    arn: String,
    status: Update,
}

pub fn update(body: &[u8], region: &str, account: &str) -> Result<(String, Update), Response> {
    let input: UpdateBody = serde_json::from_slice(body)
        .map_err(|_| invalid("Expected a destination ARN and ENABLED, DISABLED, or IN_PROGRESS"))?;
    if !valid_arn(&input.arn, region, account) {
        return Err(invalid("Expected a local HTTP rule destination ARN"));
    }
    Ok((input.arn, input.status))
}

/// Trusted HTTP adapter metadata. These fields are never accepted from a wire query.
pub fn stage(request: &mut Request, binding: [u8; 32], digest: Option<[u8; 32]>) {
    request.query.insert(BINDING.into(), hex::encode(binding));
    if let Some(digest) = digest {
        request.query.insert(PROOF.into(), hex::encode(digest));
    }
}

pub fn mark_delivered(request: &mut Request) {
    request.query.insert(DELIVERED.into(), "true".into());
}

pub fn sanitize_confirmation(path: &mut Vec<String>) -> Result<[u8; 32], Response> {
    let [_, token] = path.as_mut_slice() else {
        return Err(invalid("Invalid confirmation token"));
    };
    let proof = token_digest(token).ok_or_else(|| invalid("Invalid confirmation token"))?;
    *token = hex::encode(proof);
    Ok(proof)
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
struct Challenge {
    digest: [u8; 32],
    expires_at: u64,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
enum Status {
    Pending(Challenge),
    InProgress(Challenge),
    Disabled,
    Enabled([u8; 16]),
}

impl Status {
    fn challenge(&self) -> Option<Challenge> {
        match self {
            Self::Pending(challenge) | Self::InProgress(challenge) => Some(*challenge),
            _ => None,
        }
    }

    fn wire(&self, now: u64) -> (&'static str, Option<&'static str>) {
        match self {
            Self::Pending(challenge) | Self::InProgress(challenge)
                if now >= challenge.expires_at =>
            {
                (
                    "ERROR",
                    Some("The destination confirmation challenge expired"),
                )
            }
            Self::Pending(_) => (
                "IN_PROGRESS",
                Some("Waiting for confirmation request delivery"),
            ),
            Self::InProgress(_) => ("IN_PROGRESS", None),
            Self::Disabled => ("DISABLED", None),
            Self::Enabled(_) => ("ENABLED", None),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Destination {
    url: String,
    binding: [u8; 32],
    status: Status,
    created_at: u64,
    updated_at: u64,
}

impl Destination {
    fn response(&self, arn: &str, now: u64, list: bool) -> Value {
        let (status, reason) = self.status.wire(now);
        let mut value = json!({
            "arn": arn,
            "status": status,
            "createdAt": self.created_at,
            "lastUpdatedAt": self.updated_at,
        });
        if let Some(reason) = reason {
            value["statusReason"] = json!(reason);
        }
        value[if list {
            "httpUrlSummary"
        } else {
            "httpUrlProperties"
        }] = json!({"confirmationUrl": self.url});
        value
    }
}

/// Data needed by the serving listener before writing an ownership challenge.
#[derive(Clone)]
pub struct Snapshot {
    pub url: String,
    pub binding: [u8; 32],
    pub challenge: Option<[u8; 32]>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(try_from = "SnapshotStore")]
pub(super) struct Store {
    records: BTreeMap<String, Destination>,
    #[serde(skip)]
    scopes: BTreeMap<String, BTreeMap<u16, Paths>>,
    #[serde(skip)]
    challenges: BTreeMap<[u8; 32], BTreeSet<String>>,
}

type Paths = BTreeMap<String, String>;

#[derive(Deserialize)]
struct SnapshotStore {
    records: BTreeMap<String, Destination>,
}

impl TryFrom<SnapshotStore> for Store {
    type Error = &'static str;

    fn try_from(SnapshotStore { records }: SnapshotStore) -> Result<Self, Self::Error> {
        let mut store = Self::default();
        for (arn, record) in &records {
            let base = confirmation_uri(&record.url).ok_or("invalid stored confirmation URL")?;
            if store.overlaps(&base) {
                return Err("overlapping stored confirmation URLs");
            }
            store.index_scope(arn, &base);
            if let Some(challenge) = record.status.challenge() {
                store
                    .challenges
                    .entry(challenge.digest)
                    .or_default()
                    .insert(arn.clone());
            }
        }
        store.records = records;
        Ok(store)
    }
}

fn scope_key<'a>(path: &'a str, buffer: &'a mut [u8]) -> Option<&'a str> {
    if path.ends_with('/') {
        return Some(path);
    }
    let bytes = buffer.get_mut(..=path.len())?;
    bytes[..path.len()].copy_from_slice(path.as_bytes());
    bytes[path.len()] = b'/';
    std::str::from_utf8(bytes).ok()
}

fn covering_path<'a>(paths: &'a Paths, path: &str) -> Option<&'a str> {
    // A trailing slash makes every possible match a lexical prefix at a
    // segment boundary. No other stored key can sort between that prefix
    // and the query, because managed scopes cannot overlap.
    let (prefix, arn) = paths
        .range::<str, _>((Bound::Unbounded, Bound::Included(path)))
        .next_back()?;
    path.starts_with(prefix.as_str()).then_some(arn.as_str())
}

impl Store {
    pub(super) fn snapshot(&self, arn: &str) -> Option<Snapshot> {
        let item = self.records.get(arn)?;
        Some(Snapshot {
            url: item.url.clone(),
            binding: item.binding,
            challenge: item.status.challenge().map(|c| c.digest),
        })
    }

    pub(super) fn by_challenge(&self, digest: [u8; 32]) -> Option<String> {
        self.challenges.get(&digest)?.first().cloned()
    }

    pub(super) fn stamp(&self, dispatch: &mut Dispatch) -> bool {
        let Some((url, confirmation)) = http_fields(dispatch) else {
            return true;
        };
        let covered = self.covering(url);
        if let Some(base) = confirmation {
            let Some(record) = covered.filter(|record| record.url == base) else {
                return false;
            };
            let Status::Enabled(generation) = record.status else {
                return false;
            };
            dispatch.destination_generation = Some(generation);
            true
        } else {
            covered.is_none()
        }
    }

    pub(super) fn dispatch_allowed(&self, dispatch: &Dispatch, binding: Option<[u8; 32]>) -> bool {
        let Some((url, confirmation)) = http_fields(dispatch) else {
            return dispatch.destination_generation.is_none() && binding.is_none();
        };
        match (confirmation, dispatch.destination_generation, binding) {
            (None, None, None) => self.covering(url).is_none(),
            (Some(base), Some(generation), Some(binding)) => {
                self.covering(url).is_some_and(|record| {
                    record.url == base
                        && record.binding == binding
                        && matches!(record.status, Status::Enabled(active) if active == generation)
                })
            }
            _ => false,
        }
    }

    fn paths(&self, uri: &Uri) -> Option<&Paths> {
        self.scopes
            .get(uri.host()?)?
            .get(&uri.port_u16().unwrap_or(443))
    }

    fn covering(&self, url: &str) -> Option<&Destination> {
        if self.scopes.is_empty() {
            return None;
        }
        let url = data_uri(url)?;
        let paths = self.paths(&url)?;
        let mut buffer = [0; MAX_URL_BYTES + 1];
        let arn = covering_path(paths, scope_key(url.path(), &mut buffer)?)?;
        self.records.get(arn)
    }

    fn overlaps(&self, base: &Uri) -> bool {
        let Some(paths) = self.paths(base) else {
            return false;
        };
        let mut buffer = [0; MAX_URL_BYTES + 1];
        let path = scope_key(base.path(), &mut buffer).expect("validated path length");
        if covering_path(paths, path).is_some() {
            return true;
        }
        paths
            .range::<str, _>((Bound::Included(path), Bound::Unbounded))
            .next()
            .is_some_and(|(child, _)| child.starts_with(path))
    }

    fn index_scope(&mut self, arn: &str, base: &Uri) {
        let mut buffer = [0; MAX_URL_BYTES + 1];
        let key = scope_key(base.path(), &mut buffer).expect("validated path length");
        self.scopes
            .entry(base.host().expect("validated host").to_owned())
            .or_default()
            .entry(base.port_u16().unwrap_or(443))
            .or_default()
            .insert(key.to_owned(), arn.to_owned());
    }

    fn remove(&mut self, arn: &str) {
        let Some(record) = self.records.remove(arn) else {
            return;
        };
        let base = confirmation_uri(&record.url).expect("stored confirmation URL");
        let host = base.host().expect("validated host");
        let port = base.port_u16().unwrap_or(443);
        let ports = self.scopes.get_mut(host).expect("indexed origin");
        let paths = ports.get_mut(&port).expect("indexed port");
        let mut buffer = [0; MAX_URL_BYTES + 1];
        let key = scope_key(base.path(), &mut buffer).expect("validated path length");
        paths.remove(key);
        if paths.is_empty() {
            ports.remove(&port);
            if ports.is_empty() {
                self.scopes.remove(host);
            }
        }
        if let Some(challenge) = record.status.challenge() {
            Self::unindex_challenge(&mut self.challenges, challenge.digest, arn);
        }
    }

    fn unindex_challenge(
        challenges: &mut BTreeMap<[u8; 32], BTreeSet<String>>,
        digest: [u8; 32],
        arn: &str,
    ) {
        let arns = challenges.get_mut(&digest).expect("indexed challenge");
        arns.remove(arn);
        if arns.is_empty() {
            challenges.remove(&digest);
        }
    }

    pub(super) fn apply(&mut self, r: &Request) -> Response {
        match r.action.as_str() {
            CREATE => self.create(r),
            LIST => self.list(r),
            GET | DELETE => {
                let [_, arn] = r.path.as_slice() else {
                    return invalid("Expected a local HTTP rule destination ARN");
                };
                if !valid_arn(arn, &r.region, &r.account)
                    || !r.body.is_empty()
                    || !r.query.is_empty()
                {
                    return invalid("Expected only a local HTTP rule destination ARN");
                }
                if r.action == GET {
                    self.get(arn, r.now)
                } else {
                    self.remove(arn);
                    Response::empty(200)
                }
            }
            UPDATE => self.update(r),
            CONFIRM => self.confirm(r),
            _ => invalid("Unsupported rule destination operation"),
        }
    }

    fn create(&mut self, r: &Request) -> Response {
        let url = match create_url(&r.body) {
            Ok(url) => url,
            Err(error) => return error,
        };
        let Some((binding, digest)) = prepared_challenge(r) else {
            return invalid("An approved confirmation binding is required");
        };
        let arn = created_arn(r);
        if r.query.contains_key(DELIVERED) {
            self.delivered(&arn, binding, digest, r.now);
            return self.get(&arn, r.now);
        }
        let base = confirmation_uri(&url).expect("validated above");
        if self.records.contains_key(&arn) || self.overlaps(&base) {
            return Response::error(
                409,
                "ResourceAlreadyExistsException",
                "The HTTP destination overlaps an existing scope",
            );
        }
        if self.records.len() >= MAX_DESTINATIONS {
            return Response::error(
                503,
                "ServiceUnavailableException",
                "HTTP destination capacity reached",
            );
        }
        let destination = Destination {
            url,
            binding,
            status: pending(digest, r.now),
            created_at: r.now,
            updated_at: r.now,
        };
        let response = Response::json(
            200,
            json!({"topicRuleDestination": destination.response(&arn, r.now, false)}),
        );
        self.index_scope(&arn, &base);
        self.challenges
            .entry(digest)
            .or_default()
            .insert(arn.clone());
        self.records.insert(arn, destination);
        response
    }

    fn get(&self, arn: &str, now: u64) -> Response {
        self.records.get(arn).map_or_else(not_found, |destination| {
            Response::json(
                200,
                json!({"topicRuleDestination": destination.response(arn, now, false)}),
            )
        })
    }

    fn list(&self, r: &Request) -> Response {
        if !r.body.is_empty()
            || r.query
                .keys()
                .any(|key| !matches!(key.as_str(), "maxResults" | "nextToken"))
        {
            return invalid("Unexpected list destination parameters");
        }
        let size = match r.query.get("maxResults") {
            Some(raw) => match raw.parse::<usize>() {
                Ok(n @ 1..=1000) => n,
                _ => return invalid("maxResults must be between 1 and 1000"),
            },
            None => 100,
        };
        let after = if let Some(token) = r.query.get("nextToken") {
            let Some(arn) = (token.len() <= 512)
                .then(|| URL_SAFE_NO_PAD.decode(token).ok())
                .flatten()
                .and_then(|bytes| String::from_utf8(bytes).ok())
                .filter(|arn| valid_arn(arn, &r.region, &r.account))
            else {
                return invalid("Invalid nextToken");
            };
            Bound::Excluded(arn)
        } else {
            Bound::Unbounded
        };
        let mut entries = self.records.range((after, Bound::Unbounded));
        let summaries: Vec<_> = entries
            .by_ref()
            .take(size)
            .map(|(arn, dest)| dest.response(arn, r.now, true))
            .collect();
        let mut response = json!({"destinationSummaries": summaries});
        if entries.next().is_some() {
            response["nextToken"] =
                json!(URL_SAFE_NO_PAD.encode(summaries.last().unwrap()["arn"].as_str().unwrap()));
        }
        Response::json(200, response)
    }

    fn update(&mut self, r: &Request) -> Response {
        let (arn, status) = match update(&r.body, &r.region, &r.account) {
            Ok(args) => args,
            Err(error) => return error,
        };
        if r.path.get(1) != Some(&arn) {
            return invalid("Destination ARN does not match the authorized resource");
        }
        if status == Update::InProgress && r.query.contains_key(DELIVERED) {
            let Some((binding, digest)) = prepared_challenge(r) else {
                return invalid("An approved confirmation binding is required");
            };
            self.delivered(&arn, binding, digest, r.now);
            return Response::empty(200);
        }
        let Some(record) = self.records.get_mut(&arn) else {
            return not_found();
        };
        match status {
            Update::Enabled => {
                if r.query.len() != 1 || field(r, BINDING) != Some(record.binding) {
                    return invalid(
                        "The approved confirmation binding changed; send a new challenge",
                    );
                }
                match record.status {
                    Status::Enabled(_) => return Response::empty(200),
                    Status::Disabled => record.status = Status::Enabled(r.nonce),
                    _ => return conflict("Confirm ownership before enabling this destination"),
                }
            }
            Update::Disabled => {
                if !r.query.is_empty() {
                    return invalid("Unexpected update destination parameters");
                }
                match record.status {
                    Status::Disabled => return Response::empty(200),
                    Status::Enabled(_) => record.status = Status::Disabled,
                    _ => return conflict("Only an enabled destination can be disabled"),
                }
            }
            Update::InProgress => {
                let Some((binding, digest)) = prepared_challenge(r) else {
                    return invalid("An approved confirmation binding is required");
                };
                if let Some(old) = record.status.challenge() {
                    Self::unindex_challenge(&mut self.challenges, old.digest, &arn);
                }
                self.challenges
                    .entry(digest)
                    .or_default()
                    .insert(arn.clone());
                record.binding = binding;
                record.status = pending(digest, r.now);
            }
        }
        record.updated_at = r.now;
        Response::empty(200)
    }

    fn delivered(&mut self, arn: &str, binding: [u8; 32], digest: [u8; 32], now: u64) {
        if let Some(record) = self.records.get_mut(arn)
            && record.binding == binding
            && let Status::Pending(challenge) = record.status
            && challenge.digest == digest
            && now < challenge.expires_at
        {
            record.status = Status::InProgress(challenge);
            record.updated_at = now;
        }
    }

    fn confirm(&mut self, r: &Request) -> Response {
        let [_, proof, arn] = r.path.as_slice() else {
            return invalid("Invalid confirmation token");
        };
        let Some(proof) = decode_digest(proof) else {
            return invalid("Invalid confirmation token");
        };
        if !r.query.is_empty() || !r.body.is_empty() || !valid_arn(arn, &r.region, &r.account) {
            return invalid("Invalid confirmation request");
        }
        let Some(record) = self.records.get_mut(arn) else {
            return invalid("Invalid or expired confirmation token");
        };
        if !record
            .status
            .challenge()
            .is_some_and(|c| c.digest == proof && r.now < c.expires_at)
        {
            return invalid("Invalid or expired confirmation token");
        }
        // Possession proves the challenge reached the endpoint, even if its HTTP
        // response has not reached us yet (e.g. a synchronous signed callback).
        record.status = Status::Disabled;
        record.updated_at = r.now;
        Self::unindex_challenge(&mut self.challenges, proof, arn);
        Response::empty(200)
    }
}

fn field(r: &Request, name: &str) -> Option<[u8; 32]> {
    decode_digest(r.query.get(name)?)
}

fn decode_digest(text: &str) -> Option<[u8; 32]> {
    let mut out = [0; 32];
    hex::decode_to_slice(text, &mut out).ok()?;
    Some(out)
}

fn prepared_challenge(r: &Request) -> Option<([u8; 32], [u8; 32])> {
    if r.query.len() != 2
        && (r.query.len() != 3 || r.query.get(DELIVERED).is_none_or(|v| v != "true"))
    {
        return None;
    }
    Some((field(r, BINDING)?, field(r, PROOF)?))
}

fn pending(digest: [u8; 32], now: u64) -> Status {
    Status::Pending(Challenge {
        digest,
        expires_at: now.saturating_add(CHALLENGE_TTL_SECONDS),
    })
}

fn invalid(message: &str) -> Response {
    Response::error(400, "InvalidRequestException", message)
}

fn conflict(message: &str) -> Response {
    Response::error(409, "ConflictingResourceUpdateException", message)
}

fn not_found() -> Response {
    Response::error(
        404,
        "ResourceNotFoundException",
        "HTTP rule destination not found",
    )
}

#[cfg(test)]
mod tests;
