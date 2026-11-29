use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::digest::{Context, SHA256};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::events::{self, Emitter, EventType, Operation};
use crate::{Event, Request, Response};

mod billing;
pub(super) use billing::request_billing_resources;
mod groups;
mod tags;
mod things;
mod types;

#[cfg(test)]
mod tests;

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(from = "StoredRegistry")]
pub(super) struct Store {
    things: BTreeMap<String, things::Thing>,
    types: BTreeMap<String, types::ThingType>,
    groups: BTreeMap<String, groups::Group>,
    data_bytes: usize,
    billing_groups: BTreeMap<String, billing::BillingGroup>,
    #[serde(skip)]
    things_by_type: BTreeMap<String, BTreeSet<String>>,
    #[serde(skip)]
    descendants: BTreeMap<String, groups::Descendants>,
    #[serde(skip)]
    things_by_attribute: things::AttributeIndex,
}

// Snapshot payload; derived indexes are reconstructed from these records.
#[derive(Deserialize)]
struct StoredRegistry {
    things: BTreeMap<String, things::Thing>,
    types: BTreeMap<String, types::ThingType>,
    groups: BTreeMap<String, groups::Group>,
    data_bytes: usize,
    billing_groups: BTreeMap<String, billing::BillingGroup>,
}

impl From<StoredRegistry> for Store {
    fn from(stored: StoredRegistry) -> Self {
        let mut things_by_type = BTreeMap::<String, BTreeSet<String>>::new();
        let mut things_by_attribute = things::AttributeIndex::default();
        for (name, thing) in &stored.things {
            if let Some(ty) = &thing.type_name {
                things_by_type
                    .entry(ty.clone())
                    .or_default()
                    .insert(name.clone());
            }
            things_by_attribute.add_thing(name, thing);
        }
        let descendants = groups::build_descendants(&stored.groups);
        Self {
            things: stored.things,
            types: stored.types,
            groups: stored.groups,
            data_bytes: stored.data_bytes,
            billing_groups: stored.billing_groups,
            things_by_type,
            descendants,
            things_by_attribute,
        }
    }
}

pub(super) fn action(method: &str, path: &[String]) -> Option<&'static str> {
    let mut path = path.iter().map(String::as_str);
    let (first, second, third) = (path.next()?, path.next(), path.next());
    if path.next().is_some() {
        return None;
    }
    Some(match (method, first, second, third) {
        ("GET", "things", None, None) => "ListThings",
        ("POST", "things", Some(_), None) => "CreateThing",
        ("GET", "things", Some(_), None) => "DescribeThing",
        ("PATCH", "things", Some(_), None) => "UpdateThing",
        ("DELETE", "things", Some(_), None) => "DeleteThing",
        ("GET", "things", Some(_), Some("thing-groups")) => "ListThingGroupsForThing",
        ("GET", "thing-types", None, None) => "ListThingTypes",
        ("POST", "thing-types", Some(_), None) => "CreateThingType",
        ("GET", "thing-types", Some(_), None) => "DescribeThingType",
        ("PATCH", "thing-types", Some(_), None) => "UpdateThingType",
        ("DELETE", "thing-types", Some(_), None) => "DeleteThingType",
        ("POST", "thing-types", Some(_), Some("deprecate")) => "DeprecateThingType",
        ("GET", "thing-groups", None, None) => "ListThingGroups",
        ("POST", "thing-groups", Some(_), None) => "CreateThingGroup",
        ("GET", "thing-groups", Some(_), None) => "DescribeThingGroup",
        ("PATCH", "thing-groups", Some(_), None) => "UpdateThingGroup",
        ("DELETE", "thing-groups", Some(_), None) => "DeleteThingGroup",
        ("GET", "thing-groups", Some(_), Some("things")) => "ListThingsInThingGroup",
        ("PUT", "thing-groups", Some("addThingToThingGroup"), None) => "AddThingToThingGroup",
        ("PUT", "thing-groups", Some("removeThingFromThingGroup"), None) => {
            "RemoveThingFromThingGroup"
        }
        ("PUT", "thing-groups", Some("updateThingGroupsForThing"), None) => {
            "UpdateThingGroupsForThing"
        }
        ("GET", "billing-groups", None, None) => "ListBillingGroups",
        ("POST", "billing-groups", Some(_), None) => "CreateBillingGroup",
        ("GET", "billing-groups", Some(_), None) => "DescribeBillingGroup",
        ("PATCH", "billing-groups", Some(_), None) => "UpdateBillingGroup",
        ("DELETE", "billing-groups", Some(_), None) => "DeleteBillingGroup",
        ("GET", "billing-groups", Some(_), Some("things")) => "ListThingsInBillingGroup",
        ("PUT", "billing-groups", Some("addThingToBillingGroup"), None) => "AddThingToBillingGroup",
        ("PUT", "billing-groups", Some("removeThingFromBillingGroup"), None) => {
            "RemoveThingFromBillingGroup"
        }
        ("GET", "tags", None, None) => "ListTagsForResource",
        ("POST", "tags", None, None) => "TagResource",
        ("POST", "untag", None, None) => "UntagResource",
        _ => return None,
    })
}

type Result<T, E = Response> = std::result::Result<T, E>;

impl Store {
    pub(super) fn has_thing(&self, name: &str) -> bool {
        self.things.contains_key(name)
    }

    pub(super) fn thing_id(&self, name: &str) -> Option<&str> {
        self.things.get(name).map(|thing| thing.id.as_str())
    }

    pub(super) fn has_group(&self, name: &str) -> bool {
        self.groups.contains_key(name)
    }

    /// Return up to `max_results` members and one extra to detect overflow.
    pub(super) fn recursive_group_members(
        &self,
        name: &str,
        max_results: usize,
    ) -> Option<Vec<String>> {
        self.has_group(name).then(|| {
            self.group_members(name, true, Bound::Unbounded)
                .take(max_results.saturating_add(1))
                .map(str::to_owned)
                .collect()
        })
    }

    pub(super) fn apply(
        &mut self,
        r: &Request,
        config: &events::Store,
        output: &mut Vec<Event>,
    ) -> Response {
        let name = r.path.get(1).map_or("", String::as_str);
        let mut events = Emitter::new(config, r, output);
        match r.action.as_str() {
            "CreateThing" => self.create_thing(r, name, &mut events),
            "DescribeThing" => self.describe_thing(r, name),
            "UpdateThing" => self.update_thing(r, name, &mut events),
            "DeleteThing" => self.delete_thing(r, name, &mut events),
            "ListThings" => self.list_things(r),
            "CreateThingType" => self.create_type(r, name, &mut events),
            "DescribeThingType" => self.describe_type(r, name),
            "UpdateThingType" => self.update_type(r, name),
            "DeprecateThingType" => self.deprecate_type(r, name, &mut events),
            "DeleteThingType" => self.delete_type(r, name, &mut events),
            "ListThingTypes" => self.list_types(r),
            "CreateThingGroup" => self.create_group(r, name, &mut events),
            "DescribeThingGroup" => self.describe_group(r, name),
            "UpdateThingGroup" => self.update_group(r, name, &mut events),
            "DeleteThingGroup" => self.delete_group(r, name, &mut events),
            "ListThingGroups" => self.list_groups(r),
            "AddThingToThingGroup" => self.change_group_membership(r, true, &mut events),
            "RemoveThingFromThingGroup" => self.change_group_membership(r, false, &mut events),
            "ListThingGroupsForThing" => self.list_groups_for_thing(r, name),
            "ListThingsInThingGroup" => self.list_things_in_group(r, name),
            "UpdateThingGroupsForThing" => self.update_group_memberships(r, &mut events),
            "CreateBillingGroup" => self.create_billing_group(r, name),
            "DescribeBillingGroup" => self.describe_billing_group(r, name),
            "UpdateBillingGroup" => self.update_billing_group(r, name),
            "DeleteBillingGroup" => self.delete_billing_group(r, name),
            "ListBillingGroups" => self.list_billing_groups(r),
            "ListThingsInBillingGroup" => self.list_things_in_billing_group(r, name),
            "AddThingToBillingGroup" => self.change_billing_membership(r, true),
            "RemoveThingFromBillingGroup" => self.change_billing_membership(r, false),
            "ListTagsForResource" => self.list_tags(r),
            "TagResource" => self.tag(r),
            "UntagResource" => self.untag(r),
            _ => Err(invalid("Unknown registry action")),
        }
        .unwrap_or_else(std::convert::identity)
    }
}

const MAX_BODY_BYTES: usize = 512 * 1024;
const MAX_NAME_BYTES: usize = 128;
const MAX_THINGS: usize = 16_384;
const MAX_THING_TYPES: usize = 4_096;
const MAX_THING_GROUPS: usize = 4_096;
const MAX_DATA_BYTES: usize = 64 * 1024 * 1024;

fn quota_error(message: &str) -> Response {
    // Registry CRUD and membership APIs model InvalidRequestException, not LimitExceededException.
    invalid(message)
}

fn field_bytes(fields: &BTreeMap<String, String>) -> usize {
    fields
        .iter()
        .map(|(key, value)| key.len() + value.len())
        .sum()
}

fn updated_data_bytes(total: usize, before: usize, after: usize) -> Result<usize> {
    let next = total - before + after;
    if next > MAX_DATA_BYTES && next > total {
        return Err(quota_error("Registry metadata byte quota exceeded"));
    }
    Ok(next)
}

fn body<T: for<'a> Deserialize<'a>>(r: &Request) -> Result<T> {
    let bytes = if r.body.is_empty() {
        b"{}"
    } else {
        r.body.as_slice()
    };
    if bytes.len() > MAX_BODY_BYTES
        || bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{')
    {
        return Err(invalid(
            "Request body must be a JSON object within the size limit",
        ));
    }
    serde_json::from_slice(bytes).map_err(|_| invalid("Invalid request body"))
}

fn invalid(message: &str) -> Response {
    Response::error(400, "InvalidRequestException", message)
}

fn not_found(kind: &str, name: &str) -> Response {
    Response::error(
        404,
        "ResourceNotFoundException",
        &format!("{kind} '{name}' does not exist"),
    )
}

fn already_exists(arn: &str, id: &str) -> Response {
    let mut response = Response::json(
        409,
        json!({
            "message": "The resource already exists with a different configuration",
            "resourceArn": arn,
            "resourceId": id,
        }),
    );
    response.headers.insert(
        "x-amzn-errortype".into(),
        "ResourceAlreadyExistsException".into(),
    );
    response
}

fn arn(r: &Request, kind: &str, name: &str) -> String {
    format!("arn:aws:iot:{}:{}:{kind}/{name}", r.region, r.account)
}

fn arn_resource<'a>(r: &Request, value: &'a str) -> Result<(&'a str, &'a str)> {
    let parse = || {
        let (region, rest) = value.strip_prefix("arn:aws:iot:")?.split_once(':')?;
        let (account, resource) = rest.split_once(':')?;
        let (kind, name) = resource.split_once('/')?;
        (region == r.region && account == r.account && valid_name(name)).then_some((kind, name))
    };
    parse().ok_or_else(|| invalid("Invalid resource ARN for this account and region"))
}

fn resolve_name<'a>(
    r: &Request,
    name: Option<&'a str>,
    resource_arn: Option<&'a str>,
    kind: &str,
    field: &str,
) -> Result<&'a str> {
    if let Some(name) = name {
        check_name(name, field)?;
    }
    if let Some(resource_arn) = resource_arn {
        let (arn_kind, arn_name) = arn_resource(r, resource_arn)?;
        if arn_kind != kind || name.is_some_and(|name| name != arn_name) {
            return Err(invalid(
                "Resource name and ARN must identify the same resource",
            ));
        }
        Ok(arn_name)
    } else {
        name.ok_or_else(|| invalid(&format!("Provide {field} or its ARN")))
    }
}

fn id(r: &Request) -> String {
    uuid::Builder::from_random_bytes(r.nonce)
        .into_uuid()
        .to_string()
}

pub(super) fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_BYTES
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b":_-".contains(&b))
}

fn check_name(name: &str, field: &str) -> Result<()> {
    if !valid_name(name) {
        return Err(invalid(&format!(
            "{field} must match [a-zA-Z0-9:_-]{{1,128}}"
        )));
    }
    Ok(())
}

fn check_description(description: &str) -> Result<()> {
    if description.chars().count() > 2028
        || description
            .chars()
            .any(|c| c.is_control() || (c.is_whitespace() && c != ' '))
    {
        return Err(invalid(
            "Description must contain at most 2028 printable characters",
        ));
    }
    Ok(())
}

fn check_version(expected: Option<i64>, actual: i64) -> Result<()> {
    if expected.is_some_and(|v| v != actual) {
        return Err(Response::error(
            409,
            "VersionConflictException",
            "The expected version does not match the current version",
        ));
    }
    Ok(())
}

fn next_version(actual: i64) -> Result<i64> {
    actual
        .checked_add(1)
        .ok_or_else(|| Response::error(500, "InternalFailureException", "Version limit reached"))
}

fn query<'a>(r: &'a Request, key: &str) -> Option<&'a str> {
    r.query.get(key).map(String::as_str)
}

fn query_version(r: &Request) -> Result<Option<i64>> {
    query(r, "expectedVersion")
        .map(|value| {
            value
                .parse()
                .map_err(|_| invalid("expectedVersion must be an integer"))
        })
        .transpose()
}

fn query_bool(r: &Request, key: &str) -> Result<bool> {
    match query(r, key) {
        Some("true") => Ok(true),
        None | Some("false") => Ok(false),
        _ => Err(invalid(&format!("{key} must be a boolean"))),
    }
}

type Attributes = BTreeMap<String, String>;

#[derive(Deserialize)]
struct AttributePayload {
    attributes: Option<Attributes>,
    merge: Option<bool>,
}

impl AttributePayload {
    fn create(payload: Option<Self>, max: usize) -> Result<Attributes> {
        if payload.as_ref().is_some_and(|p| p.merge.is_some()) {
            return Err(invalid("attributePayload.merge is only valid on update"));
        }
        let attrs = payload.and_then(|p| p.attributes).unwrap_or_default();
        check_attributes(&attrs, max)?;
        Ok(attrs)
    }

    fn update(
        payload: Option<Self>,
        current: &mut Attributes,
        max: usize,
        total: &mut usize,
        mut change: impl FnMut(&str, Option<&str>, Option<&str>),
    ) -> Result<bool> {
        let Some((mut proposed, merge)) =
            payload.and_then(|p| p.attributes.map(|attrs| (attrs, p.merge.unwrap_or(false))))
        else {
            check_attribute_count(current.len(), max)?;
            return Ok(false);
        };
        check_attributes(&proposed, 50)?;
        if merge {
            let mut count = current.len();
            let mut removed_bytes = 0;
            let mut added_bytes = 0;
            let mut changed = false;
            for (key, value) in &proposed {
                let old = current.get(key);
                match (old, value.is_empty()) {
                    (Some(old), true) => {
                        count -= 1;
                        removed_bytes += key.len() + old.len();
                        changed = true;
                    }
                    (None, false) => {
                        count += 1;
                        added_bytes += key.len() + value.len();
                        changed = true;
                    }
                    (Some(old), false) if old != value => {
                        removed_bytes += old.len();
                        added_bytes += value.len();
                        changed = true;
                    }
                    _ => {}
                }
            }
            check_attribute_count(count, max)?;
            if !changed {
                return Ok(false);
            }
            *total = updated_data_bytes(*total, removed_bytes, added_bytes)?;
            for (key, value) in proposed {
                let old = current.get(&key).map(String::as_str);
                let new = (!value.is_empty()).then_some(value.as_str());
                if old != new {
                    change(&key, old, new);
                }
                if value.is_empty() {
                    current.remove(&key);
                } else {
                    current.insert(key, value);
                }
            }
        } else {
            proposed.retain(|_, value| !value.is_empty());
            check_attribute_count(proposed.len(), max)?;
            if *current == proposed {
                return Ok(false);
            }
            *total = updated_data_bytes(*total, field_bytes(current), field_bytes(&proposed))?;
            for (key, old) in current.iter() {
                let new = proposed.get(key).map(String::as_str);
                if new != Some(old.as_str()) {
                    change(key, Some(old), new);
                }
            }
            for (key, new) in &proposed {
                if !current.contains_key(key) {
                    change(key, None, Some(new));
                }
            }
            *current = proposed;
        }
        Ok(true)
    }
}

fn valid_attribute_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.,@/:#-".contains(&b))
}

fn valid_attribute_value(value: &str) -> bool {
    value.len() <= 800
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.,@/:#=[]-".contains(&b))
}

fn check_attribute_count(count: usize, max: usize) -> Result<()> {
    if count > max {
        return Err(invalid(&format!("At most {max} attributes are allowed")));
    }
    Ok(())
}

fn check_attributes(attrs: &Attributes, max: usize) -> Result<()> {
    check_attribute_count(attrs.len(), max)?;
    if attrs
        .iter()
        .any(|(k, v)| !valid_attribute_name(k) || !valid_attribute_value(v))
    {
        return Err(invalid("Invalid attribute name or value"));
    }
    Ok(())
}

const CURSOR_HASH_BYTES: usize = 32;
const CURSOR_BYTES: usize = CURSOR_HASH_BYTES + MAX_NAME_BYTES;

struct Page {
    limit: usize,
    scope: Context,
    after: Option<String>,
}

impl Page {
    fn read(r: &Request) -> Result<Self> {
        let limit = query(r, "maxResults").map_or(Ok(250), |value| {
            value
                .parse::<usize>()
                .ok()
                .filter(|n| (1..=250).contains(n))
                .ok_or_else(|| invalid("maxResults must be between 1 and 250"))
        })?;
        let mut scope = Context::new(&SHA256);
        scope.update(b"mqx-iot-registry-page-v1");
        for value in [&r.action, &r.region, &r.account]
            .into_iter()
            .chain(&r.path)
        {
            hash_string(&mut scope, value);
        }
        for (key, value) in r
            .query
            .iter()
            .filter(|(key, _)| !matches!(key.as_str(), "maxResults" | "nextToken"))
        {
            hash_string(&mut scope, key);
            hash_string(&mut scope, value);
        }
        let mut page = Self {
            limit,
            scope,
            after: None,
        };
        if let Some(token) = query(r, "nextToken") {
            page.after = Some(
                page.decode(token)
                    .ok_or_else(|| invalid("Invalid nextToken"))?,
            );
        }
        Ok(page)
    }

    fn start(&self) -> Bound<&str> {
        self.after
            .as_deref()
            .map_or(Bound::Unbounded, Bound::Excluded)
    }

    fn start_with_prefix<'a>(&'a self, prefix: Option<&'a str>) -> Bound<&'a str> {
        match prefix {
            Some(prefix) if self.after.as_deref().is_none_or(|after| after < prefix) => {
                Bound::Included(prefix)
            }
            _ => self.start(),
        }
    }

    // Keyset cursors survive inserts and deletes without shifting page boundaries.
    // The checksum binds the cursor to this operation and filter; it is not an auth token.
    fn encode(&self, name: &str) -> String {
        let mut raw = [0; CURSOR_BYTES];
        let end = CURSOR_HASH_BYTES + name.len();
        let mut scope = self.scope.clone();
        hash_string(&mut scope, name);
        raw[..CURSOR_HASH_BYTES].copy_from_slice(scope.finish().as_ref());
        raw[CURSOR_HASH_BYTES..end].copy_from_slice(name.as_bytes());
        URL_SAFE_NO_PAD.encode(&raw[..end])
    }

    fn decode(&self, token: &str) -> Option<String> {
        let mut raw = [0; CURSOR_BYTES];
        let len = URL_SAFE_NO_PAD.decode_slice(token, &mut raw).ok()?;
        let name = std::str::from_utf8(raw.get(CURSOR_HASH_BYTES..len)?).ok()?;
        if !valid_name(name) {
            return None;
        }
        let mut scope = self.scope.clone();
        hash_string(&mut scope, name);
        (scope.finish().as_ref() == &raw[..CURSOR_HASH_BYTES]).then(|| name.to_owned())
    }

    fn response<'a, T>(
        &self,
        key: &str,
        mut rows: impl Iterator<Item = (&'a str, T)>,
        mut render: impl FnMut(&str, T) -> Value,
    ) -> Response {
        let mut last = None;
        let items: Vec<_> = rows
            .by_ref()
            .take(self.limit)
            .map(|(name, record)| {
                last = Some(name);
                render(name, record)
            })
            .collect();
        let mut response = json!({(key): items});
        if let Some(name) = last.filter(|_| rows.next().is_some()) {
            response["nextToken"] = json!(self.encode(name));
        }
        Response::json(200, response)
    }
}

fn hash_string(hash: &mut Context, value: &str) {
    hash.update(&(value.len() as u64).to_be_bytes());
    hash.update(value.as_bytes());
}
