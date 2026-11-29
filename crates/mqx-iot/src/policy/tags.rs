use std::collections::BTreeMap;
use std::ops::Bound::Unbounded;

use serde::Deserialize;

use super::{
    Arn, Page, Request, Response, Store, decode, exhausted, in_scope, invalid, policy_missing,
    policy_name,
};

const MAX_TAGS: usize = 50;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(crate) struct Tag {
    pub(crate) key: String,
    #[serde(default)]
    pub(crate) value: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TagArn {
    resource_arn: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TagRequest {
    resource_arn: String,
    tags: Vec<Tag>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct UntagRequest {
    resource_arn: String,
    tag_keys: Vec<String>,
}

pub(crate) fn tag_arn(r: &Request) -> Result<String, Response> {
    match r.action.as_str() {
        "ListTagsForResource" => r
            .query
            .get("resourceArn")
            .filter(|s| !s.is_empty())
            .cloned()
            .ok_or_else(|| invalid("Missing resourceArn")),
        "TagResource" | "UntagResource" => Ok(decode::<TagArn>(r)?.resource_arn),
        _ => Err(invalid("Unknown tag operation")),
    }
}

fn key_valid(key: &str) -> bool {
    !key.is_empty()
        && key.chars().count() <= 128
        && !key.starts_with("aws:")
        && key.chars().all(|c| {
            c.is_alphanumeric() || (c.is_whitespace() && !c.is_control()) || "_.:/=+-@".contains(c)
        })
}

pub(crate) fn validate(tags: Vec<Tag>) -> Result<BTreeMap<String, String>, Response> {
    let mut validated = BTreeMap::new();
    for Tag { key, value } in tags {
        if !key_valid(&key) || value.chars().count() > 256 || value.starts_with("aws:") {
            return Err(invalid("Invalid tag key or value"));
        }
        if validated.insert(key, value).is_some() {
            return Err(invalid("Duplicate tag key"));
        }
    }
    if validated.len() > MAX_TAGS {
        return Err(exhausted("A resource can have at most 50 tags"));
    }
    Ok(validated)
}

impl Store {
    pub(crate) fn tags(&mut self, r: &Request, arn: &str) -> Response {
        self.tags_request(r, arn).unwrap_or_else(|error| error)
    }

    fn tags_request(&mut self, r: &Request, arn: &str) -> Result<Response, Response> {
        let policy_arn = Arn::parse(arn).filter(|parsed| in_scope(parsed, r));
        if !policy_arn
            .and_then(|parsed| parsed.name.strip_prefix("policy/"))
            .is_some_and(policy_name)
        {
            return Err(invalid("Expected a policy ARN in this account and region"));
        }
        let policy = self.policies.get_mut(arn).ok_or_else(policy_missing)?;
        tags_request(r, arn, &mut policy.tags)
    }
}

pub(crate) fn apply_tags(r: &Request, arn: &str, tags: &mut BTreeMap<String, String>) -> Response {
    tags_request(r, arn, tags).unwrap_or_else(|error| error)
}

fn tags_request(
    r: &Request,
    arn: &str,
    tags: &mut BTreeMap<String, String>,
) -> Result<Response, Response> {
    match r.action.as_str() {
        "ListTagsForResource" => {
            if r.query
                .get("resourceArn")
                .is_none_or(|requested| requested != arn)
            {
                return Err(invalid("Resource ARN does not match"));
            }
            let page = Page::parse(r, "nextToken", false)?;
            let tags = tags
                .range::<str, _>((page.start()?, Unbounded))
                .map(|(key, value)| {
                    (
                        key.as_str(),
                        serde_json::json!({"Key": key, "Value": value}),
                    )
                });
            Ok(page.response("tags", "nextToken", tags))
        }
        "TagResource" => {
            let body: TagRequest = decode(r)?;
            if body.resource_arn != arn {
                return Err(invalid("Resource ARN does not match"));
            }
            let updates = validate(body.tags)?;
            let new = updates
                .keys()
                .filter(|key| !tags.contains_key(*key))
                .count();
            if tags.len() + new > MAX_TAGS {
                return Err(exhausted("A resource can have at most 50 tags"));
            }
            tags.extend(updates);
            Ok(Response::empty(200))
        }
        "UntagResource" => {
            let body: UntagRequest = decode(r)?;
            if body.resource_arn != arn || !body.tag_keys.iter().all(|key| key_valid(key)) {
                return Err(invalid("Invalid resource ARN or tag keys"));
            }
            for key in body.tag_keys {
                tags.remove(&key);
            }
            Ok(Response::empty(200))
        }
        _ => Err(invalid("Unknown tag operation")),
    }
}
