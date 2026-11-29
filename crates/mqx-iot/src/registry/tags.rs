use super::*;

const MAX_TAGS: usize = 50;

pub(super) type Tags = BTreeMap<String, String>;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(super) struct Tag {
    key: String,
    #[serde(default)]
    value: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TagResource {
    resource_arn: String,
    tags: Vec<Tag>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UntagResource {
    resource_arn: String,
    tag_keys: Vec<String>,
}

fn check_key(key: &str) -> Result<()> {
    if key.is_empty()
        || key.chars().count() > 128
        || key.starts_with("aws:")
        || !key.chars().all(|c| {
            c.is_alphanumeric() || (c.is_whitespace() && !c.is_control()) || "_.:/=+-@".contains(c)
        })
    {
        return Err(invalid("Invalid tag key"));
    }
    Ok(())
}

pub(super) fn from_request(tags: Vec<Tag>) -> Result<Tags> {
    if tags.len() > MAX_TAGS {
        return Err(invalid("At most 50 tags can be specified"));
    }
    let mut result = Tags::new();
    for Tag { key, value } in tags {
        check_key(&key)?;
        if value.chars().count() > 256 || value.starts_with("aws:") {
            return Err(invalid("Invalid tag value"));
        }
        if result.insert(key, value).is_some() {
            return Err(invalid("A tag key can only be specified once"));
        }
    }
    Ok(result)
}

impl Store {
    pub(super) fn list_tags(&self, r: &Request) -> Result<Response> {
        let resource = query(r, "resourceArn").ok_or_else(|| invalid("resourceArn is required"))?;
        let (kind, name) = tag_target(r, resource)?;
        let tags = match kind {
            TagKind::ThingType => self.types.get(name).map(|record| &record.tags),
            TagKind::ThingGroup => self.groups.get(name).map(|record| &record.tags),
            TagKind::BillingGroup => self.billing_groups.get(name).map(|record| &record.tags),
        }
        .ok_or_else(|| not_found("Resource", name))?;
        // All tags fit in a single page at the AWS per-resource quota.
        if query(r, "nextToken").is_some() {
            return Err(invalid("Invalid nextToken"));
        }
        let values: Vec<_> = tags
            .iter()
            .map(|(key, value)| json!({"Key": key, "Value": value}))
            .collect();
        Ok(Response::json(200, json!({"tags": values})))
    }

    pub(super) fn tag(&mut self, r: &Request) -> Result<Response> {
        let input: TagResource = body(r)?;
        if input.tags.is_empty() {
            return Err(invalid("At least one tag is required"));
        }
        let additions = from_request(input.tags)?;
        let (kind, name) = tag_target(r, &input.resource_arn)?;
        let (tags, data_bytes) = self.tags_mut(kind, name)?;
        if tags.len()
            + additions
                .keys()
                .filter(|key| !tags.contains_key(*key))
                .count()
            > MAX_TAGS
        {
            return Err(Response::error(
                410,
                "LimitExceededException",
                "A resource can have at most 50 tags",
            ));
        }
        let replaced = additions
            .keys()
            .filter_map(|key| tags.get(key).map(|value| key.len() + value.len()))
            .sum();
        *data_bytes =
            updated_data_bytes(*data_bytes, replaced, field_bytes(&additions)).map_err(|_| {
                Response::error(
                    410,
                    "LimitExceededException",
                    "Registry attribute and tag byte quota exceeded",
                )
            })?;
        tags.extend(additions);
        Ok(Response::empty(200))
    }

    pub(super) fn untag(&mut self, r: &Request) -> Result<Response> {
        let input: UntagResource = body(r)?;
        if input.tag_keys.is_empty() || input.tag_keys.len() > MAX_TAGS {
            return Err(invalid("Provide between 1 and 50 tag keys"));
        }
        for key in &input.tag_keys {
            check_key(key)?;
        }
        let (kind, name) = tag_target(r, &input.resource_arn)?;
        let (tags, data_bytes) = self.tags_mut(kind, name)?;
        for key in input.tag_keys {
            if let Some(value) = tags.remove(&key) {
                *data_bytes -= key.len() + value.len();
            }
        }
        Ok(Response::empty(200))
    }

    fn tags_mut(&mut self, kind: TagKind, name: &str) -> Result<(&mut Tags, &mut usize)> {
        let tags = match kind {
            TagKind::ThingType => self.types.get_mut(name).map(|record| &mut record.tags),
            TagKind::ThingGroup => self.groups.get_mut(name).map(|record| &mut record.tags),
            TagKind::BillingGroup => self
                .billing_groups
                .get_mut(name)
                .map(|record| &mut record.tags),
        }
        .ok_or_else(|| not_found("Resource", name))?;
        Ok((tags, &mut self.data_bytes))
    }
}

enum TagKind {
    ThingType,
    ThingGroup,
    BillingGroup,
}

fn tag_target<'a>(r: &Request, resource: &'a str) -> Result<(TagKind, &'a str)> {
    let (kind, name) = arn_resource(r, resource)?;
    let kind = match kind {
        "thingtype" => TagKind::ThingType,
        "thinggroup" => TagKind::ThingGroup,
        "billinggroup" => TagKind::BillingGroup,
        _ => return Err(invalid("Resource type does not support registry tags")),
    };
    Ok((kind, name))
}
