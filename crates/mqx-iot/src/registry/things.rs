use std::collections::BTreeSet;
use std::ops::Bound::Unbounded;

use super::*;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Thing {
    pub(super) id: String,
    version: i64,
    type_name: Option<String>,
    attributes: Attributes,
    pub(super) groups: BTreeSet<String>,
    #[serde(default)]
    pub(super) billing_group: Option<String>,
}

impl Thing {
    fn identity(&self, r: &Request, name: &str) -> Value {
        json!({"thingArn": arn(r, "thing", name), "thingName": name, "thingId": self.id})
    }

    fn details(&self, r: &Request, name: &str, describe: bool) -> Value {
        let mut result = json!({
            "thingName": name,
            "thingArn": arn(r, "thing", name),
            "attributes": self.attributes,
            "version": self.version,
        });
        if let Some(type_name) = &self.type_name {
            result["thingTypeName"] = json!(type_name);
        }
        if describe {
            result["thingId"] = json!(self.id);
            result["defaultClientId"] = json!(name);
            if let Some(group) = &self.billing_group {
                result["billingGroupName"] = json!(group);
            }
        }
        result
    }

    fn event(&self, name: &str, operation: Operation, events: &mut Emitter<'_, '_>) {
        events.emit(EventType::Thing, operation, |r| {
            (
                format!("thing/{name}"),
                json!({
                    "accountId": r.account,
                    "thingId": self.id,
                    "thingName": name,
                    "versionNumber": self.version,
                    "thingTypeName": self.type_name,
                    "attributes": self.attributes,
                }),
            )
        });
    }

    fn type_event(
        &self,
        name: &str,
        type_name: &str,
        operation: Operation,
        events: &mut Emitter<'_, '_>,
    ) {
        events.emit(EventType::ThingTypeAssociation, operation, |_| {
            (
                format!("thingTypeAssociation/thing/{name}/thingType/{type_name}"),
                json!({
                    "thingId": self.id,
                    "thingName": name,
                    "thingTypeName": type_name,
                }),
            )
        });
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateThing {
    thing_type_name: Option<String>,
    attribute_payload: Option<AttributePayload>,
    billing_group_name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateThing {
    expected_version: Option<i64>,
    thing_type_name: Option<String>,
    remove_thing_type: Option<bool>,
    attribute_payload: Option<AttributePayload>,
}

impl Store {
    pub(super) fn create_thing(
        &mut self,
        r: &Request,
        name: &str,
        events: &mut Emitter<'_, '_>,
    ) -> Result<Response> {
        check_name(name, "thingName")?;
        let input: CreateThing = body(r)?;
        if let Some(billing_group) = &input.billing_group_name {
            check_name(billing_group, "billingGroupName")?;
        }
        let attributes = AttributePayload::create(
            input.attribute_payload,
            attribute_limit(input.thing_type_name.is_some()),
        )?;
        if let Some(type_name) = &input.thing_type_name {
            check_name(type_name, "thingTypeName")?;
        }
        if let Some(existing) = self.things.get(name) {
            if existing.type_name != input.thing_type_name
                || existing.attributes != attributes
                || existing.billing_group != input.billing_group_name
            {
                return Err(already_exists(&arn(r, "thing", name), &existing.id));
            }
            return Ok(Response::json(200, existing.identity(r, name)));
        }
        if let Some(type_name) = &input.thing_type_name {
            self.require_active_type(type_name)?;
        }
        if self.things.len() >= MAX_THINGS {
            return Err(quota_error("Registry thing quota exceeded"));
        }
        let billing = if let Some(group) = input.billing_group_name.as_deref() {
            Some(
                self.billing_groups
                    .get_mut(group)
                    .ok_or_else(|| not_found("Billing group", group))?,
            )
        } else {
            None
        };
        self.data_bytes = updated_data_bytes(self.data_bytes, 0, field_bytes(&attributes))?;
        let thing = Thing {
            id: id(r),
            version: 1,
            type_name: input.thing_type_name,
            attributes,
            groups: BTreeSet::new(),
            billing_group: input.billing_group_name,
        };
        let response = Response::json(200, thing.identity(r, name));
        thing.event(name, Operation::Created, events);
        if let Some(ty) = thing.type_name.as_deref() {
            self.types
                .get_mut(ty)
                .expect("validated thing type")
                .references += 1;
            thing.type_event(name, ty, Operation::Added, events);
        }
        if let Some(group) = billing {
            group.members.insert(name.to_owned());
        }
        self.things.insert(name.to_owned(), thing);
        Ok(response)
    }

    pub(super) fn describe_thing(&self, r: &Request, name: &str) -> Result<Response> {
        check_name(name, "thingName")?;
        let thing = self
            .things
            .get(name)
            .ok_or_else(|| not_found("Thing", name))?;
        Ok(Response::json(200, thing.details(r, name, true)))
    }

    pub(super) fn update_thing(
        &mut self,
        r: &Request,
        name: &str,
        events: &mut Emitter<'_, '_>,
    ) -> Result<Response> {
        check_name(name, "thingName")?;
        let input: UpdateThing = body(r)?;
        let remove_type = input.remove_thing_type.unwrap_or(false);
        let current = self
            .things
            .get(name)
            .ok_or_else(|| not_found("Thing", name))?;
        check_version(input.expected_version, current.version)?;
        if let Some(type_name) = &input.thing_type_name {
            check_name(type_name, "thingTypeName")?;
            if remove_type {
                return Err(invalid(
                    "thingTypeName and removeThingType cannot be used together",
                ));
            }
            if current.type_name.as_ref() != Some(type_name) {
                self.require_active_type(type_name)?;
            }
        }
        let type_change = if remove_type {
            current.type_name.is_some().then_some(None)
        } else {
            input
                .thing_type_name
                .filter(|name| current.type_name.as_ref() != Some(name))
                .map(Some)
        };
        let has_type = type_change.as_ref().unwrap_or(&current.type_name).is_some();
        let thing = self.things.get_mut(name).expect("thing already checked");
        let version = next_version(thing.version)?;
        let attrs_changed = AttributePayload::update(
            input.attribute_payload,
            &mut thing.attributes,
            attribute_limit(has_type),
            &mut self.data_bytes,
        )?;
        if !attrs_changed && type_change.is_none() {
            return Ok(Response::empty(200));
        }
        let old_type = type_change.map(|ty| std::mem::replace(&mut thing.type_name, ty));
        thing.version = version;
        thing.event(name, Operation::Updated, events);
        if let Some(old_type) = old_type {
            if let Some(ty) = old_type.as_deref() {
                self.types
                    .get_mut(ty)
                    .expect("existing thing type")
                    .references -= 1;
                thing.type_event(name, ty, Operation::Removed, events);
            }
            if let Some(ty) = thing.type_name.as_deref() {
                self.types
                    .get_mut(ty)
                    .expect("validated thing type")
                    .references += 1;
                thing.type_event(name, ty, Operation::Added, events);
            }
        }
        Ok(Response::empty(200))
    }

    pub(super) fn delete_thing(
        &mut self,
        r: &Request,
        name: &str,
        events: &mut Emitter<'_, '_>,
    ) -> Result<Response> {
        check_name(name, "thingName")?;
        let expected = query_version(r)?;
        if let Some(thing) = self.things.get(name) {
            check_version(expected, thing.version)?;
            self.remove_thing_record(name, Some(events));
        }
        Ok(Response::empty(200))
    }

    pub(crate) fn rollback_created_thing(&mut self, name: &str) {
        self.remove_thing_record(name, None);
    }

    fn remove_thing_record(&mut self, name: &str, mut events: Option<&mut Emitter<'_, '_>>) {
        let Some(thing) = self.things.remove(name) else {
            return;
        };
        self.data_bytes -= field_bytes(&thing.attributes);
        if let Some(output) = events.as_deref_mut() {
            thing.event(name, Operation::Deleted, output);
        }
        if let Some(ty) = thing.type_name.as_deref() {
            self.types
                .get_mut(ty)
                .expect("existing thing type")
                .references -= 1;
            if let Some(output) = events.as_deref_mut() {
                thing.type_event(name, ty, Operation::Removed, output);
            }
        }
        if let Some(group) = thing.billing_group.as_deref() {
            self.billing_groups
                .get_mut(group)
                .expect("existing billing group")
                .members
                .remove(name);
        }
        self.remove_thing_memberships(name, &thing, events);
    }

    pub(super) fn list_things(&self, r: &Request) -> Result<Response> {
        let type_name = query(r, "thingTypeName");
        if let Some(name) = type_name {
            check_name(name, "thingTypeName")?;
        }
        let prefix_match = query_bool(r, "usePrefixAttributeValue")?;
        let attribute = match (query(r, "attributeName"), query(r, "attributeValue")) {
            (Some(key), Some(value))
                if valid_attribute_name(key) && valid_attribute_value(value) =>
            {
                Some((key, value))
            }
            (None, None) if !prefix_match => None,
            _ => {
                return Err(invalid(
                    "Provide both a valid attributeName and attributeValue to filter things",
                ));
            }
        };
        let page = Page::read(r)?;
        let items = self
            .things
            .range::<str, _>((page.start(), Unbounded))
            .filter(|(_, thing)| {
                if type_name.is_some_and(|name| thing.type_name.as_deref() != Some(name)) {
                    return false;
                }
                attribute.is_none_or(|(key, value)| {
                    thing.attributes.get(key).is_some_and(|stored| {
                        (if prefix_match {
                            stored.starts_with(value)
                        } else {
                            stored == value
                        }) && thing.type_name.as_deref().is_none_or(|ty| {
                            self.types
                                .get(ty)
                                .is_some_and(|record| record.is_searchable(key))
                        })
                    })
                })
            });
        Ok(page.response(
            "things",
            items.map(|(name, thing)| (name.as_str(), thing)),
            |name, thing| thing.details(r, name, false),
        ))
    }

    pub(crate) fn thing_policy_context(&self, name: &str) -> Option<(Option<&str>, &Attributes)> {
        self.things
            .get(name)
            .map(|thing| (thing.type_name.as_deref(), &thing.attributes))
    }
}

fn attribute_limit(has_type: bool) -> usize {
    if has_type { 50 } else { 3 }
}
