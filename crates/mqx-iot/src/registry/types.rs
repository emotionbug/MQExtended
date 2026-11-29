use std::ops::Bound::Unbounded;

use super::*;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct ThingType {
    id: String,
    created_at: u64,
    deprecated_at: Option<u64>,
    properties: TypeProperties,
    pub(super) tags: tags::Tags,
    pub(super) references: usize,
}

impl ThingType {
    fn identity(&self, r: &Request, name: &str) -> Value {
        json!({"thingTypeArn": arn(r, "thingtype", name), "thingTypeId": self.id, "thingTypeName": name})
    }

    fn details(&self, r: &Request, name: &str, describe: bool) -> Value {
        let mut metadata =
            json!({"creationDate": self.created_at, "deprecated": self.deprecated_at.is_some()});
        if let Some(deprecated_at) = self.deprecated_at {
            metadata["deprecationDate"] = json!(deprecated_at);
        }
        let mut result = json!({
            "thingTypeName": name,
            "thingTypeArn": arn(r, "thingtype", name),
            "thingTypeProperties": self.properties,
            "thingTypeMetadata": metadata,
        });
        if describe {
            result["thingTypeId"] = json!(self.id);
        }
        result
    }

    fn event(&self, name: &str, operation: Operation, events: &mut Emitter<'_, '_>) {
        events.emit(EventType::ThingType, operation, |r| {
            (format!("thingType/{name}"), json!({
                "accountId": r.account,
                "thingTypeId": self.id,
                "thingTypeName": name,
                "isDeprecated": self.deprecated_at.is_some(),
                "deprecationDate": self.deprecated_at.map(|time| time.saturating_mul(1000)),
                "searchableAttributes": self.properties.searchable_attributes.as_deref().unwrap_or_default(),
                "propagatingAttributes": [],
                "description": self.properties.thing_type_description,
            }))
        });
    }

    pub(super) fn is_searchable(&self, name: &str) -> bool {
        self.properties
            .searchable_attributes
            .as_ref()
            .is_some_and(|attrs| attrs.iter().any(|attr| attr == name))
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TypeProperties {
    thing_type_description: Option<String>,
    searchable_attributes: Option<Vec<String>>,
}

// The same properties are sent over REST and written to standalone MessagePack.
// Compact structs are positional; omit optional fields only in a keyed map.
impl Serialize for TypeProperties {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let count = usize::from(self.thing_type_description.is_some())
            + usize::from(self.searchable_attributes.is_some());
        let mut map = serializer.serialize_map(Some(count))?;
        if let Some(text) = &self.thing_type_description {
            map.serialize_entry("thingTypeDescription", text)?;
        }
        if let Some(names) = &self.searchable_attributes {
            map.serialize_entry("searchableAttributes", names)?;
        }
        map.end()
    }
}

impl TypeProperties {
    fn validate(&self) -> Result<()> {
        if let Some(description) = &self.thing_type_description {
            check_description(description)?;
        }
        if self.searchable_attributes.as_ref().is_some_and(|attrs| {
            attrs.len() > 3
                || attrs
                    .iter()
                    .enumerate()
                    .any(|(i, name)| !valid_attribute_name(name) || attrs[..i].contains(name))
        }) {
            return Err(invalid(
                "searchableAttributes must contain at most three distinct attribute names",
            ));
        }
        Ok(())
    }
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TypePropertiesInput {
    #[serde(flatten)]
    properties: TypeProperties,
    mqtt5_configuration: Option<Mqtt5Configuration>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Mqtt5Configuration {
    #[serde(default)]
    propagating_attributes: Vec<serde::de::IgnoredAny>,
}

impl TypePropertiesInput {
    fn reject_enrichment(&self) -> Result<()> {
        if self
            .mqtt5_configuration
            .as_ref()
            .is_some_and(|configuration| !configuration.propagating_attributes.is_empty())
        {
            return Err(invalid("MQTT 5 message enrichment is not supported"));
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateType {
    thing_type_properties: Option<TypePropertiesInput>,
    #[serde(default)]
    tags: Vec<tags::Tag>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateType {
    thing_type_properties: Option<TypePropertiesInput>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeprecateType {
    #[serde(default)]
    undo_deprecate: bool,
}

impl Store {
    pub(super) fn create_type(
        &mut self,
        r: &Request,
        name: &str,
        events: &mut Emitter<'_, '_>,
    ) -> Result<Response> {
        check_name(name, "thingTypeName")?;
        let input: CreateType = body(r)?;
        let input_properties = input.thing_type_properties.unwrap_or_default();
        input_properties.reject_enrichment()?;
        let properties = input_properties.properties;
        properties.validate()?;
        let tags = tags::from_request(input.tags)?;
        if let Some(existing) = self.types.get(name) {
            if existing.properties != properties || existing.tags != tags {
                return Err(already_exists(&arn(r, "thingtype", name), &existing.id));
            }
            return Ok(Response::json(200, existing.identity(r, name)));
        }
        if self.types.len() >= MAX_THING_TYPES {
            return Err(quota_error("Registry thing type quota exceeded"));
        }
        self.data_bytes = updated_data_bytes(self.data_bytes, 0, field_bytes(&tags))?;
        let record = ThingType {
            id: id(r),
            created_at: r.now,
            deprecated_at: None,
            properties,
            tags,
            references: 0,
        };
        let response = Response::json(200, record.identity(r, name));
        record.event(name, Operation::Created, events);
        self.types.insert(name.to_owned(), record);
        Ok(response)
    }

    pub(super) fn describe_type(&self, r: &Request, name: &str) -> Result<Response> {
        check_name(name, "thingTypeName")?;
        let record = self
            .types
            .get(name)
            .ok_or_else(|| not_found("Thing type", name))?;
        Ok(Response::json(200, record.details(r, name, true)))
    }

    pub(super) fn update_type(&mut self, r: &Request, name: &str) -> Result<Response> {
        check_name(name, "thingTypeName")?;
        let input: UpdateType = body(r)?;
        if !self.types.contains_key(name) {
            return Err(not_found("Thing type", name));
        }
        if let Some(input_properties) = input.thing_type_properties {
            // AWS allows updates only to mqtt5Configuration.
            if input_properties.properties.thing_type_description.is_some()
                || input_properties.properties.searchable_attributes.is_some()
            {
                return Err(invalid(
                    "Only mqtt5Configuration can be updated on a thing type",
                ));
            }
            input_properties.reject_enrichment()?;
        }
        Ok(Response::empty(200))
    }

    pub(super) fn deprecate_type(
        &mut self,
        r: &Request,
        name: &str,
        events: &mut Emitter<'_, '_>,
    ) -> Result<Response> {
        check_name(name, "thingTypeName")?;
        let input: DeprecateType = body(r)?;
        let record = self
            .types
            .get_mut(name)
            .ok_or_else(|| not_found("Thing type", name))?;
        if record.deprecated_at.is_some() == input.undo_deprecate {
            record.deprecated_at = (!input.undo_deprecate).then_some(r.now);
            record.event(name, Operation::Updated, events);
        }
        Ok(Response::empty(200))
    }

    pub(super) fn delete_type(
        &mut self,
        r: &Request,
        name: &str,
        events: &mut Emitter<'_, '_>,
    ) -> Result<Response> {
        const DEPRECATION_SECONDS: u64 = 5 * 60;
        check_name(name, "thingTypeName")?;
        let record = self
            .types
            .get(name)
            .ok_or_else(|| not_found("Thing type", name))?;
        if record
            .deprecated_at
            .is_none_or(|time| r.now.saturating_sub(time) < DEPRECATION_SECONDS)
        {
            return Err(invalid(
                "A thing type must be deprecated for at least five minutes before deletion",
            ));
        }
        if record.references != 0 {
            return Err(invalid("The thing type still has associated things"));
        }
        let record = self.types.remove(name).expect("thing type already checked");
        self.data_bytes -= field_bytes(&record.tags);
        record.event(name, Operation::Deleted, events);
        Ok(Response::empty(200))
    }

    pub(super) fn list_types(&self, r: &Request) -> Result<Response> {
        let page = Page::read(r)?;
        let render = |name: &str, record: &ThingType| record.details(r, name, false);
        let response = if let Some(name) = query(r, "thingTypeName") {
            check_name(name, "thingTypeName")?;
            let row = self
                .types
                .get(name)
                .filter(|_| page.after.as_deref().is_none_or(|after| name > after));
            page.response(
                "thingTypes",
                row.into_iter().map(|record| (name, record)),
                render,
            )
        } else {
            let rows = self.types.range::<str, _>((page.start(), Unbounded));
            page.response(
                "thingTypes",
                rows.map(|(name, record)| (name.as_str(), record)),
                render,
            )
        };
        Ok(response)
    }

    pub(super) fn require_active_type(&self, name: &str) -> Result<()> {
        let record = self
            .types
            .get(name)
            .ok_or_else(|| not_found("Thing type", name))?;
        if record.deprecated_at.is_some() {
            return Err(invalid(
                "A deprecated thing type cannot be associated with a new thing",
            ));
        }
        Ok(())
    }
}
