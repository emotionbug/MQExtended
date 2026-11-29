use std::collections::BTreeSet;
use std::ops::Bound::Unbounded;

use super::*;

const MAX_BILLING_GROUPS: usize = 20_000;
const ARN_KIND: &str = "billinggroup";
const NAME_FIELD: &str = "billingGroupName";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct BillingGroup {
    id: String,
    version: i64,
    created_at: u64,
    description: Option<String>,
    pub(super) tags: tags::Tags,
    pub(super) members: BTreeSet<String>,
}

impl BillingGroup {
    fn identity(&self, r: &Request, name: &str) -> Value {
        json!({
            "billingGroupName": name,
            "billingGroupArn": arn(r, ARN_KIND, name),
            "billingGroupId": self.id,
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Properties {
    billing_group_description: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateGroup {
    billing_group_properties: Option<Properties>,
    #[serde(default)]
    tags: Vec<tags::Tag>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateGroup {
    billing_group_properties: Properties,
    expected_version: Option<i64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChangeMembership {
    thing_name: Option<String>,
    thing_arn: Option<String>,
    billing_group_name: Option<String>,
    billing_group_arn: Option<String>,
}

impl ChangeMembership {
    fn resolve(&self, r: &Request) -> Result<(&str, &str)> {
        let thing_name = resolve_name(
            r,
            self.thing_name.as_deref(),
            self.thing_arn.as_deref(),
            "thing",
            "thingName",
        )?;
        let group_name = resolve_name(
            r,
            self.billing_group_name.as_deref(),
            self.billing_group_arn.as_deref(),
            ARN_KIND,
            NAME_FIELD,
        )?;
        Ok((thing_name, group_name))
    }
}

pub(crate) fn request_billing_resources(r: &Request) -> Result<Option<[String; 2]>> {
    match r.action.as_str() {
        "AddThingToBillingGroup" | "RemoveThingFromBillingGroup" => {
            let input: ChangeMembership = body(r)?;
            let (thing, group) = input.resolve(r)?;
            Ok(Some([arn(r, "thing", thing), arn(r, ARN_KIND, group)]))
        }
        "CreateThing" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct CreateThingAssignment {
                billing_group_name: Option<String>,
            }
            let input: CreateThingAssignment = body(r)?;
            let Some(group) = input.billing_group_name.as_deref() else {
                return Ok(None);
            };
            let thing = r.path.get(1).map_or("", String::as_str);
            check_name(thing, "thingName")?;
            check_name(group, NAME_FIELD)?;
            Ok(Some([arn(r, "thing", thing), arn(r, ARN_KIND, group)]))
        }
        _ => Ok(None),
    }
}

impl Store {
    pub(super) fn create_billing_group(&mut self, r: &Request, name: &str) -> Result<Response> {
        check_name(name, NAME_FIELD)?;
        let input: CreateGroup = body(r)?;
        let description = input
            .billing_group_properties
            .and_then(|properties| properties.billing_group_description);
        if let Some(description) = &description {
            check_description(description)?;
        }
        let tags = tags::from_request(input.tags)?;
        if let Some(existing) = self.billing_groups.get(name) {
            if existing.description != description || existing.tags != tags {
                return Err(already_exists(&arn(r, ARN_KIND, name), &existing.id));
            }
            return Ok(Response::json(200, existing.identity(r, name)));
        }
        if self.billing_groups.len() >= MAX_BILLING_GROUPS {
            return Err(quota_error("Registry billing group quota exceeded"));
        }
        self.data_bytes = updated_data_bytes(
            self.data_bytes,
            0,
            description.as_ref().map_or(0, String::len) + field_bytes(&tags),
        )?;
        let group = BillingGroup {
            id: id(r),
            version: 1,
            created_at: r.now,
            description,
            tags,
            members: BTreeSet::new(),
        };
        let response = Response::json(200, group.identity(r, name));
        self.billing_groups.insert(name.to_owned(), group);
        Ok(response)
    }

    pub(super) fn describe_billing_group(&self, r: &Request, name: &str) -> Result<Response> {
        let group = self.require_billing_group(name)?;
        let mut result = group.identity(r, name);
        result["version"] = json!(group.version);
        result["billingGroupMetadata"] = json!({"creationDate": group.created_at});
        result["billingGroupProperties"] = group.description.as_ref().map_or_else(
            || json!({}),
            |description| json!({"billingGroupDescription": description}),
        );
        Ok(Response::json(200, result))
    }

    pub(super) fn update_billing_group(&mut self, r: &Request, name: &str) -> Result<Response> {
        check_name(name, NAME_FIELD)?;
        let input: UpdateGroup = body(r)?;
        let group = self
            .billing_groups
            .get_mut(name)
            .ok_or_else(|| not_found("Billing group", name))?;
        check_version(input.expected_version, group.version)?;
        if let Some(description) = input.billing_group_properties.billing_group_description {
            check_description(&description)?;
            if group.description.as_ref() != Some(&description) {
                let version = next_version(group.version)?;
                self.data_bytes = updated_data_bytes(
                    self.data_bytes,
                    group.description.as_ref().map_or(0, String::len),
                    description.len(),
                )?;
                group.description = Some(description);
                group.version = version;
            }
        }
        Ok(Response::json(200, json!({"version": group.version})))
    }

    pub(super) fn delete_billing_group(&mut self, r: &Request, name: &str) -> Result<Response> {
        check_name(name, NAME_FIELD)?;
        let expected = query_version(r)?;
        if let Some(group) = self.billing_groups.get(name) {
            check_version(expected, group.version)?;
            let group = self
                .billing_groups
                .remove(name)
                .expect("validated billing group");
            self.data_bytes -=
                group.description.as_ref().map_or(0, String::len) + field_bytes(&group.tags);
            for thing in group.members {
                self.things
                    .get_mut(&thing)
                    .expect("existing billing group member")
                    .billing_group = None;
            }
        }
        Ok(Response::empty(200))
    }

    pub(super) fn list_billing_groups(&self, r: &Request) -> Result<Response> {
        let prefix = query(r, "namePrefixFilter");
        if let Some(prefix) = prefix {
            check_name(prefix, "namePrefixFilter")?;
        }
        let page = Page::read(r)?;
        let groups = self
            .billing_groups
            .range::<str, _>((page.start_with_prefix(prefix), Unbounded))
            .take_while(|(name, _)| prefix.is_none_or(|prefix| name.starts_with(prefix)));
        Ok(page.response(
            "billingGroups",
            groups.map(|(name, _)| (name.as_str(), ())),
            |name, ()| json!({"groupName": name, "groupArn": arn(r, ARN_KIND, name)}),
        ))
    }

    pub(super) fn list_things_in_billing_group(&self, r: &Request, name: &str) -> Result<Response> {
        let group = self.require_billing_group(name)?;
        let page = Page::read(r)?;
        let members = group.members.range::<str, _>((page.start(), Unbounded));
        Ok(page.response(
            "things",
            members.map(|name| (name.as_str(), ())),
            |name, ()| json!(name),
        ))
    }

    pub(super) fn change_billing_membership(&mut self, r: &Request, add: bool) -> Result<Response> {
        let input: ChangeMembership = body(r)?;
        let (thing_name, group_name) = input.resolve(r)?;
        let group = self
            .billing_groups
            .get_mut(group_name)
            .ok_or_else(|| not_found("Billing group", group_name))?;
        let thing = self
            .things
            .get_mut(thing_name)
            .ok_or_else(|| not_found("Thing", thing_name))?;
        let current = thing.billing_group.as_deref();
        if add && current != Some(group_name) {
            if current.is_some() {
                // Adding to this group is not authorization to remove membership in another.
                return Err(invalid(
                    "Remove the thing from its current billing group before adding it to another",
                ));
            }
            group.members.insert(thing_name.to_owned());
            thing.billing_group = Some(group_name.to_owned());
        } else if !add && current == Some(group_name) {
            group.members.remove(thing_name);
            thing.billing_group = None;
        }
        Ok(Response::empty(200))
    }

    pub(super) fn require_billing_group(&self, name: &str) -> Result<&BillingGroup> {
        check_name(name, NAME_FIELD)?;
        self.billing_groups
            .get(name)
            .ok_or_else(|| not_found("Billing group", name))
    }
}
