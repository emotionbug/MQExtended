use std::ops::Bound::Unbounded;
use std::sync::Arc;

use super::*;

const MAX_GROUP_ATTRIBUTES: usize = 50;
const MAX_GROUP_DEPTH: usize = 7;
const MAX_DIRECT_CHILDREN: usize = 100;
const MAX_GROUPS_PER_THING: usize = 10;
const MAX_DIRECT_GROUP_MEMBERS: usize = 1_024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Group {
    id: String,
    version: i64,
    created_at: u64,
    parent: Option<String>,
    description: Option<String>,
    attributes: Attributes,
    pub(super) tags: tags::Tags,
    children: BTreeSet<String>,
    members: BTreeMap<String, uuid::Uuid>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Descendants {
    groups: BTreeSet<String>,
    // Includes direct members. Names are shared with their ancestor indexes.
    members: BTreeSet<Arc<str>>,
}

pub(super) fn build_descendants(groups: &BTreeMap<String, Group>) -> BTreeMap<String, Descendants> {
    let mut index: BTreeMap<_, _> = groups
        .keys()
        .map(|name| (name.clone(), Descendants::default()))
        .collect();
    for (name, group) in groups {
        for ancestor in parents(groups, name) {
            index
                .get_mut(ancestor)
                .expect("existing ancestor")
                .groups
                .insert(name.clone());
        }
        for thing in group.members.keys() {
            change_indexed_membership(groups, &mut index, name, thing, true);
        }
    }
    index
}

fn change_indexed_membership(
    groups: &BTreeMap<String, Group>,
    index: &mut BTreeMap<String, Descendants>,
    group_name: &str,
    thing: &str,
    add: bool,
) {
    let key = add.then(|| Arc::<str>::from(thing));
    for group in std::iter::once(group_name).chain(parents(groups, group_name)) {
        let members = &mut index.get_mut(group).expect("existing group index").members;
        if let Some(key) = &key {
            members.insert(Arc::clone(key));
        } else {
            members.remove(thing);
        }
    }
}

fn parents<'a>(
    groups: &'a BTreeMap<String, Group>,
    group: &str,
) -> impl Iterator<Item = &'a str> + use<'a> {
    let parent = move |name: &str| groups.get(name).and_then(|group| group.parent.as_deref());
    std::iter::successors(parent(group), move |name| parent(name))
}

impl Group {
    fn identity(&self, r: &Request, name: &str) -> Value {
        json!({"thingGroupArn": arn(r, "thinggroup", name), "thingGroupId": self.id, "thingGroupName": name})
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GroupProperties {
    thing_group_description: Option<String>,
    attribute_payload: Option<AttributePayload>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateGroup {
    parent_group_name: Option<String>,
    thing_group_properties: Option<GroupProperties>,
    #[serde(default)]
    tags: Vec<tags::Tag>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateGroup {
    expected_version: Option<i64>,
    thing_group_properties: GroupProperties,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChangeMembership {
    thing_name: Option<String>,
    thing_arn: Option<String>,
    thing_group_name: Option<String>,
    thing_group_arn: Option<String>,
    // There are no dynamic memberships to evict in a static registry.
    #[serde(rename = "overrideDynamicGroups")]
    _override_dynamic_groups: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateMemberships {
    thing_name: String,
    #[serde(default)]
    thing_groups_to_add: Vec<String>,
    #[serde(default)]
    thing_groups_to_remove: Vec<String>,
    #[serde(rename = "overrideDynamicGroups")]
    _override_dynamic_groups: Option<bool>,
}

impl Store {
    pub(super) fn create_group(
        &mut self,
        r: &Request,
        name: &str,
        events: &mut Emitter<'_, '_>,
    ) -> Result<Response> {
        check_name(name, "thingGroupName")?;
        let input: CreateGroup = body(r)?;
        let (description, payload) = input.thing_group_properties.map_or((None, None), |props| {
            (props.thing_group_description, props.attribute_payload)
        });
        if let Some(description) = &description {
            check_description(description)?;
        }
        let attrs = AttributePayload::create(payload, MAX_GROUP_ATTRIBUTES)?;
        let tags = tags::from_request(input.tags)?;
        if let Some(parent) = input.parent_group_name.as_deref() {
            check_name(parent, "parentGroupName")?;
            if !self.has_group(parent) {
                return Err(invalid("The parent thing group does not exist"));
            }
        }
        if let Some(existing) = self.groups.get(name) {
            if existing.parent != input.parent_group_name
                || existing.description != description
                || existing.attributes != attrs
                || existing.tags != tags
            {
                return Err(already_exists(&arn(r, "thinggroup", name), &existing.id));
            }
            return Ok(Response::json(200, existing.identity(r, name)));
        }
        if let Some(parent) = input.parent_group_name.as_deref() {
            if self.parents(parent).count() >= MAX_GROUP_DEPTH - 1 {
                return Err(invalid("Maximum thing group hierarchy depth exceeded"));
            }
            if self.groups[parent].children.len() >= MAX_DIRECT_CHILDREN {
                return Err(invalid(
                    "Maximum number of direct child thing groups exceeded",
                ));
            }
        }
        if self.groups.len() >= MAX_THING_GROUPS {
            return Err(quota_error("Registry thing group quota exceeded"));
        }
        self.data_bytes =
            updated_data_bytes(self.data_bytes, 0, field_bytes(&attrs) + field_bytes(&tags))?;
        let group = Group {
            id: id(r),
            version: 1,
            created_at: r.now,
            parent: input.parent_group_name,
            description,
            attributes: attrs,
            tags,
            children: BTreeSet::new(),
            members: BTreeMap::new(),
        };
        let response = Response::json(200, group.identity(r, name));
        self.group_event(name, &group, Operation::Created, events);
        if let Some(parent) = group.parent.as_deref() {
            for ancestor in std::iter::once(parent).chain(parents(&self.groups, parent)) {
                self.descendants
                    .get_mut(ancestor)
                    .expect("existing ancestor")
                    .groups
                    .insert(name.to_owned());
            }
            let parent_group = self.groups.get_mut(parent).expect("validated parent group");
            parent_group.children.insert(name.to_owned());
            hierarchy_event(parent, parent_group, name, &group, Operation::Added, events);
        }
        self.descendants
            .insert(name.to_owned(), Descendants::default());
        self.groups.insert(name.to_owned(), group);
        Ok(response)
    }

    pub(super) fn describe_group(&self, r: &Request, name: &str) -> Result<Response> {
        let group = self.require_group(name, "thingGroupName")?;
        let mut metadata = json!({"creationDate": group.created_at});
        if let Some(parent) = group.parent.as_deref() {
            let mut ancestors: Vec<_> = self
                .parents(name)
                .map(|ancestor| group_entry(r, ancestor))
                .collect();
            ancestors.reverse();
            metadata["parentGroupName"] = json!(parent);
            metadata["rootToParentThingGroups"] = json!(ancestors);
        }
        let mut properties = json!({"attributePayload": {"attributes": group.attributes}});
        if let Some(description) = &group.description {
            properties["thingGroupDescription"] = json!(description);
        }
        let mut result = group.identity(r, name);
        result["thingGroupMetadata"] = metadata;
        result["thingGroupProperties"] = properties;
        result["version"] = json!(group.version);
        Ok(Response::json(200, result))
    }

    pub(super) fn update_group(
        &mut self,
        r: &Request,
        name: &str,
        events: &mut Emitter<'_, '_>,
    ) -> Result<Response> {
        check_name(name, "thingGroupName")?;
        let input: UpdateGroup = body(r)?;
        let group = self
            .groups
            .get_mut(name)
            .ok_or_else(|| not_found("Thing group", name))?;
        check_version(input.expected_version, group.version)?;
        let version = next_version(group.version)?;
        let props = input.thing_group_properties;
        if let Some(description) = &props.thing_group_description {
            check_description(description)?;
        }
        let description_changed = props
            .thing_group_description
            .as_ref()
            .is_some_and(|desc| group.description.as_ref() != Some(desc));
        let attrs_changed = AttributePayload::update(
            props.attribute_payload,
            &mut group.attributes,
            MAX_GROUP_ATTRIBUTES,
            &mut self.data_bytes,
            |_, _, _| {},
        )?;
        if !description_changed && !attrs_changed {
            return Ok(Response::json(200, json!({"version": group.version})));
        }
        if description_changed {
            group.description = props.thing_group_description;
        }
        group.version = version;
        self.group_event(name, &self.groups[name], Operation::Updated, events);
        Ok(Response::json(200, json!({"version": version})))
    }

    pub(super) fn delete_group(
        &mut self,
        r: &Request,
        name: &str,
        events: &mut Emitter<'_, '_>,
    ) -> Result<Response> {
        check_name(name, "thingGroupName")?;
        let expected = query_version(r)?;
        if let Some(group) = self.groups.get(name) {
            check_version(expected, group.version)?;
            if !group.children.is_empty() {
                return Err(invalid("A thing group with child groups cannot be deleted"));
            }
            let group = self
                .groups
                .remove(name)
                .expect("thing group already checked");
            self.data_bytes -= field_bytes(&group.attributes) + field_bytes(&group.tags);
            self.group_event(name, &group, Operation::Deleted, events);
            self.descendants.remove(name);
            if let Some(parent) = group.parent.as_deref() {
                for ancestor in std::iter::once(parent).chain(parents(&self.groups, parent)) {
                    let descendants = self
                        .descendants
                        .get_mut(ancestor)
                        .expect("existing ancestor");
                    descendants.groups.remove(name);
                    for thing in group.members.keys() {
                        descendants.members.remove(thing.as_str());
                    }
                }
                let parent_group = self.groups.get_mut(parent).expect("existing parent group");
                parent_group.children.remove(name);
                hierarchy_event(
                    parent,
                    parent_group,
                    name,
                    &group,
                    Operation::Removed,
                    events,
                );
            }
            for (thing_name, membership_id) in &group.members {
                let thing = self
                    .things
                    .get_mut(thing_name)
                    .expect("existing member thing");
                thing.groups.remove(name);
                membership_event(
                    name,
                    &group,
                    thing_name,
                    thing,
                    *membership_id,
                    Operation::Removed,
                    events,
                );
            }
        }
        Ok(Response::empty(200))
    }

    fn group_event(
        &self,
        name: &str,
        group: &Group,
        operation: Operation,
        events: &mut Emitter<'_, '_>,
    ) {
        events.emit(EventType::ThingGroup, operation, |r| {
            let mut ancestors = Vec::new();
            if let Some(parent) = group.parent.as_deref() {
                ancestors.extend(std::iter::once(parent).chain(self.parents(parent)).map(|ancestor| {
                    json!({"groupArn": arn(r, "thinggroup", ancestor), "groupId": self.groups[ancestor].id})
                }));
                ancestors.reverse();
            }
            (format!("thingGroup/{name}"), json!({
                "accountId": r.account,
                "thingGroupId": group.id,
                "thingGroupName": name,
                "versionNumber": group.version,
                "parentGroupName": group.parent,
                "parentGroupId": group.parent.as_ref().map(|parent| self.groups[parent].id.as_str()),
                "description": group.description,
                "rootToParentThingGroups": ancestors,
                "attributes": group.attributes,
                "dynamicGroupMappingId": null,
            }))
        });
    }

    pub(super) fn list_groups(&self, r: &Request) -> Result<Response> {
        let parent = query(r, "parentGroup");
        let group = parent
            .map(|parent| self.require_group(parent, "parentGroup"))
            .transpose()?;
        let prefix = query(r, "namePrefixFilter");
        if let Some(prefix) = prefix {
            check_name(prefix, "namePrefixFilter")?;
        }
        let recursive = query_bool(r, "recursive")?;
        let page = Page::read(r)?;
        let start = page.start_with_prefix(prefix);
        let children = if recursive {
            parent
                .and_then(|parent| self.descendants.get(parent))
                .map(|index| &index.groups)
        } else {
            group.map(|group| &group.children)
        };
        let children = children
            .into_iter()
            .flat_map(|children| children.range::<str, _>((start, Unbounded)))
            .map(String::as_str);
        let roots = parent
            .is_none()
            .then(|| self.groups.range::<str, _>((start, Unbounded)))
            .into_iter()
            .flatten()
            .map(|(name, _)| name.as_str());
        let groups = children
            .chain(roots)
            .take_while(|name| prefix.is_none_or(|prefix| name.starts_with(prefix)));
        Ok(
            page.response("thingGroups", groups.map(|name| (name, ())), |name, ()| {
                group_entry(r, name)
            }),
        )
    }

    pub(super) fn list_groups_for_thing(&self, r: &Request, thing_name: &str) -> Result<Response> {
        check_name(thing_name, "thingName")?;
        let thing = self
            .things
            .get(thing_name)
            .ok_or_else(|| not_found("Thing", thing_name))?;
        let page = Page::read(r)?;
        let groups = thing.groups.range::<str, _>((page.start(), Unbounded));
        Ok(page.response(
            "thingGroups",
            groups.map(|name| (name.as_str(), ())),
            |name, ()| group_entry(r, name),
        ))
    }

    pub(super) fn list_things_in_group(&self, r: &Request, group_name: &str) -> Result<Response> {
        self.require_group(group_name, "thingGroupName")?;
        let recursive = query_bool(r, "recursive")?;
        let page = Page::read(r)?;
        let things = self.group_members(group_name, recursive, page.start());
        Ok(
            page.response("things", things.map(|name| (name, ())), |name, ()| {
                json!(name)
            }),
        )
    }

    pub(super) fn group_members<'a>(
        &'a self,
        group_name: &str,
        recursive: bool,
        after: Bound<&str>,
    ) -> impl Iterator<Item = &'a str> + use<'a> {
        let direct = (!recursive)
            .then(|| self.groups.get(group_name))
            .flatten()
            .map(|group| group.members.range::<str, _>((after, Unbounded)))
            .into_iter()
            .flatten()
            .map(|(name, _)| name.as_str());
        let descendants = recursive
            .then(|| self.descendants.get(group_name))
            .flatten()
            .map(|index| index.members.range::<str, _>((after, Unbounded)))
            .into_iter()
            .flatten()
            .map(AsRef::as_ref);
        direct.chain(descendants)
    }

    pub(super) fn change_group_membership(
        &mut self,
        r: &Request,
        add: bool,
        events: &mut Emitter<'_, '_>,
    ) -> Result<Response> {
        let input: ChangeMembership = body(r)?;
        let thing = resolve_name(
            r,
            input.thing_name.as_deref(),
            input.thing_arn.as_deref(),
            "thing",
            "thingName",
        )?;
        let group = resolve_name(
            r,
            input.thing_group_name.as_deref(),
            input.thing_group_arn.as_deref(),
            "thinggroup",
            "thingGroupName",
        )?;
        self.set_memberships(thing, add.then_some(group), (!add).then_some(group), events)
    }

    pub(super) fn update_group_memberships(
        &mut self,
        r: &Request,
        events: &mut Emitter<'_, '_>,
    ) -> Result<Response> {
        let input: UpdateMemberships = body(r)?;
        if input.thing_groups_to_add.len() > MAX_GROUPS_PER_THING
            || input.thing_groups_to_remove.len() > MAX_GROUPS_PER_THING
        {
            return Err(quota_error(
                "At most ten groups can be added or removed at a time",
            ));
        }
        self.set_memberships(
            &input.thing_name,
            input.thing_groups_to_add.iter().map(String::as_str),
            input.thing_groups_to_remove.iter().map(String::as_str),
            events,
        )
    }

    fn set_memberships<'a>(
        &mut self,
        thing_name: &str,
        add: impl IntoIterator<Item = &'a str>,
        remove: impl IntoIterator<Item = &'a str>,
        events: &mut Emitter<'_, '_>,
    ) -> Result<Response> {
        check_name(thing_name, "thingName")?;
        let thing = self
            .things
            .get(thing_name)
            .ok_or_else(|| not_found("Thing", thing_name))?;
        let add: BTreeSet<_> = add.into_iter().collect();
        let remove: BTreeSet<_> = remove.into_iter().collect();
        for name in add.iter().chain(&remove) {
            self.require_group(name, "thingGroupName")?;
        }
        for name in &add {
            let group = &self.groups[*name];
            if !thing.groups.contains(*name) && group.members.len() >= MAX_DIRECT_GROUP_MEMBERS {
                return Err(quota_error(
                    "Registry direct thing group membership quota exceeded",
                ));
            }
        }
        // Validate the final memberships before changing any of them. This allows an
        // atomic move between groups within the same hierarchy.
        if !add.is_disjoint(&remove) {
            return Err(invalid(
                "A thing group cannot be added and removed in the same request",
            ));
        }
        let remaining = thing
            .groups
            .iter()
            .map(String::as_str)
            .filter(|name| !remove.contains(name) && !add.contains(name));
        let mut roots = BTreeSet::new();
        for name in remaining.chain(add.iter().copied()) {
            if roots.len() == MAX_GROUPS_PER_THING {
                return Err(invalid("A thing can belong to at most ten thing groups"));
            }
            if !roots.insert(self.parents(name).last().unwrap_or(name)) {
                return Err(invalid(
                    "A thing cannot belong to two groups in the same hierarchy",
                ));
            }
        }
        let thing = self
            .things
            .get_mut(thing_name)
            .expect("thing already checked");
        for name in remove {
            if thing.groups.remove(name) {
                let group = self.groups.get_mut(name).expect("validated thing group");
                let membership_id = group
                    .members
                    .remove(thing_name)
                    .expect("existing membership");
                membership_event(
                    name,
                    group,
                    thing_name,
                    thing,
                    membership_id,
                    Operation::Removed,
                    events,
                );
                change_indexed_membership(
                    &self.groups,
                    &mut self.descendants,
                    name,
                    thing_name,
                    false,
                );
            }
        }
        for name in add {
            if !thing.groups.contains(name) {
                thing.groups.insert(name.to_owned());
                let group = self.groups.get_mut(name).expect("validated thing group");
                let membership_id = events::derived_id(
                    b"mqx-iot-membership-v1",
                    &events.request.nonce,
                    &[&thing.id, &group.id],
                );
                group.members.insert(thing_name.to_owned(), membership_id);
                membership_event(
                    name,
                    group,
                    thing_name,
                    thing,
                    membership_id,
                    Operation::Added,
                    events,
                );
                change_indexed_membership(
                    &self.groups,
                    &mut self.descendants,
                    name,
                    thing_name,
                    true,
                );
            }
        }
        Ok(Response::empty(200))
    }

    pub(super) fn remove_thing_memberships(
        &mut self,
        thing_name: &str,
        thing: &things::Thing,
        mut events: Option<&mut Emitter<'_, '_>>,
    ) {
        for name in &thing.groups {
            let group = self.groups.get_mut(name).expect("existing thing group");
            let membership_id = group
                .members
                .remove(thing_name)
                .expect("existing membership");
            if let Some(output) = events.as_deref_mut() {
                membership_event(
                    name,
                    group,
                    thing_name,
                    thing,
                    membership_id,
                    Operation::Removed,
                    output,
                );
            }
            change_indexed_membership(&self.groups, &mut self.descendants, name, thing_name, false);
        }
    }

    fn require_group(&self, name: &str, field: &str) -> Result<&Group> {
        check_name(name, field)?;
        self.groups
            .get(name)
            .ok_or_else(|| not_found("Thing group", name))
    }

    fn parents<'a>(&'a self, group: &str) -> impl Iterator<Item = &'a str> + use<'a> {
        parents(&self.groups, group)
    }

    pub(crate) fn group_ancestors(&self, group: &str) -> Option<Vec<&str>> {
        self.has_group(group).then(|| {
            let mut names: Vec<_> = self.parents(group).collect();
            names.reverse();
            names
        })
    }

    pub(crate) fn thing_groups<'a>(
        &'a self,
        thing: &str,
    ) -> impl Iterator<Item = &'a str> + use<'a> {
        self.things
            .get(thing)
            .into_iter()
            .flat_map(|thing| &thing.groups)
            .flat_map(move |name| std::iter::once(name.as_str()).chain(self.parents(name)))
    }

    pub(crate) fn nearest_group_setting<T: Ord>(
        &self,
        thing: &str,
        mut value: impl FnMut(&str) -> Option<T>,
    ) -> Option<T> {
        self.things
            .get(thing)?
            .groups
            .iter()
            .filter_map(|group| {
                std::iter::once(group.as_str())
                    .chain(self.parents(group))
                    .find_map(&mut value)
            })
            .max()
    }
}

fn hierarchy_event(
    parent_name: &str,
    parent: &Group,
    child_name: &str,
    child: &Group,
    operation: Operation,
    events: &mut Emitter<'_, '_>,
) {
    events.emit(EventType::ThingGroupHierarchy, operation, |r| {
        (
            format!("thingGroupHierarchy/thingGroup/{parent_name}/childThingGroup/{child_name}"),
            json!({
                "accountId": r.account,
                "thingGroupId": parent.id,
                "thingGroupName": parent_name,
                "childGroupId": child.id,
                "childGroupName": child_name,
            }),
        )
    });
}

fn membership_event(
    group_name: &str,
    group: &Group,
    thing_name: &str,
    thing: &things::Thing,
    membership_id: uuid::Uuid,
    operation: Operation,
    events: &mut Emitter<'_, '_>,
) {
    events.emit(EventType::ThingGroupMembership, operation, |r| {
        (
            format!("thingGroupMembership/thingGroup/{group_name}/thing/{thing_name}"),
            json!({
                "accountId": r.account,
                "groupArn": arn(r, "thinggroup", group_name),
                "groupId": group.id,
                "thingArn": arn(r, "thing", thing_name),
                "thingId": thing.id,
                "membershipId": membership_id,
            }),
        )
    });
}

fn group_entry(r: &Request, name: &str) -> Value {
    json!({"groupName": name, "groupArn": arn(r, "thinggroup", name)})
}
