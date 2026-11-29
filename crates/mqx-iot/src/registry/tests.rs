use super::*;

mod billing_groups;

const NOW: u64 = 1_730_000_000;

fn request(method: &str, path: &str, query: &[(&str, &str)], input: Value, now: u64) -> Request {
    let path: Vec<_> = path
        .trim_start_matches('/')
        .split('/')
        .map(str::to_owned)
        .collect();
    let now_bytes = now.to_be_bytes();
    let n = events::derived_id(
        b"registry-test",
        &[0; 16],
        &[method, &path.join("/"), &hex::encode(now_bytes)],
    );
    let nonce = *n.as_bytes();
    Request {
        action: action(method, &path)
            .or_else(|| events::action(method, &path))
            .expect("IoT route")
            .into(),
        path,
        query: query
            .iter()
            .map(|&(key, value)| (key.into(), value.into()))
            .collect(),
        body: if input.is_null() {
            Vec::new()
        } else {
            input.to_string().into_bytes()
        },
        now,
        nonce,
        region: "us-east-1".into(),
        account: "123456789012".into(),
        mqtt: false,
    }
}

fn invoke(
    store: &mut Store,
    method: &str,
    path: &str,
    query: &[(&str, &str)],
    input: Value,
) -> Response {
    apply_quietly(store, &request(method, path, query, input, NOW))
}

fn apply_quietly(store: &mut Store, request: &Request) -> Response {
    let mut output = Vec::new();
    let response = store.apply(request, &events::Store::default(), &mut output);
    assert!(output.is_empty());
    response
}

fn decode(response: &Response) -> Value {
    serde_json::from_slice(&response.body).unwrap()
}

fn ok(response: Response) -> Value {
    assert_eq!(response.status, 200, "{response:?}");
    if response.body.is_empty() {
        Value::Null
    } else {
        decode(&response)
    }
}

fn error(response: &Response, status: u16, kind: &str) -> Value {
    assert_eq!(response.status, status, "{response:?}");
    assert_eq!(
        response.headers.get("x-amzn-errortype").map(String::as_str),
        Some(kind)
    );
    let value = decode(response);
    assert!(!value["message"].as_str().unwrap().is_empty());
    value
}

#[test]
fn routes_match_the_sdk_control_plane_without_matching_other_services() {
    let routes = [
        ("POST", "/things/a:b", "CreateThing"),
        ("GET", "/things/a:b", "DescribeThing"),
        ("PATCH", "/things/a:b", "UpdateThing"),
        ("DELETE", "/things/a:b", "DeleteThing"),
        ("GET", "/things", "ListThings"),
        ("GET", "/things/a:b/thing-groups", "ListThingGroupsForThing"),
        ("POST", "/thing-types/a:b", "CreateThingType"),
        ("GET", "/thing-types/a:b", "DescribeThingType"),
        ("PATCH", "/thing-types/a:b", "UpdateThingType"),
        ("DELETE", "/thing-types/a:b", "DeleteThingType"),
        ("GET", "/thing-types", "ListThingTypes"),
        ("POST", "/thing-types/a:b/deprecate", "DeprecateThingType"),
        ("POST", "/thing-groups/a:b", "CreateThingGroup"),
        ("GET", "/thing-groups/a:b", "DescribeThingGroup"),
        ("PATCH", "/thing-groups/a:b", "UpdateThingGroup"),
        ("DELETE", "/thing-groups/a:b", "DeleteThingGroup"),
        ("GET", "/thing-groups", "ListThingGroups"),
        ("GET", "/thing-groups/a:b/things", "ListThingsInThingGroup"),
        (
            "PUT",
            "/thing-groups/addThingToThingGroup",
            "AddThingToThingGroup",
        ),
        (
            "PUT",
            "/thing-groups/removeThingFromThingGroup",
            "RemoveThingFromThingGroup",
        ),
        (
            "PUT",
            "/thing-groups/updateThingGroupsForThing",
            "UpdateThingGroupsForThing",
        ),
        ("POST", "/billing-groups/a:b", "CreateBillingGroup"),
        ("GET", "/billing-groups/a:b", "DescribeBillingGroup"),
        ("PATCH", "/billing-groups/a:b", "UpdateBillingGroup"),
        ("DELETE", "/billing-groups/a:b", "DeleteBillingGroup"),
        ("GET", "/billing-groups", "ListBillingGroups"),
        (
            "GET",
            "/billing-groups/a:b/things",
            "ListThingsInBillingGroup",
        ),
        (
            "PUT",
            "/billing-groups/addThingToBillingGroup",
            "AddThingToBillingGroup",
        ),
        (
            "PUT",
            "/billing-groups/removeThingFromBillingGroup",
            "RemoveThingFromBillingGroup",
        ),
        ("GET", "/tags", "ListTagsForResource"),
        ("POST", "/tags", "TagResource"),
        ("POST", "/untag", "UntagResource"),
    ];
    for (method, path, expected) in routes {
        assert_eq!(
            request(method, path, &[], Value::Null, NOW).action,
            expected
        );
    }
    for (method, path) in [
        ("GET", &["things", "thing", "shadow"][..]),
        ("PUT", &["things", "thing", "principals"]),
        ("GET", &["policies", "a"]),
        ("GET", &["thing-groups", "a", "things", "extra"]),
    ] {
        let path: Vec<_> = path.iter().map(|s| (*s).to_owned()).collect();
        assert_eq!(action(method, &path), None);
    }
    assert_eq!(
        action(
            "GET",
            &["thing-groups".into(), "addThingToThingGroup".into()]
        ),
        Some("DescribeThingGroup")
    );
}

#[test]
fn thing_creation_is_idempotent_and_versions_guard_edits_and_deletes() {
    let mut store = Store::default();
    let path = "/things/dev:42";
    let config =
        json!({"attributePayload":{"attributes":{"model":"t1","power":"25","color":"blue"}}});
    let created = ok(invoke(&mut store, "POST", path, &[], config.clone()));
    assert_eq!(
        created["thingArn"],
        "arn:aws:iot:us-east-1:123456789012:thing/dev:42"
    );
    assert_eq!(created["thingName"], "dev:42");
    assert!(uuid::Uuid::parse_str(created["thingId"].as_str().unwrap()).is_ok());
    assert_eq!(store.thing_id("dev:42"), created["thingId"].as_str());
    assert_eq!(ok(invoke(&mut store, "POST", path, &[], config)), created);

    let conflict = error(
        &invoke(&mut store, "POST", path, &[], json!({})),
        409,
        "ResourceAlreadyExistsException",
    );
    assert_eq!(conflict["resourceArn"], created["thingArn"]);
    assert_eq!(conflict["resourceId"], created["thingId"]);
    let describe = ok(invoke(&mut store, "GET", path, &[], Value::Null));
    assert_eq!(describe["version"], 1);
    assert_eq!(describe["defaultClientId"], "dev:42");
    assert_eq!(describe["thingId"], created["thingId"]);
    assert!(describe.get("thingTypeName").is_none());
    assert!(!store.has_thing("missing"));
    assert!(store.has_thing("dev:42"));

    let update = json!({"expectedVersion":1,"attributePayload":{"merge":true,"attributes":{"color":"","serial":"X[7]"}}});
    assert_eq!(
        ok(invoke(&mut store, "PATCH", path, &[], update.clone())),
        Value::Null
    );
    error(
        &invoke(&mut store, "PATCH", path, &[], update),
        409,
        "VersionConflictException",
    );
    error(
        &invoke(
            &mut store,
            "PATCH",
            path,
            &[],
            json!({"attributePayload":{"merge":true,"attributes":{"fourth":"bad"}}}),
        ),
        400,
        "InvalidRequestException",
    );
    let describe = ok(invoke(&mut store, "GET", path, &[], Value::Null));
    assert_eq!(describe["version"], 2);
    assert_eq!(
        describe["attributes"],
        json!({"model":"t1","power":"25","serial":"X[7]"})
    );

    ok(invoke(
        &mut store,
        "PATCH",
        path,
        &[],
        json!({"expectedVersion":2,"attributePayload":{"attributes":{"new":"only"}}}),
    ));
    assert_eq!(
        ok(invoke(&mut store, "GET", path, &[], Value::Null))["attributes"],
        json!({"new":"only"})
    );
    error(
        &invoke(
            &mut store,
            "DELETE",
            path,
            &[("expectedVersion", "2")],
            Value::Null,
        ),
        409,
        "VersionConflictException",
    );
    ok(invoke(
        &mut store,
        "DELETE",
        path,
        &[("expectedVersion", "3")],
        Value::Null,
    ));
    ok(invoke(&mut store, "DELETE", path, &[], Value::Null));
    assert_eq!(store.thing_id("dev:42"), None);
    error(
        &invoke(&mut store, "GET", path, &[], Value::Null),
        404,
        "ResourceNotFoundException",
    );
}

#[test]
fn invalid_inputs_and_missing_references_do_not_create_things() {
    let mut store = Store::default();
    for (path, value) in [
        ("/things/not.valid", json!({})),
        (
            "/things/device",
            json!({"attributePayload":{"attributes":{"white space":"value"}}}),
        ),
        (
            "/things/device",
            json!({"attributePayload":{"attributes":{"valid":" "}}}),
        ),
        (
            "/things/device",
            json!({"attributePayload":{"attributes":{"valid":"x".repeat(801)}}}),
        ),
        (
            "/things/device",
            json!({"attributePayload":{"attributes":{"a":"a","b":"b","c":"c","d":"d"}}}),
        ),
        ("/things/device", json!({"attributePayload":{"merge":true}})),
        ("/things/device", json!([])),
    ] {
        error(
            &invoke(&mut store, "POST", path, &[], value),
            400,
            "InvalidRequestException",
        );
    }
    error(
        &invoke(
            &mut store,
            "POST",
            "/things/device",
            &[],
            json!({"thingTypeName":"missing"}),
        ),
        404,
        "ResourceNotFoundException",
    );
    ok(invoke(
        &mut store,
        "POST",
        "/thing-groups/group",
        &[],
        Value::Null,
    ));
    error(
        &invoke(
            &mut store,
            "POST",
            "/things/device",
            &[],
            json!({"billingGroupName":"group"}),
        ),
        404,
        "ResourceNotFoundException",
    );
    assert_eq!(
        ok(invoke(&mut store, "GET", "/things", &[], Value::Null)),
        json!({"things":[]})
    );
}

#[test]
fn keyset_tokens_survive_deletion_and_are_bound_to_the_filters_and_route() {
    let mut store = Store::default();
    let long_name = "a".repeat(128);
    for (name, color) in [
        (&*long_name, "navy"),
        ("beta", "navy-blue"),
        ("gamma", "navy-green"),
        ("excluded", "red"),
    ] {
        ok(invoke(
            &mut store,
            "POST",
            &format!("/things/{name}"),
            &[],
            json!({"attributePayload":{"attributes":{"color":color}}}),
        ));
    }
    let filter = [
        ("attributeName", "color"),
        ("attributeValue", "navy"),
        ("usePrefixAttributeValue", "true"),
    ];
    let mut first_query = filter.to_vec();
    first_query.push(("maxResults", "1"));
    let first = ok(invoke(
        &mut store,
        "GET",
        "/things",
        &first_query,
        Value::Null,
    ));
    assert_eq!(first["things"][0]["thingName"], long_name);
    assert!(first["things"][0].get("thingId").is_none());
    let next = first["nextToken"].as_str().unwrap();
    ok(invoke(
        &mut store,
        "DELETE",
        &format!("/things/{long_name}"),
        &[],
        Value::Null,
    ));

    let mut next_query = filter.to_vec();
    next_query.extend([("maxResults", "2"), ("nextToken", next)]);
    let second = ok(invoke(
        &mut store,
        "GET",
        "/things",
        &next_query,
        Value::Null,
    ));
    assert_eq!(second["things"][0]["thingName"], "beta");
    assert_eq!(second["things"][1]["thingName"], "gamma");
    assert!(second.get("nextToken").is_none());
    let snapshot = rmp_serde::to_vec(&store).unwrap();
    let mut restored: Store = rmp_serde::from_slice(&snapshot).unwrap();
    assert_eq!(restored.things_by_attribute, store.things_by_attribute);
    assert_eq!(
        ok(invoke(
            &mut restored,
            "GET",
            "/things",
            &next_query,
            Value::Null
        )),
        second,
    );
    ok(invoke(
        &mut restored,
        "PATCH",
        "/things/beta",
        &[],
        json!({"attributePayload":{"attributes":{"color":"red"}}}),
    ));
    for (color, names) in [
        ("navy-blue", json!([])),
        ("red", json!(["beta", "excluded"])),
    ] {
        let found = ok(invoke(
            &mut restored,
            "GET",
            "/things",
            &[("attributeName", "color"), ("attributeValue", color)],
            Value::Null,
        ));
        let entries: Vec<_> = found["things"]
            .as_array()
            .unwrap()
            .iter()
            .map(|thing| &thing["thingName"])
            .collect();
        assert_eq!(json!(entries), names);
    }
    error(
        &invoke(
            &mut store,
            "GET",
            "/things",
            &[("nextToken", next)],
            Value::Null,
        ),
        400,
        "InvalidRequestException",
    );
    error(
        &invoke(&mut store, "GET", "/thing-types", &next_query, Value::Null),
        400,
        "InvalidRequestException",
    );
    error(
        &invoke(
            &mut store,
            "GET",
            "/things",
            &[("maxResults", "251")],
            Value::Null,
        ),
        400,
        "InvalidRequestException",
    );
    error(
        &invoke(
            &mut store,
            "GET",
            "/things",
            &[("nextToken", "!malformed!")],
            Value::Null,
        ),
        400,
        "InvalidRequestException",
    );
}

#[test]
fn thing_type_search_and_deprecation_follow_registry_rules() {
    let mut store = Store::default();
    let path = "/thing-types/meter";
    let config = json!({"thingTypeProperties":{"searchableAttributes":["site"],"thingTypeDescription":"Meter type"}});
    let created = ok(invoke(&mut store, "POST", path, &[], config.clone()));
    assert_eq!(
        created["thingTypeArn"],
        "arn:aws:iot:us-east-1:123456789012:thingtype/meter"
    );
    assert_eq!(ok(invoke(&mut store, "POST", path, &[], config)), created);
    let other = ok(invoke(
        &mut store,
        "POST",
        "/thing-types/second",
        &[],
        Value::Null,
    ));
    assert_eq!(other["thingTypeName"], "second");
    let listed = ok(invoke(
        &mut store,
        "GET",
        "/thing-types",
        &[("thingTypeName", "meter")],
        Value::Null,
    ));
    assert_eq!(listed["thingTypes"].as_array().unwrap().len(), 1);
    assert_eq!(
        listed["thingTypes"][0]["thingTypeMetadata"],
        json!({"creationDate":NOW,"deprecated":false})
    );
    assert!(listed["thingTypes"][0].get("thingTypeId").is_none());

    error(
        &invoke(
            &mut store,
            "PATCH",
            path,
            &[],
            json!({"thingTypeProperties":{"searchableAttributes":[]}}),
        ),
        400,
        "InvalidRequestException",
    );
    let configuration = json!({"propagatingAttributes":[{"connectionAttribute":"iot:ClientId","userPropertyKey":"iot:ClientId"},{"thingAttribute":"site","userPropertyKey":"site"}]});
    let requested = json!({"thingTypeProperties":{"mqtt5Configuration":configuration}});
    let rejected = error(
        &invoke(&mut store, "PATCH", path, &[], requested.clone()),
        400,
        "InvalidRequestException",
    );
    assert_eq!(
        rejected["message"],
        "MQTT 5 message enrichment is not supported"
    );
    error(
        &invoke(&mut store, "POST", "/thing-types/enriched", &[], requested),
        400,
        "InvalidRequestException",
    );
    error(
        &invoke(&mut store, "GET", "/thing-types/enriched", &[], Value::Null),
        404,
        "ResourceNotFoundException",
    );
    ok(invoke(
        &mut store,
        "PATCH",
        path,
        &[],
        json!({"thingTypeProperties":{"mqtt5Configuration":{"propagatingAttributes":[]}}}),
    ));
    let props = ok(invoke(&mut store, "GET", path, &[], Value::Null));
    assert!(
        props["thingTypeProperties"]
            .get("mqtt5Configuration")
            .is_none()
    );

    ok(invoke(
        &mut store,
        "POST",
        "/things/first",
        &[],
        json!({"thingTypeName":"meter","attributePayload":{"attributes":{"site":"C27","build":"B7","field":"3","extra":"yes"}}}),
    ));
    for (key, value, count) in [("site", "C27", 1), ("build", "B7", 0)] {
        let found = ok(invoke(
            &mut store,
            "GET",
            "/things",
            &[
                ("attributeName", key),
                ("attributeValue", value),
                ("thingTypeName", "meter"),
            ],
            Value::Null,
        ));
        assert_eq!(found["things"].as_array().unwrap().len(), count);
    }
    let query = request(
        "GET",
        "/things",
        &[("thingTypeName", "meter")],
        Value::Null,
        NOW,
    );
    let snapshot = rmp_serde::to_vec(&store).unwrap();
    let mut restored: Store = rmp_serde::from_slice(&snapshot).unwrap();
    assert_eq!(restored.things_by_type, store.things_by_type);
    assert_eq!(
        apply_quietly(&mut restored, &query),
        apply_quietly(&mut store, &query),
    );
    error(
        &invoke(&mut store, "DELETE", path, &[], Value::Null),
        400,
        "InvalidRequestException",
    );
    let deprecate = "/thing-types/meter/deprecate";
    ok(invoke(&mut store, "POST", deprecate, &[], Value::Null));
    let existing = ok(invoke(&mut store, "GET", path, &[], Value::Null));
    assert_eq!(
        existing["thingTypeMetadata"],
        json!({"creationDate":NOW,"deprecated":true,"deprecationDate":NOW})
    );
    error(
        &invoke(
            &mut store,
            "POST",
            "/things/blocked",
            &[],
            json!({"thingTypeName":"meter"}),
        ),
        400,
        "InvalidRequestException",
    );
    let too_early = request("DELETE", path, &[], Value::Null, NOW + 299);
    let eligible = request("DELETE", path, &[], Value::Null, NOW + 300);
    error(
        &apply_quietly(&mut store, &eligible),
        400,
        "InvalidRequestException",
    );
    error(
        &invoke(
            &mut store,
            "PATCH",
            "/things/first",
            &[],
            json!({"removeThingType":true}),
        ),
        400,
        "InvalidRequestException",
    );
    ok(invoke(
        &mut store,
        "PATCH",
        "/things/first",
        &[],
        json!({"removeThingType":true,"attributePayload":{"merge":true,"attributes":{"extra":""}}}),
    ));
    assert!(store.things_by_type.is_empty());
    assert_eq!(ok(apply_quietly(&mut store, &query))["things"], json!([]));
    error(
        &apply_quietly(&mut store, &too_early),
        400,
        "InvalidRequestException",
    );
    ok(apply_quietly(&mut store, &eligible));
    error(
        &invoke(&mut store, "GET", path, &[], Value::Null),
        404,
        "ResourceNotFoundException",
    );

    ok(invoke(
        &mut store,
        "POST",
        "/thing-types/second/deprecate",
        &[],
        Value::Null,
    ));
    ok(invoke(
        &mut store,
        "POST",
        "/thing-types/second/deprecate",
        &[],
        json!({"undoDeprecate":true}),
    ));
    ok(invoke(
        &mut store,
        "PATCH",
        "/things/first",
        &[],
        json!({"thingTypeName":"second"}),
    ));
}

#[test]
fn hierarchy_and_membership_updates_are_atomic_and_distinguish_direct_from_inherited() {
    let mut store = Store::default();
    for (group, parent) in [
        ("root", None),
        ("middle", Some("root")),
        ("child", Some("middle")),
        ("sibling", Some("root")),
    ] {
        let input = parent.map_or(Value::Null, |name| json!({"parentGroupName":name}));
        ok(invoke(
            &mut store,
            "POST",
            &format!("/thing-groups/{group}"),
            &[],
            input,
        ));
    }
    assert!(store.has_group("middle"));
    assert_eq!(store.group_ancestors("child"), Some(vec!["root", "middle"]));
    assert_eq!(store.group_ancestors("absent"), None);
    let describe = ok(invoke(
        &mut store,
        "GET",
        "/thing-groups/child",
        &[],
        Value::Null,
    ));
    assert_eq!(describe["version"], 1);
    assert_eq!(describe["thingGroupMetadata"]["creationDate"], NOW);
    assert_eq!(describe["thingGroupMetadata"]["parentGroupName"], "middle");
    assert_eq!(
        describe["thingGroupMetadata"]["rootToParentThingGroups"][0]["groupName"],
        "root"
    );
    assert_eq!(
        describe["thingGroupMetadata"]["rootToParentThingGroups"][1]["groupArn"],
        "arn:aws:iot:us-east-1:123456789012:thinggroup/middle"
    );
    let page = ok(invoke(
        &mut store,
        "GET",
        "/thing-groups",
        &[
            ("parentGroup", "root"),
            ("recursive", "true"),
            ("namePrefixFilter", "chi"),
        ],
        Value::Null,
    ));
    assert_eq!(page["thingGroups"].as_array().unwrap().len(), 1);
    assert_eq!(page["thingGroups"][0]["groupName"], "child");
    error(
        &invoke(
            &mut store,
            "POST",
            "/thing-groups/orphan",
            &[],
            json!({"parentGroupName":"missing"}),
        ),
        400,
        "InvalidRequestException",
    );
    error(
        &invoke(&mut store, "DELETE", "/thing-groups/root", &[], Value::Null),
        400,
        "InvalidRequestException",
    );
    ok(invoke(
        &mut store,
        "POST",
        "/things/device",
        &[],
        Value::Null,
    ));

    let add = "/thing-groups/addThingToThingGroup";
    error(
        &invoke(
            &mut store,
            "PUT",
            add,
            &[],
            json!({"thingName":"device","thingGroupArn":"arn:aws:iot:us-west-2:123456789012:thinggroup/child"}),
        ),
        400,
        "InvalidRequestException",
    );
    let membership = json!({"thingArn":"arn:aws:iot:us-east-1:123456789012:thing/device","thingGroupName":"child"});
    ok(invoke(&mut store, "PUT", add, &[], membership.clone()));
    ok(invoke(&mut store, "PUT", add, &[], membership));
    assert_eq!(
        store.thing_groups("device").collect::<Vec<_>>(),
        vec!["child", "middle", "root"]
    );
    let direct = ok(invoke(
        &mut store,
        "GET",
        "/things/device/thing-groups",
        &[],
        Value::Null,
    ));
    assert_eq!(direct["thingGroups"].as_array().unwrap().len(), 1);
    assert_eq!(direct["thingGroups"][0]["groupName"], "child");
    assert_eq!(
        ok(invoke(
            &mut store,
            "GET",
            "/thing-groups/root/things",
            &[],
            Value::Null
        ))["things"],
        json!([])
    );
    assert_eq!(
        ok(invoke(
            &mut store,
            "GET",
            "/thing-groups/root/things",
            &[("recursive", "true")],
            Value::Null
        ))["things"],
        json!(["device"])
    );
    assert_eq!(
        store.recursive_group_members("root", 1),
        Some(vec!["device".to_owned()])
    );
    assert_eq!(
        store.recursive_group_members("sibling", 1),
        Some(Vec::<String>::new())
    );
    assert_eq!(store.recursive_group_members("missing", 1), None);
    error(
        &invoke(
            &mut store,
            "PUT",
            add,
            &[],
            json!({"thingName":"device","thingGroupName":"sibling"}),
        ),
        400,
        "InvalidRequestException",
    );

    let bulk = "/thing-groups/updateThingGroupsForThing";
    error(
        &invoke(
            &mut store,
            "PUT",
            bulk,
            &[],
            json!({"thingName":"device","thingGroupsToAdd":["sibling","missing"],"thingGroupsToRemove":["child"]}),
        ),
        404,
        "ResourceNotFoundException",
    );
    assert_eq!(
        store.thing_groups("device").collect::<Vec<_>>(),
        vec!["child", "middle", "root"]
    );
    ok(invoke(
        &mut store,
        "PUT",
        bulk,
        &[],
        json!({"thingName":"device","thingGroupsToAdd":["sibling"],"thingGroupsToRemove":["child"]}),
    ));
    assert!(store.thing_groups("device").eq(["sibling", "root"]));
    ok(invoke(
        &mut store,
        "PUT",
        "/thing-groups/removeThingFromThingGroup",
        &[],
        json!({"thingName":"device","thingGroupName":"sibling"}),
    ));
    assert_eq!(store.thing_groups("device").next(), None);
    ok(invoke(
        &mut store,
        "PUT",
        add,
        &[],
        json!({"thingName":"device","thingGroupName":"child"}),
    ));
    ok(invoke(
        &mut store,
        "DELETE",
        "/thing-groups/child",
        &[("expectedVersion", "1")],
        Value::Null,
    ));
    assert!(store.has_thing("device"));
    assert_eq!(store.thing_groups("device").next(), None);

    for thing in ["second", "first"] {
        ok(invoke(
            &mut store,
            "POST",
            &format!("/things/{thing}"),
            &[],
            Value::Null,
        ));
        ok(invoke(
            &mut store,
            "PUT",
            add,
            &[],
            json!({"thingName":thing,"thingGroupName":"middle"}),
        ));
    }
    assert_eq!(
        store.recursive_group_members("root", 0),
        Some(vec!["first".to_owned()])
    );
    assert_eq!(
        store.recursive_group_members("root", 1),
        Some(vec!["first".to_owned(), "second".to_owned()])
    );
    let snapshot = rmp_serde::to_vec(&store).unwrap();
    let restored: Store = rmp_serde::from_slice(&snapshot).unwrap();
    assert_eq!(rmp_serde::to_vec(&restored).unwrap(), snapshot);
    assert_eq!(restored.descendants, store.descendants);
    for mut state in [store, restored] {
        let page = [("recursive", "true"), ("maxResults", "1")];
        let listing = "/thing-groups/root/things";
        let first = ok(invoke(&mut state, "GET", listing, &page, Value::Null));
        assert_eq!(first["things"], json!(["first"]));
        ok(invoke(
            &mut state,
            "DELETE",
            "/things/first",
            &[],
            Value::Null,
        ));
        let next = [
            page[0],
            page[1],
            ("nextToken", first["nextToken"].as_str().unwrap()),
        ];
        let last = ok(invoke(&mut state, "GET", listing, &next, Value::Null));
        assert_eq!(last["things"], json!(["second"]));
        assert!(last.get("nextToken").is_none());
    }
}

#[test]
fn tag_and_group_properties_persist_through_named_messagepack_snapshot_and_replay() {
    let mut store = Store::default();
    let group = "/thing-groups/g";
    let thing_type = "/thing-types/meter";
    let group_arn = "arn:aws:iot:us-east-1:123456789012:thinggroup/g";
    let type_arn = "arn:aws:iot:us-east-1:123456789012:thingtype/meter";
    let create_type = request(
        "POST",
        thing_type,
        &[],
        json!({"tags":[{"Key":"owner","Value":"factory"}]}),
        NOW,
    );
    ok(apply_quietly(&mut store, &create_type));
    ok(invoke(
        &mut store,
        "POST",
        group,
        &[],
        json!({"thingGroupProperties":{"thingGroupDescription":"Plant group","attributePayload":{"attributes":{"line":"7"}}}}),
    ));
    ok(invoke(
        &mut store,
        "POST",
        "/tags",
        &[],
        json!({"resourceArn":group_arn,"tags":[{"Key":"team","Value":"ops"},{"Key":"empty"}]}),
    ));
    ok(invoke(
        &mut store,
        "POST",
        "/tags",
        &[],
        json!({"resourceArn":type_arn,"tags":[{"Key":"owner","Value":"workshop"}]}),
    ));
    ok(invoke(
        &mut store,
        "POST",
        "/untag",
        &[],
        json!({"resourceArn":group_arn,"tagKeys":["empty"]}),
    ));
    error(
        &invoke(
            &mut store,
            "POST",
            "/tags",
            &[],
            json!({"resourceArn":type_arn,"tags":[{"Key":"aws:reserved","Value":"x"}]}),
        ),
        400,
        "InvalidRequestException",
    );
    error(
        &invoke(
            &mut store,
            "PATCH",
            group,
            &[],
            json!({"expectedVersion":0,"thingGroupProperties":{}}),
        ),
        409,
        "VersionConflictException",
    );
    assert_eq!(
        ok(invoke(
            &mut store,
            "PATCH",
            group,
            &[],
            json!({"expectedVersion":1,"thingGroupProperties":{"attributePayload":{"merge":true,"attributes":{"site":"north"}}}})
        )),
        json!({"version":2})
    );
    ok(invoke(
        &mut store,
        "POST",
        "/things/device",
        &[],
        json!({"thingTypeName":"meter"}),
    ));
    ok(invoke(
        &mut store,
        "PUT",
        "/thing-groups/addThingToThingGroup",
        &[],
        json!({"thingName":"device","thingGroupName":"g"}),
    ));

    let snapshot = rmp_serde::to_vec(&store).unwrap();
    let mut restored: Store = rmp_serde::from_slice(&snapshot).unwrap();
    let state_calls = [
        request("GET", group, &[], Value::Null, NOW + 304),
        request("GET", thing_type, &[], Value::Null, NOW + 304),
        request(
            "GET",
            "/tags",
            &[("resourceArn", group_arn)],
            Value::Null,
            NOW + 304,
        ),
        request(
            "GET",
            "/things/device/thing-groups",
            &[],
            Value::Null,
            NOW + 304,
        ),
    ];
    for read in state_calls {
        assert_eq!(
            apply_quietly(&mut restored, &read),
            apply_quietly(&mut store, &read)
        );
    }
    assert_eq!(
        ok(invoke(
            &mut restored,
            "GET",
            "/tags",
            &[("resourceArn", type_arn)],
            Value::Null
        ))["tags"],
        json!([{"Key":"owner","Value":"workshop"}])
    );
    assert_eq!(
        ok(invoke(&mut restored, "GET", group, &[], Value::Null))["thingGroupProperties"]["attributePayload"]
            ["attributes"],
        json!({"line":"7","site":"north"})
    );
    assert!(restored.thing_groups("device").eq(["g"]));
    let command = request(
        "POST",
        "/thing-groups/next",
        &[],
        json!({"parentGroupName":"g"}),
        NOW + 304,
    );
    assert_eq!(
        apply_quietly(&mut restored, &command),
        apply_quietly(&mut store, &command)
    );
    assert_eq!(
        rmp_serde::to_vec_named(&restored).unwrap(),
        rmp_serde::to_vec_named(&store).unwrap()
    );
}

#[test]
fn hierarchy_membership_and_tag_quotas_reject_updates_without_partial_changes() {
    let mut store = Store::default();
    for depth in 1..=7 {
        let input = if depth > 1 {
            json!({"parentGroupName": format!("level{}", depth - 1)})
        } else {
            Value::Null
        };
        ok(invoke(
            &mut store,
            "POST",
            &format!("/thing-groups/level{depth}"),
            &[],
            input,
        ));
    }
    error(
        &invoke(
            &mut store,
            "POST",
            "/thing-groups/level8",
            &[],
            json!({"parentGroupName":"level7"}),
        ),
        400,
        "InvalidRequestException",
    );
    ok(invoke(
        &mut store,
        "POST",
        "/things/device",
        &[],
        Value::Null,
    ));
    let roots: Vec<_> = (1..=11).map(|i| format!("root{i}")).collect();
    for group in &roots {
        ok(invoke(
            &mut store,
            "POST",
            &format!("/thing-groups/{group}"),
            &[],
            Value::Null,
        ));
    }
    let membership = "/thing-groups/updateThingGroupsForThing";
    error(
        &invoke(
            &mut store,
            "PUT",
            membership,
            &[],
            json!({"thingName":"device","thingGroupsToAdd":roots}),
        ),
        400,
        "InvalidRequestException",
    );
    assert_eq!(store.thing_groups("device").next(), None);
    ok(invoke(
        &mut store,
        "PUT",
        membership,
        &[],
        json!({"thingName":"device","thingGroupsToAdd":roots[..10]}),
    ));
    assert_eq!(store.thing_groups("device").count(), 10);

    let group_arn = "arn:aws:iot:us-east-1:123456789012:thinggroup/root1";
    let tags: Vec<_> = (0..50)
        .map(|i| json!({"Key":format!("tag-{i}"), "Value":"original"}))
        .collect();
    ok(invoke(
        &mut store,
        "POST",
        "/tags",
        &[],
        json!({"resourceArn":group_arn,"tags":tags}),
    ));
    error(
        &invoke(
            &mut store,
            "POST",
            "/tags",
            &[],
            json!({"resourceArn":group_arn,"tags":[{"Key":"tag-0","Value":"changed"},{"Key":"overflow","Value":"new"}]}),
        ),
        410,
        "LimitExceededException",
    );
    let readback = ok(invoke(
        &mut store,
        "GET",
        "/tags",
        &[("resourceArn", group_arn)],
        Value::Null,
    ));
    assert_eq!(readback["tags"].as_array().unwrap().len(), 50);
    assert_eq!(
        readback["tags"][0],
        json!({"Key":"tag-0","Value":"original"})
    );
}

#[test]
fn event_configuration_is_opt_in_persistent_and_validated_atomically() {
    let mut config = events::Store::default();
    let path = "/event-configurations";
    let describe =
        |config: &mut events::Store| ok(config.apply(&request("GET", path, &[], Value::Null, NOW)));
    let update = |config: &mut events::Store, time, input| {
        config.apply(&request(
            "PATCH",
            path,
            &[],
            json!({"eventConfigurations": input}),
            time,
        ))
    };
    let before = describe(&mut config);
    assert_eq!(before["eventConfigurations"].as_object().unwrap().len(), 11);
    assert!(
        before["eventConfigurations"]
            .as_object()
            .unwrap()
            .values()
            .all(|c| c["Enabled"] == false)
    );
    assert!(before.get("creationDate").is_none());
    for input in [
        json!({"THING":{"Enabled":true},"POLICY":{"Enabled":true}}),
        json!({"THING":{"enabled":true}}),
        json!({"THING":{"Enabled":"true"}}),
        json!({"UNKNOWN":{"Enabled":false}}),
    ] {
        error(
            &update(&mut config, NOW, input),
            400,
            "InvalidRequestException",
        );
        assert_eq!(describe(&mut config), before);
    }
    let enable = json!({"THING":{"Enabled":true},"THING_GROUP":{"Enabled":true},"JOB":{"Enabled":true},"JOB_EXECUTION":{"Enabled":true}});
    ok(update(&mut config, NOW, enable.clone()));
    ok(update(&mut config, NOW + 1, enable));
    ok(update(
        &mut config,
        NOW + 2,
        json!({"THING_GROUP":{"Enabled":false}}),
    ));
    let output = describe(&mut config);
    assert_eq!(output["creationDate"], NOW);
    assert_eq!(output["lastModifiedDate"], NOW + 2);
    assert_eq!(output["eventConfigurations"]["THING"]["Enabled"], true);
    assert_eq!(
        output["eventConfigurations"]["THING_GROUP"]["Enabled"],
        false
    );
    assert_eq!(output["eventConfigurations"]["JOB"]["Enabled"], true);
    assert_eq!(
        output["eventConfigurations"]["JOB_EXECUTION"]["Enabled"],
        true
    );
    let mut snapshot = rmp_serde::from_slice(&rmp_serde::to_vec_named(&config).unwrap()).unwrap();
    assert_eq!(describe(&mut snapshot), output);
}

fn enable_registry_events() -> events::Store {
    let mut config = events::Store::default();
    ok(config.apply(&request(
        "PATCH",
        "/event-configurations",
        &[],
        json!({
            "eventConfigurations": {
                "THING": {"Enabled": true},
                "THING_GROUP": {"Enabled": true},
                "THING_TYPE": {"Enabled": true},
                "THING_GROUP_MEMBERSHIP": {"Enabled": true},
                "THING_GROUP_HIERARCHY": {"Enabled": true},
                "THING_TYPE_ASSOCIATION": {"Enabled": true}
            }
        }),
        NOW,
    )));
    config
}

fn published(event: &Event, topic: &str, event_type: &str, operation: &str, now: u64) -> Value {
    assert_eq!(event.topic, format!("$aws/events/{topic}"));
    assert!(events::registry_event_topic(&event.topic));
    assert_eq!((event.qos, event.retain), (1, false));
    let payload: Value = serde_json::from_slice(&event.payload).unwrap();
    assert_eq!(payload["eventType"], event_type);
    assert_eq!(payload["operation"], operation);
    assert_eq!(payload["timestamp"], now * 1000);
    uuid::Uuid::parse_str(payload["eventId"].as_str().unwrap()).unwrap();
    payload
}

fn apply_with_events(
    store: &mut Store,
    config: &events::Store,
    method: &str,
    path: &str,
    body: Value,
    now: u64,
) -> (Response, Vec<Event>) {
    let mut output = Vec::new();
    let response = store.apply(&request(method, path, &[], body, now), config, &mut output);
    (response, output)
}

#[test]
fn registry_events_track_only_real_changes_with_symmetric_relationship_ids() {
    let mut store = Store::default();
    let config = enable_registry_events();
    let (response, created) = apply_with_events(
        &mut store,
        &config,
        "POST",
        "/thing-types/meter",
        Value::Null,
        NOW,
    );
    let type_id = ok(response)["thingTypeId"].clone();
    assert_eq!(created.len(), 1);
    let event = published(
        &created[0],
        "thingType/meter/created",
        "THING_TYPE_EVENT",
        "CREATED",
        NOW,
    );
    assert_eq!(event["thingTypeId"], type_id);
    assert_eq!(event["isDeprecated"], false);
    let (response, root) = apply_with_events(
        &mut store,
        &config,
        "POST",
        "/thing-groups/root",
        Value::Null,
        NOW,
    );
    let parent_id = ok(response)["thingGroupId"].clone();
    assert_eq!(root.len(), 1);
    let (response, child) = apply_with_events(
        &mut store,
        &config,
        "POST",
        "/thing-groups/child",
        json!({"parentGroupName":"root"}),
        NOW,
    );
    let child_id = ok(response)["thingGroupId"].clone();
    assert_eq!(child.len(), 2);
    let event = published(
        &child[0],
        "thingGroup/child/created",
        "THING_GROUP_EVENT",
        "CREATED",
        NOW,
    );
    assert_eq!(event["parentGroupId"], parent_id);
    assert_eq!(event["rootToParentThingGroups"][0]["groupId"], parent_id);
    let hierarchy = published(
        &child[1],
        "thingGroupHierarchy/thingGroup/root/childThingGroup/child/added",
        "THING_GROUP_HIERARCHY_EVENT",
        "ADDED",
        NOW,
    );
    assert_eq!(hierarchy["childGroupId"], child_id);

    let (response, group_update) = apply_with_events(
        &mut store,
        &config,
        "PATCH",
        "/thing-groups/child",
        json!({"thingGroupProperties":{"thingGroupDescription":"factory"}}),
        NOW,
    );
    assert_eq!(ok(response)["version"], 2);
    let event = published(
        &group_update[0],
        "thingGroup/child/updated",
        "THING_GROUP_EVENT",
        "UPDATED",
        NOW,
    );
    assert_eq!(event["description"], "factory");
    assert_eq!(event["versionNumber"], 2);
    let (response, blocked) = apply_with_events(
        &mut store,
        &config,
        "DELETE",
        "/thing-groups/root",
        Value::Null,
        NOW,
    );
    error(&response, 400, "InvalidRequestException");
    assert!(blocked.is_empty());

    let thing_body =
        json!({"thingTypeName":"meter","attributePayload":{"attributes":{"site":"north"}}});
    let (response, create) = apply_with_events(
        &mut store,
        &config,
        "POST",
        "/things/device",
        thing_body.clone(),
        NOW,
    );
    let thing_id = ok(response)["thingId"].clone();
    assert_eq!(create.len(), 2);
    let event = published(
        &create[0],
        "thing/device/created",
        "THING_EVENT",
        "CREATED",
        NOW,
    );
    assert_eq!(event["thingId"], thing_id);
    assert_eq!(event["accountId"], "123456789012");
    assert_eq!(event["versionNumber"], 1);
    assert_eq!(event["attributes"]["site"], "north");
    let association = published(
        &create[1],
        "thingTypeAssociation/thing/device/thingType/meter/added",
        "THING_TYPE_ASSOCIATION_EVENT",
        "ADDED",
        NOW,
    );
    assert_eq!(association["thingId"], thing_id);
    assert_ne!(association["eventId"], event["eventId"]);
    for (method, body) in [("POST", thing_body.clone()), ("PATCH", thing_body)] {
        let (response, noop) =
            apply_with_events(&mut store, &config, method, "/things/device", body, NOW);
        ok(response);
        assert!(noop.is_empty());
    }

    let add = "/thing-groups/addThingToThingGroup";
    let membership_body = json!({"thingName":"device","thingGroupName":"child"});
    let (response, membership) = apply_with_events(
        &mut store,
        &config,
        "PUT",
        add,
        membership_body.clone(),
        NOW,
    );
    ok(response);
    assert_eq!(membership.len(), 1);
    let member = published(
        &membership[0],
        "thingGroupMembership/thingGroup/child/thing/device/added",
        "THING_GROUP_MEMBERSHIP_EVENT",
        "ADDED",
        NOW,
    );
    assert_eq!(member["thingId"], thing_id);
    assert_eq!(member["groupId"], child_id);
    let (_, retry) = apply_with_events(&mut store, &config, "PUT", add, membership_body, NOW + 1);
    assert!(retry.is_empty());

    let deprecate = "/thing-types/meter/deprecate";
    let (_, deprecated) =
        apply_with_events(&mut store, &config, "POST", deprecate, Value::Null, NOW + 1);
    let event = published(
        &deprecated[0],
        "thingType/meter/updated",
        "THING_TYPE_EVENT",
        "UPDATED",
        NOW + 1,
    );
    assert_eq!(event["deprecationDate"], (NOW + 1) * 1000);
    assert_eq!(event["isDeprecated"], true);
    let (_, undone) = apply_with_events(
        &mut store,
        &config,
        "POST",
        deprecate,
        json!({"undoDeprecate":true}),
        NOW + 2,
    );
    assert_eq!(
        published(
            &undone[0],
            "thingType/meter/updated",
            "THING_TYPE_EVENT",
            "UPDATED",
            NOW + 2
        )["deprecationDate"],
        Value::Null
    );
    let (_, retry) = apply_with_events(
        &mut store,
        &config,
        "POST",
        deprecate,
        json!({"undoDeprecate":true}),
        NOW + 3,
    );
    assert!(retry.is_empty());

    let (response, updated) = apply_with_events(
        &mut store,
        &config,
        "PATCH",
        "/things/device",
        json!({"removeThingType":true,"expectedVersion":1}),
        NOW + 3,
    );
    ok(response);
    let event = published(
        &updated[0],
        "thing/device/updated",
        "THING_EVENT",
        "UPDATED",
        NOW + 3,
    );
    assert_eq!(event["versionNumber"], 2);
    assert_eq!(event["thingTypeName"], Value::Null);
    let association_removed = published(
        &updated[1],
        "thingTypeAssociation/thing/device/thingType/meter/removed",
        "THING_TYPE_ASSOCIATION_EVENT",
        "REMOVED",
        NOW + 3,
    );
    assert_eq!(association_removed["thingId"], association["thingId"]);

    let saved = rmp_serde::to_vec_named(&store).unwrap();
    let mut restored: Store = rmp_serde::from_slice(&saved).unwrap();
    let delete = request("DELETE", "/thing-groups/child", &[], Value::Null, NOW + 4);
    let mut a = Vec::new();
    let mut b = Vec::new();
    assert_eq!(
        store.apply(&delete, &config, &mut a),
        restored.apply(&delete, &config, &mut b)
    );
    assert_eq!(a, b);
    assert_eq!(a.len(), 3);
    published(
        &a[0],
        "thingGroup/child/deleted",
        "THING_GROUP_EVENT",
        "DELETED",
        NOW + 4,
    );
    let removed = published(
        &a[1],
        "thingGroupHierarchy/thingGroup/root/childThingGroup/child/removed",
        "THING_GROUP_HIERARCHY_EVENT",
        "REMOVED",
        NOW + 4,
    );
    assert_eq!(removed["childGroupId"], hierarchy["childGroupId"]);
    let unmember = published(
        &a[2],
        "thingGroupMembership/thingGroup/child/thing/device/removed",
        "THING_GROUP_MEMBERSHIP_EVENT",
        "REMOVED",
        NOW + 4,
    );
    assert_eq!(unmember["membershipId"], member["membershipId"]);
    assert_eq!(restored.thing_groups("device").next(), None);

    let (_, deleted) = apply_with_events(
        &mut store,
        &config,
        "DELETE",
        "/things/device",
        Value::Null,
        NOW + 5,
    );
    assert_eq!(deleted.len(), 1);
    assert_eq!(
        published(
            &deleted[0],
            "thing/device/deleted",
            "THING_EVENT",
            "DELETED",
            NOW + 5
        )["thingId"],
        thing_id
    );
    apply_with_events(&mut store, &config, "POST", deprecate, Value::Null, NOW + 5);
    let (response, deleted) = apply_with_events(
        &mut store,
        &config,
        "DELETE",
        "/thing-types/meter",
        Value::Null,
        NOW + 305,
    );
    ok(response);
    assert_eq!(
        published(
            &deleted[0],
            "thingType/meter/deleted",
            "THING_TYPE_EVENT",
            "DELETED",
            NOW + 305
        )["thingTypeId"],
        type_id
    );
}

#[test]
fn failed_bulk_change_and_provisioning_rollback_do_not_leave_registry_edges() {
    let mut store = Store::default();
    let config = enable_registry_events();
    ok(invoke(
        &mut store,
        "POST",
        "/thing-groups/group",
        &[],
        Value::Null,
    ));
    ok(invoke(
        &mut store,
        "POST",
        "/thing-types/type",
        &[],
        Value::Null,
    ));
    let baseline = rmp_serde::to_vec_named(&store).unwrap();
    let (response, created) = apply_with_events(
        &mut store,
        &config,
        "POST",
        "/things/device",
        json!({"thingTypeName":"type","attributePayload":{"attributes":{"key":"value"}}}),
        NOW,
    );
    ok(response);
    assert_eq!(created.len(), 2);
    let (_, member) = apply_with_events(
        &mut store,
        &config,
        "PUT",
        "/thing-groups/addThingToThingGroup",
        json!({"thingName":"device","thingGroupName":"group"}),
        NOW,
    );
    assert_eq!(member.len(), 1);
    let (response, failed) = apply_with_events(
        &mut store,
        &config,
        "PUT",
        "/thing-groups/updateThingGroupsForThing",
        json!({"thingName":"device","thingGroupsToRemove":["group"],"thingGroupsToAdd":["missing"]}),
        NOW,
    );
    error(&response, 404, "ResourceNotFoundException");
    assert!(failed.is_empty());
    assert_eq!(
        store.recursive_group_members("group", 10),
        Some(vec!["device".to_string()])
    );
    store.rollback_created_thing("device");
    assert_eq!(rmp_serde::to_vec_named(&store).unwrap(), baseline);
}

#[test]
fn reserved_registry_topic_matcher_excludes_other_services_and_wildcards() {
    for invalid in [
        "$aws/events/presence/connected/device",
        "$aws/events/thing/a/+",
        "$aws/events/thing/a/created/",
        "$aws/events/thing//created",
        "$aws/events/thingGroupMembership/thingGroup/root/thing/#/added",
        "$aws/events/thingGroupHierarchy/thingGroup/root/thingGroup/child/added",
        "$aws/events/thingTypeAssociation/thing/device/thingType/type/deleted",
    ] {
        assert!(!events::registry_event_topic(invalid), "{invalid}");
    }
}

#[test]
fn job_event_topics_are_distinct_from_registry_and_private_job_responses() {
    for valid in [
        "$aws/events/job/deploy_17/completed",
        "$aws/events/job/deploy_17/deletion_in_progress",
        "$aws/events/jobExecution/deploy-17/succeeded",
        "$aws/events/jobExecution/deploy-17/timed_out",
    ] {
        assert!(events::job_event_topic(valid), "{valid}");
        assert!(!events::registry_event_topic(valid), "{valid}");
    }
    for invalid in [
        "$aws/events/job/deploy:17/completed",
        "$aws/events/job/#/completed",
        "$aws/events/job/deploy/failed",
        "$aws/events/jobExecution/deploy/completed",
        "$aws/events/jobExecution/deploy/failed/",
        "$aws/events/thing/device/updated",
        "$aws/things/device/jobs/deploy/update/accepted",
    ] {
        assert!(!events::job_event_topic(invalid), "{invalid}");
    }
}
