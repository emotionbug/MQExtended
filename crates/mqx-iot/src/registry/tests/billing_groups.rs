use super::*;

const EAST: &str = "/billing-groups/plant:east";
const EAST_THINGS: &str = "/billing-groups/plant:east/things";
const EAST_ARN: &str = "arn:aws:iot:us-east-1:123456789012:billinggroup/plant:east";
const WEST: &str = "/billing-groups/plant:west";
const WEST_THINGS: &str = "/billing-groups/plant:west/things";
const ADD: &str = "/billing-groups/addThingToBillingGroup";
const REMOVE: &str = "/billing-groups/removeThingFromBillingGroup";

#[test]
fn identities_versions_tags_and_memberships_survive_snapshot_restore() {
    let mut store = Store::default();
    let config = json!({
        "billingGroupProperties": {"billingGroupDescription": "First description"},
        "tags": [{"Key": "site", "Value": "east"}, {"Key": "owner", "Value": "ops"}]
    });
    let created = ok(invoke(&mut store, "POST", EAST, &[], config.clone()));
    assert_eq!(created["billingGroupArn"], EAST_ARN);
    assert_eq!(created["billingGroupName"], "plant:east");
    assert!(uuid::Uuid::parse_str(created["billingGroupId"].as_str().unwrap()).is_ok());
    assert_eq!(ok(invoke(&mut store, "POST", EAST, &[], config)), created);
    let conflict = error(
        &invoke(&mut store, "POST", EAST, &[], json!({})),
        409,
        "ResourceAlreadyExistsException",
    );
    assert_eq!(conflict["resourceId"], created["billingGroupId"]);
    assert_eq!(conflict["resourceArn"], EAST_ARN);

    let create_thing = json!({"billingGroupName": "plant:east"});
    let device = ok(invoke(
        &mut store,
        "POST",
        "/things/device",
        &[],
        create_thing.clone(),
    ));
    assert_eq!(
        ok(invoke(
            &mut store,
            "POST",
            "/things/device",
            &[],
            create_thing
        )),
        device
    );
    error(
        &invoke(&mut store, "POST", "/things/device", &[], json!({})),
        409,
        "ResourceAlreadyExistsException",
    );

    let update = json!({
        "expectedVersion": 1,
        "billingGroupProperties": {"billingGroupDescription": "New description"}
    });
    assert_eq!(
        ok(invoke(&mut store, "PATCH", EAST, &[], update.clone())),
        json!({"version": 2})
    );
    error(
        &invoke(&mut store, "PATCH", EAST, &[], update),
        409,
        "VersionConflictException",
    );
    assert_eq!(
        ok(invoke(
            &mut store,
            "PATCH",
            EAST,
            &[],
            json!({"billingGroupProperties": {}})
        )),
        json!({"version": 2})
    );
    ok(invoke(
        &mut store,
        "POST",
        "/tags",
        &[],
        json!({"resourceArn": EAST_ARN, "tags": [{"Key": "owner", "Value": "registry"}]}),
    ));
    ok(invoke(
        &mut store,
        "POST",
        "/untag",
        &[],
        json!({"resourceArn": EAST_ARN, "tagKeys": ["site"]}),
    ));

    let mut restored: Store = rmp_serde::from_slice(&rmp_serde::to_vec(&store).unwrap()).unwrap();
    let described = ok(invoke(&mut restored, "GET", EAST, &[], Value::Null));
    assert_eq!(described["billingGroupId"], created["billingGroupId"]);
    assert_eq!(described["billingGroupMetadata"]["creationDate"], NOW);
    assert_eq!(
        described["billingGroupProperties"]["billingGroupDescription"],
        "New description"
    );
    assert_eq!(described["version"], 2);
    let list_tags = &[("resourceArn", EAST_ARN)];
    assert_eq!(
        ok(invoke(
            &mut restored,
            "GET",
            "/tags",
            list_tags,
            Value::Null
        )),
        json!({"tags": [{"Key": "owner", "Value": "registry"}]})
    );
    assert_eq!(
        ok(invoke(&mut restored, "GET", EAST_THINGS, &[], Value::Null)),
        json!({"things": ["device"]})
    );
    assert_eq!(
        ok(invoke(
            &mut restored,
            "GET",
            "/things/device",
            &[],
            Value::Null
        ))["billingGroupName"],
        "plant:east"
    );
    assert!(
        ok(invoke(&mut restored, "GET", "/things", &[], Value::Null))["things"][0]
            .get("billingGroupName")
            .is_none()
    );

    let baseline = rmp_serde::to_vec(&restored).unwrap();
    error(
        &invoke(
            &mut restored,
            "DELETE",
            EAST,
            &[("expectedVersion", "1")],
            Value::Null,
        ),
        409,
        "VersionConflictException",
    );
    assert_eq!(rmp_serde::to_vec(&restored).unwrap(), baseline);
    ok(invoke(
        &mut restored,
        "DELETE",
        EAST,
        &[("expectedVersion", "2")],
        Value::Null,
    ));
    ok(invoke(&mut restored, "DELETE", EAST, &[], Value::Null));
    assert!(
        ok(invoke(
            &mut restored,
            "GET",
            "/things/device",
            &[],
            Value::Null
        ))
        .get("billingGroupName")
        .is_none()
    );
    error(
        &invoke(&mut restored, "GET", "/tags", list_tags, Value::Null),
        404,
        "ResourceNotFoundException",
    );
    assert_eq!(restored.data_bytes, 0);

    let recreated = ok(apply_quietly(
        &mut restored,
        &request("POST", EAST, &[], json!({}), NOW + 1),
    ));
    assert_eq!(recreated["billingGroupArn"], EAST_ARN);
    assert_ne!(recreated["billingGroupId"], created["billingGroupId"]);
    assert_eq!(
        ok(invoke(&mut restored, "GET", EAST_THINGS, &[], Value::Null)),
        json!({"things": []})
    );
}

#[test]
fn membership_checks_local_identity_and_never_implicitly_moves_a_thing() {
    let mut store = Store::default();
    for path in [EAST, WEST, "/things/device", "/thing-groups/plant:east"] {
        ok(invoke(&mut store, "POST", path, &[], json!({})));
    }
    let east = json!({"thingName": "device", "billingGroupName": "plant:east"});
    let west = json!({"thingName": "device", "billingGroupName": "plant:west"});
    let thing_arn = "arn:aws:iot:us-east-1:123456789012:thing/device";
    ok(invoke(
        &mut store,
        "PUT",
        ADD,
        &[],
        json!({"thingArn": thing_arn, "billingGroupArn": EAST_ARN}),
    ));
    ok(invoke(&mut store, "PUT", ADD, &[], east.clone()));
    ok(invoke(&mut store, "PUT", REMOVE, &[], west.clone()));
    let baseline = rmp_serde::to_vec(&store).unwrap();
    for input in [
        west.clone(),
        json!({"thingName": "device"}),
        json!({"thingName": "unrelated", "thingArn": thing_arn, "billingGroupArn": EAST_ARN}),
        json!({"thingName": "device", "billingGroupName": "plant:west", "billingGroupArn": EAST_ARN}),
        json!({"thingName": "device", "billingGroupArn": "arn:aws:iot:us-east-1:123456789012:thinggroup/plant:east"}),
        json!({"thingName": "device", "billingGroupArn": "arn:aws:iot:us-east-1:111111111111:billinggroup/plant:east"}),
        json!({"thingArn": "arn:aws:iot:us-west-2:123456789012:thing/device", "billingGroupArn": EAST_ARN}),
    ] {
        error(
            &invoke(&mut store, "PUT", ADD, &[], input),
            400,
            "InvalidRequestException",
        );
    }
    assert_eq!(rmp_serde::to_vec(&store).unwrap(), baseline);
    assert_eq!(
        ok(invoke(
            &mut store,
            "GET",
            "/things/device/thing-groups",
            &[],
            Value::Null
        )),
        json!({"thingGroups": []})
    );
    ok(invoke(
        &mut store,
        "PUT",
        REMOVE,
        &[],
        json!({"thingName": "device", "thingArn": thing_arn, "billingGroupName": "plant:east", "billingGroupArn": EAST_ARN}),
    ));
    ok(invoke(&mut store, "PUT", REMOVE, &[], east));
    ok(invoke(&mut store, "PUT", ADD, &[], west.clone()));
    assert_eq!(
        ok(invoke(&mut store, "GET", WEST_THINGS, &[], Value::Null)),
        json!({"things": ["device"]})
    );
    ok(invoke(
        &mut store,
        "DELETE",
        "/things/device",
        &[],
        Value::Null,
    ));
    assert_eq!(
        ok(invoke(&mut store, "GET", WEST_THINGS, &[], Value::Null)),
        json!({"things": []})
    );
    error(
        &invoke(&mut store, "PUT", ADD, &[], west),
        404,
        "ResourceNotFoundException",
    );
}

#[test]
fn group_and_member_pages_are_ordered_bounded_and_scope_checked() {
    let mut store = Store::default();
    for path in [WEST, "/billing-groups/another", EAST] {
        ok(invoke(&mut store, "POST", path, &[], json!({})));
    }
    for path in ["/things/sensor-b", "/things/sensor-a"] {
        ok(invoke(
            &mut store,
            "POST",
            path,
            &[],
            json!({"billingGroupName": "plant:east"}),
        ));
    }
    let first = ok(invoke(
        &mut store,
        "GET",
        "/billing-groups",
        &[("namePrefixFilter", "plant:"), ("maxResults", "1")],
        Value::Null,
    ));
    assert_eq!(
        first["billingGroups"],
        json!([{"groupName": "plant:east", "groupArn": EAST_ARN}])
    );
    let token = first["nextToken"].as_str().unwrap();
    let next = ok(invoke(
        &mut store,
        "GET",
        "/billing-groups",
        &[("namePrefixFilter", "plant:"), ("nextToken", token)],
        Value::Null,
    ));
    assert_eq!(next["billingGroups"][0]["groupName"], "plant:west");
    assert!(next.get("nextToken").is_none());
    error(
        &invoke(
            &mut store,
            "GET",
            "/billing-groups",
            &[("nextToken", token)],
            Value::Null,
        ),
        400,
        "InvalidRequestException",
    );

    let first = ok(invoke(
        &mut store,
        "GET",
        EAST_THINGS,
        &[("maxResults", "1")],
        Value::Null,
    ));
    assert_eq!(first["things"], json!(["sensor-a"]));
    let token = first["nextToken"].as_str().unwrap();
    ok(invoke(
        &mut store,
        "DELETE",
        "/things/sensor-a",
        &[],
        Value::Null,
    ));
    assert_eq!(
        ok(invoke(
            &mut store,
            "GET",
            EAST_THINGS,
            &[("nextToken", token)],
            Value::Null
        )),
        json!({"things": ["sensor-b"]})
    );
    for (path, param, value) in [
        (WEST_THINGS, "nextToken", token),
        (EAST_THINGS, "maxResults", "0"),
        (EAST_THINGS, "maxResults", "251"),
    ] {
        error(
            &invoke(&mut store, "GET", path, &[(param, value)], Value::Null),
            400,
            "InvalidRequestException",
        );
    }
}
