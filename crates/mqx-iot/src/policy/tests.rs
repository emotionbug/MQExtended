use super::*;

const ACCOUNT: &str = "123456789012";
const REGION: &str = "us-east-1";
const CERT: &str = "arn:aws:iot:us-east-1:123456789012:cert/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const OTHER_CERT: &str = "arn:aws:iot:us-east-1:123456789012:cert/abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
const PARENT: &str = "arn:aws:iot:us-east-1:123456789012:thinggroup/parent";
const CHILD: &str = "arn:aws:iot:us-east-1:123456789012:thinggroup/sub:group";
const ALLOW_ALL: &str = r#"{"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}"#;
const DENY_ALL: &str = r#"{"Statement":{"Effect":"Deny","Action":"*","Resource":"*"}}"#;

fn req(method: &str, path: &[&str], body: Value) -> Request {
    let path: Vec<_> = path.iter().map(|p| (*p).to_owned()).collect();
    let action = action(method, &path).expect("policy route");
    Request {
        action: action.into(),
        path,
        query: BTreeMap::new(),
        body: if body.is_null() {
            Vec::new()
        } else {
            serde_json::to_vec(&body).unwrap()
        },
        region: REGION.into(),
        account: ACCOUNT.into(),
        now: 1_733_000_000,
        nonce: [0; 16],
        mqtt: false,
    }
}

fn request(store: &mut Store, r: &Request) -> Response {
    let mut events = Vec::new();
    let response = store.apply(r, &mut events);
    assert!(events.is_empty());
    response
}

fn apply(store: &mut Store, method: &str, path: &[&str], body: Value) -> Response {
    request(store, &req(method, path, body))
}

fn create(store: &mut Store, name: &str, doc: &str) -> Response {
    apply(
        store,
        "POST",
        &["policies", name],
        json!({"policyDocument": doc}),
    )
}

fn attach(store: &mut Store, name: &str, target: &str) -> Response {
    apply(
        store,
        "PUT",
        &["target-policies", name],
        json!({"target": target}),
    )
}

fn data(reply: &Response) -> Value {
    assert_eq!(reply.status, 200, "{reply:?}");
    serde_json::from_slice(&reply.body).unwrap()
}

fn error(reply: &Response, status: u16, name: &str) {
    assert_eq!(reply.status, status, "{reply:?}");
    assert_eq!(
        reply.headers.get("x-amzn-errortype").map(String::as_str),
        Some(name)
    );
}

#[test]
fn policy_versions_and_attachments_survive_snapshot_round_trips() {
    let mut store = Store::default();
    let create = create(&mut store, "demo+policy", ALLOW_ALL);
    assert_eq!(
        data(&create),
        json!({
            "policyName": "demo+policy",
            "policyArn": "arn:aws:iot:us-east-1:123456789012:policy/demo+policy",
            "policyDocument": ALLOW_ALL,
            "policyVersionId": "1",
        })
    );
    assert_eq!(
        attach(&mut store, "demo+policy", CERT),
        Response::empty(200)
    );
    assert!(store.has_attachments(CERT));
    assert!(store.allows(CERT, "iot:Connect", "*", None, None));
    assert!(!store.allows(OTHER_CERT, "iot:Connect", "*", None, None));

    let mut new_version = req(
        "POST",
        &["policies", "demo+policy", "version"],
        json!({"policyDocument": DENY_ALL}),
    );
    new_version.now += 1;
    assert_eq!(
        data(&request(&mut store, &new_version))["isDefaultVersion"],
        false
    );
    assert!(store.allows(CERT, "iot:Connect", "*", None, None));
    assert_eq!(
        data(&apply(
            &mut store,
            "GET",
            &["policies", "demo+policy", "version", "2"],
            Value::Null
        ))["policyDocument"],
        DENY_ALL
    );
    let mut set_default = req(
        "PATCH",
        &["policies", "demo+policy", "version", "2"],
        Value::Null,
    );
    set_default.now += 2;
    assert_eq!(request(&mut store, &set_default), Response::empty(200));
    let policy = data(&apply(
        &mut store,
        "GET",
        &["policies", "demo+policy"],
        Value::Null,
    ));
    assert_eq!(policy["defaultVersionId"], "2");
    assert_eq!(policy["lastModifiedDate"], set_default.now);
    assert_eq!(policy["policyDocument"], DENY_ALL);
    assert!(!store.allows(CERT, "iot:Connect", "*", None, None));

    let json_snapshot = serde_json::to_vec(&store).unwrap();
    let msgpack_snapshot = rmp_serde::to_vec_named(&store).unwrap();
    for restored in [
        serde_json::from_slice::<Store>(&json_snapshot).unwrap(),
        rmp_serde::from_slice::<Store>(&msgpack_snapshot).unwrap(),
    ] {
        let mut restored = restored;
        assert!(!restored.allows(CERT, "iot:Connect", "*", None, None));
        assert_eq!(
            data(&apply(
                &mut restored,
                "GET",
                &["policies", "demo+policy", "version"],
                Value::Null
            ))["policyVersions"],
            json!([
                {"versionId":"1", "isDefaultVersion":false, "createDate":set_default.now - 2},
                {"versionId":"2", "isDefaultVersion":true, "createDate":set_default.now - 1},
            ])
        );
        error(
            &apply(
                &mut restored,
                "DELETE",
                &["policies", "demo+policy"],
                Value::Null,
            ),
            409,
            "DeleteConflictException",
        );
        error(
            &apply(
                &mut restored,
                "DELETE",
                &["policies", "demo+policy", "version", "2"],
                Value::Null,
            ),
            409,
            "DeleteConflictException",
        );
        assert_eq!(
            apply(
                &mut restored,
                "DELETE",
                &["policies", "demo+policy", "version", "1"],
                Value::Null
            ),
            Response::empty(200)
        );
        error(
            &apply(
                &mut restored,
                "DELETE",
                &["policies", "demo+policy"],
                Value::Null,
            ),
            409,
            "DeleteConflictException",
        );
        assert_eq!(
            apply(
                &mut restored,
                "POST",
                &["target-policies", "demo+policy"],
                json!({"target":CERT})
            ),
            Response::empty(200)
        );
        assert!(!restored.has_attachments(CERT));
        assert_eq!(
            apply(
                &mut restored,
                "DELETE",
                &["policies", "demo+policy"],
                Value::Null
            ),
            Response::empty(200)
        );
    }
}

#[test]
fn policy_modification_dates_do_not_roll_back_between_requests() {
    let mut store = Store::default();
    assert_eq!(create(&mut store, "p", ALLOW_ALL).status, 200);
    let mut version = req(
        "POST",
        &["policies", "p", "version"],
        json!({"policyDocument": DENY_ALL}),
    );
    version.now += 10;
    let modified = version.now;
    assert_eq!(data(&request(&mut store, &version))["policyVersionId"], "2");
    version.now -= 1;
    assert_eq!(data(&request(&mut store, &version))["policyVersionId"], "3");
    let policy = req("GET", &["policies", "p"], Value::Null);
    assert_eq!(
        data(&request(&mut store, &policy))["lastModifiedDate"],
        modified
    );

    let set_default = req("PATCH", &["policies", "p", "version", "2"], Value::Null);
    assert_eq!(request(&mut store, &set_default), Response::empty(200));
    for id in ["1", "2"] {
        let response = apply(
            &mut store,
            "GET",
            &["policies", "p", "version", id],
            Value::Null,
        );
        assert_eq!(data(&response)["lastModifiedDate"], modified);
    }
    let delete = req("DELETE", &["policies", "p", "version", "1"], Value::Null);
    assert_eq!(request(&mut store, &delete), Response::empty(200));
    let policy = data(&request(&mut store, &policy));
    assert_eq!(policy["lastModifiedDate"], modified);
    assert_eq!(policy["defaultVersionId"], "2");
}

#[test]
fn policy_version_limit_does_not_reuse_ids() {
    let mut store = Store::default();
    assert_eq!(create(&mut store, "p", ALLOW_ALL).status, 200);
    let duplicate = create(&mut store, "p", DENY_ALL);
    error(&duplicate, 409, "ResourceAlreadyExistsException");
    assert_eq!(
        serde_json::from_slice::<Value>(&duplicate.body).unwrap()["resourceId"],
        "p"
    );
    let mut version = req(
        "POST",
        &["policies", "p", "version"],
        json!({"policyDocument": DENY_ALL}),
    );
    for id in 2..=5 {
        assert_eq!(
            data(&request(&mut store, &version))["policyVersionId"],
            id.to_string()
        );
    }
    error(
        &request(&mut store, &version),
        409,
        "VersionsLimitExceededException",
    );
    assert_eq!(
        apply(
            &mut store,
            "DELETE",
            &["policies", "p", "version", "2"],
            Value::Null
        )
        .status,
        200
    );
    version.query.insert("setAsDefault".into(), "true".into());
    let mut invalid_version = version.clone();
    invalid_version.body =
        serde_json::to_vec(&json!({"policyDocument": r#"{"Statement":[]}"#})).unwrap();
    error(
        &request(&mut store, &invalid_version),
        400,
        "MalformedPolicyException",
    );
    assert_eq!(
        data(&apply(&mut store, "GET", &["policies", "p"], Value::Null))["defaultVersionId"],
        "1"
    );
    let response = data(&request(&mut store, &version));
    assert_eq!(response["policyVersionId"], "6");
    assert_eq!(response["isDefaultVersion"], true);
    assert_eq!(
        data(&apply(&mut store, "GET", &["policies", "p"], Value::Null))["defaultVersionId"],
        "6"
    );
}

#[test]
fn certificate_policy_quota_is_scoped_and_duplicate_attach_is_idempotent() {
    let mut store = Store::default();
    for n in 0..=MAX_CERT_POLICIES {
        assert_eq!(
            create(&mut store, &format!("policy-{n}"), ALLOW_ALL).status,
            200
        );
    }
    for n in 0..MAX_CERT_POLICIES {
        assert_eq!(
            attach(&mut store, &format!("policy-{n}"), CERT),
            Response::empty(200)
        );
    }
    assert_eq!(attach(&mut store, "policy-0", CERT), Response::empty(200));
    error(
        &attach(&mut store, "policy-10", CERT),
        410,
        "LimitExceededException",
    );
    assert_eq!(
        attach(&mut store, "policy-10", OTHER_CERT),
        Response::empty(200)
    );
    assert!(!store.allows(
        CERT,
        "iot:Publish",
        "arn:aws:iot:us-east-1:000000000000:topic/test",
        None,
        None
    ));
}

#[test]
fn deny_wins_across_exact_target_bindings_and_resource_globs_are_not_mqtt_filters() {
    let mut store = Store::default();
    let allow = json!({"Statement": [
        {"Effect":"Allow", "Action":["IOT:P?blish", "iot:Receive"], "Resource":"arn:aws:iot:us-east-1:123456789012:topic/plant/*"},
        {"Effect":"Allow", "Action":"iot:Subscribe", "Resource":"arn:aws:iot:us-east-1:123456789012:topicfilter/plant/+/#"},
    ]});
    let deny = json!({"Statement": {
        "Effect":"Deny", "Action":"iot:Publish", "Resource":"arn:aws:iot:us-east-1:123456789012:topic/plant/private/*"
    }});
    assert_eq!(create(&mut store, "allow", &allow.to_string()).status, 200);
    assert_eq!(create(&mut store, "deny", &deny.to_string()).status, 200);
    assert_eq!(attach(&mut store, "allow", CERT).status, 200);
    assert_eq!(attach(&mut store, "deny", PARENT).status, 200);
    for invalid_arn in [
        "demo",
        "cert/abcd",
        "arn:aws:iot:us-east-1:000000000000:thinggroup/parent",
        "arn:aws:iot:us-east-1:123456789012:thing/parent",
    ] {
        error(
            &attach(&mut store, "allow", invalid_arn),
            400,
            "InvalidRequestException",
        );
    }
    let resource = "arn:aws:iot:us-east-1:123456789012:topic/plant/private/a/b";
    assert!(store.allows(CERT, "iot:Publish", resource, None, None));
    assert!(!store.allows_targets([CERT, PARENT], "iot:Publish", resource, None, None));
    assert!(!store.allows_targets([PARENT, CERT], "iot:Publish", resource, None, None));
    assert!(!store.allows(OTHER_CERT, "iot:Publish", resource, None, None));
    assert!(store.allows(
        CERT,
        "iot:Subscribe",
        "arn:aws:iot:us-east-1:123456789012:topicfilter/plant/+/#",
        None,
        None
    ));
    assert!(!store.allows(
        CERT,
        "iot:Subscribe",
        "arn:aws:iot:us-east-1:123456789012:topicfilter/plant/x/#",
        None,
        None
    ));
    assert!(!store.allows(
        CERT,
        "iot:Subscribe",
        "arn:aws:iot:us-east-1:123456789012:topic/plant/+/#",
        None,
        None
    ));
}

#[test]
fn evaluates_variables_with_literal_context_and_rejects_unhandled_policy_elements() {
    let mut store = Store::default();
    let doc = json!({"Version":"2012-10-17", "Statement":[
        {"Effect":"Allow", "Action":"iot:Connect", "Resource":"arn:aws:iot:us-east-1:123456789012:client/${iot:Connection.Thing.ThingName}",
         "Condition":{"Bool":{"iot:Connection.Thing.IsAttached":["true"]}, "StringEquals":{"iot:ClientId":"${iot:Connection.Thing.ThingName}"}}},
        {"Effect":"Allow", "Action":"iot:Publish", "Resource":"arn:aws:iot:us-east-1:123456789012:topic/${iot:ClientId}/${*}/?"},
    ]});
    assert_eq!(create(&mut store, "ctx", &doc.to_string()).status, 200);
    assert_eq!(attach(&mut store, "ctx", CERT).status, 200);
    let encoded = rmp_serde::to_vec_named(&store).unwrap();
    store = rmp_serde::from_slice(&encoded).unwrap();
    let resource = "arn:aws:iot:us-east-1:123456789012:client/thing-1";
    assert!(store.allows(
        CERT,
        "iot:Connect",
        resource,
        Some("thing-1"),
        Some("thing-1")
    ));
    assert!(!store.allows(CERT, "iot:Connect", resource, None, Some("thing-1")));
    assert!(!store.allows(
        CERT,
        "iot:Connect",
        resource,
        Some("thing-1"),
        Some("thing-2")
    ));
    assert!(store.allows(
        CERT,
        "iot:Publish",
        "arn:aws:iot:us-east-1:123456789012:topic/*/*/é",
        None,
        Some("*")
    ));
    assert!(!store.allows(
        CERT,
        "iot:Publish",
        "arn:aws:iot:us-east-1:123456789012:topic/abc/*/é",
        None,
        Some("*")
    ));
    assert!(!store.allows(
        CERT,
        "iot:Publish",
        "arn:aws:iot:us-east-1:123456789012:topic/*/*/é",
        None,
        None
    ));

    for malformed in [
        r#"{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"iot:Connect","Resource":"arn:aws:iot:us-east-1:123456789012:client/${aws:PrincipalTag/name}"}}"#,
        r#"{"Statement":{"Effect":"Allow","Action":"iot:Connect","Resource":"arn:aws:iot:us-east-1:123456789012:client/${iot:ClientId}"}}"#,
        r#"{"Statement":{"Effect":"Allow","Action":"iot:Connect","Resource":"*","Condition":{"IpAddress":{"aws:SourceIp":"192.0.2.0/24"}}}}"#,
        r#"{"Statement":{"Effect":"Allow","Action":"iot:Connect","Resource":"*","Condition":{"StringLike":{"iot:Unknown":"*"}}}}"#,
        r#"{"Statement":{"Effect":"Allow","Action":"iot:Connect","Resource":"*","Condition":null}}"#,
        r#"{"Statement":{"Effect":"Allow","Action":"iot:Connect","Resource":"*","Condition":{}}}"#,
        r#"{"Statement":{"Effect":"Allow","Action":"iot:Connect","Resource":"*","Condition":[{"iot:ClientId":"test"}]}}"#,
        r#"{"Statement":[null,"Allow","iot:Connect","*"]}"#,
        r#"{"Statement":{"Effect":"Deny","Effect":"Allow","Action":"iot:Connect","Resource":"*"}}"#,
        r#"{"Statement":{"Effect":"Allow","NotAction":"iot:Connect","Resource":"*"}}"#,
        r#"{"Statement":{"Effect":"Allow","Action":"iot:Connect","Resource":"*","Condition":{"Bool":{"iot:Connection.Thing.IsAttached":[]}}}}"#,
    ] {
        error(
            &create(&mut store, "bad", malformed),
            400,
            "MalformedPolicyException",
        );
    }
    error(
        &apply(&mut store, "GET", &["policies", "bad"], Value::Null),
        404,
        "ResourceNotFoundException",
    );
    let malformed = format!(
        r#"{{"Statement":{{"Effect":"Allow","Action":"*","Resource":"arn:aws:iot:*:*:topic/{}"}}}}"#,
        "x".repeat(2048)
    );
    error(
        &create(&mut store, "too-big", &malformed),
        400,
        "MalformedPolicyException",
    );
}

#[test]
fn list_cursor_and_recursive_group_bindings() {
    let mut store = Store::default();
    for name in ["z-first", "a-second", "q-third"] {
        assert_eq!(create(&mut store, name, ALLOW_ALL).status, 200);
    }
    assert_eq!(attach(&mut store, "z-first", PARENT).status, 200);
    assert_eq!(attach(&mut store, "a-second", CHILD).status, 200);
    assert_eq!(attach(&mut store, "a-second", CERT).status, 200);
    let mut list = req("GET", &["policies"], Value::Null);
    list.query.insert("pageSize".into(), "1".into());
    list.query.insert("isAscendingOrder".into(), "true".into());
    let first = data(&request(&mut store, &list));
    assert_eq!(first["policies"][0]["policyName"], "z-first");
    list.query.insert(
        "marker".into(),
        first["nextMarker"].as_str().unwrap().into(),
    );
    assert_eq!(
        data(&request(&mut store, &list))["policies"][0]["policyName"],
        "a-second"
    );
    list.query.remove("isAscendingOrder");
    error(&request(&mut store, &list), 400, "InvalidRequestException");
    list.query.remove("marker");
    assert_eq!(
        data(&request(&mut store, &list))["policies"][0]["policyName"],
        "q-third"
    );
    list.query.insert("pageSize".into(), "251".into());
    error(&request(&mut store, &list), 400, "InvalidRequestException");
    let targets = data(&apply(
        &mut store,
        "POST",
        &["policy-targets", "a-second"],
        Value::Null,
    ));
    assert_eq!(targets, json!({"targets":[CERT,CHILD]}));
    let mut attached = req("POST", &["attached-policies", CHILD], Value::Null);
    let direct = data(&request(&mut store, &attached));
    assert_eq!(direct["policies"].as_array().unwrap().len(), 1);
    attached.query.insert("recursive".into(), "true".into());
    error(
        &request(&mut store, &attached),
        400,
        "InvalidRequestException",
    );
    let inherited = data(&store.list_attached(&attached, Some(&[PARENT])));
    assert_eq!(inherited["policies"].as_array().unwrap().len(), 2);
    store.remove_target(PARENT);
    assert_eq!(
        data(&store.list_attached(&attached, Some(&[PARENT]))),
        direct
    );
}

#[test]
fn policy_tags_follow_sdk_member_names() {
    let mut store = Store::default();
    let create = apply(
        &mut store,
        "POST",
        &["policies", "p"],
        json!({
            "policyDocument": ALLOW_ALL, "tags": [{"Key":"env", "Value":"test"}],
        }),
    );
    let arn = data(&create)["policyArn"].as_str().unwrap().to_owned();
    let mut tags = req("GET", &["policies"], Value::Null);
    tags.path = vec!["tags".into()];
    tags.action = "ListTagsForResource".into();
    tags.query.insert("resourceArn".into(), arn.clone());
    assert_eq!(tag_arn(&tags).unwrap(), arn);
    assert_eq!(
        data(&store.tags(&tags, &arn)),
        json!({"tags":[{"Key":"env","Value":"test"}]})
    );
    let mut change = tags.clone();
    change.action = "TagResource".into();
    change.query.clear();
    change.body = serde_json::to_vec(
        &json!({"resourceArn":arn,"tags":[{"Key":"env","Value":"prod"},{"Key":"blank"}]}),
    )
    .unwrap();
    assert_eq!(tag_arn(&change).unwrap(), arn);
    assert_eq!(store.tags(&change, &arn), Response::empty(200));
    change.path = vec!["untag".into()];
    change.action = "UntagResource".into();
    change.body = serde_json::to_vec(&json!({"resourceArn":arn,"tagKeys":["blank"]})).unwrap();
    assert_eq!(store.tags(&change, &arn), Response::empty(200));
    assert_eq!(
        data(&store.tags(&tags, &arn)),
        json!({"tags":[{"Key":"env","Value":"prod"}]})
    );
}
