use serde_json::Value;

use super::*;

const ROLE: &str = "arn:aws:iam::111111111111:role/service-role/example";
const ACCOUNT: &str = "123456789012";
const REGION: &str = "us-east-1";

fn request(method: &str, alias: Option<&str>, input: Value) -> Request {
    let path = std::iter::once("role-aliases")
        .chain(alias)
        .map(str::to_owned)
        .collect::<Vec<_>>();
    Request {
        action: crate::route_for_service(method, &path, "iot")
            .unwrap()
            .into(),
        path,
        query: BTreeMap::new(),
        body: if input.is_null() {
            Vec::new()
        } else {
            serde_json::to_vec(&input).unwrap()
        },
        region: REGION.into(),
        account: ACCOUNT.into(),
        now: 1_800_000_000,
        nonce: [0; 16],
        mqtt: false,
    }
}

fn invoke(store: &mut crate::Store, request: &Request, status: u16) -> Value {
    let response = store.apply(request, &mut Vec::new());
    assert_eq!(response.status, status, "{response:?}");
    if response.body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&response.body).unwrap()
    }
}

#[test]
fn sdk_routes_crud_tags_and_scoped_pagination() {
    let mut store = crate::Store::default();
    let alpha = request(
        "POST",
        Some("a_=@,"),
        json!({"roleArn": ROLE, "tags": [{"Key":"env","Value":"test"}]}),
    );
    let name = &alpha.path[1];
    let alpha_arn = arn(REGION, ACCOUNT, name);
    assert_eq!(
        crate::resource(&alpha.action, &alpha.path, REGION, ACCOUNT),
        alpha_arn
    );
    assert_eq!(invoke(&mut store, &alpha, 200)["roleAliasArn"], alpha_arn);
    invoke(&mut store, &alpha, 409);
    let beta = request("POST", Some("beta"), json!({"roleArn": ROLE}));
    invoke(&mut store, &beta, 200);
    let mut update = request("PUT", Some(name), json!({"credentialDurationSeconds": 900}));
    update.now += 100;
    invoke(&mut store, &update, 200);
    let invalid = request(
        "PUT",
        Some(name),
        json!({"roleArn":"arn:aws:iam::111111111111:user/x", "credentialDurationSeconds":1200}),
    );
    invoke(&mut store, &invalid, 400);
    let describe = request("GET", Some(name), Value::Null);
    assert_eq!(
        invoke(&mut store, &describe, 200)["roleAliasDescription"],
        json!({
            "roleAlias": name, "roleAliasArn": alpha_arn, "roleArn": ROLE,
            "owner": ACCOUNT, "credentialDurationSeconds": 900,
            "creationDate": alpha.now, "lastModifiedDate": update.now,
        })
    );
    let mut tags = describe.clone();
    tags.path = vec!["tags".into()];
    tags.action = crate::route_for_service("GET", &tags.path, "iot")
        .unwrap()
        .into();
    tags.query.insert("resourceArn".into(), alpha_arn.clone());
    assert_eq!(
        invoke(&mut store, &tags, 200),
        json!({"tags": [{"Key":"env","Value":"test"}]})
    );
    let mut tag = tags.clone();
    tag.action = crate::route_for_service("POST", &tag.path, "iot")
        .unwrap()
        .into();
    tag.query.clear();
    tag.body = serde_json::to_vec(&json!({
        "resourceArn": alpha_arn,
        "tags": [{"Key":"env","Value":"updated"}],
    }))
    .unwrap();
    invoke(&mut store, &tag, 200);
    assert_eq!(
        invoke(&mut store, &tags, 200),
        json!({"tags": [{"Key": "env", "Value": "updated"}]}),
    );
    tag.path = vec!["untag".into()];
    tag.action = crate::route_for_service("POST", &tag.path, "iot")
        .unwrap()
        .into();
    tag.body = serde_json::to_vec(&json!({"resourceArn": alpha_arn, "tagKeys":["env"]})).unwrap();
    invoke(&mut store, &tag, 200);
    assert_eq!(invoke(&mut store, &tags, 200), json!({"tags": []}));
    let mut list = request("GET", None, Value::Null);
    list.query.insert("pageSize".into(), "1".into());
    list.query.insert("isAscendingOrder".into(), "false".into());
    let first = invoke(&mut store, &list, 200);
    assert_eq!(first["roleAliases"], json!(["beta"]));
    list.query.insert(
        "marker".into(),
        first["nextMarker"].as_str().unwrap().into(),
    );
    assert_eq!(
        invoke(&mut store, &list, 200),
        json!({"roleAliases": [name]})
    );
    list.query.remove("isAscendingOrder");
    invoke(&mut store, &list, 400);
    let restored = serde_json::to_vec(&store).unwrap();
    let mut store = serde_json::from_slice(&restored).unwrap();
    let delete = request("DELETE", Some(name), Value::Null);
    invoke(&mut store, &delete, 200);
    invoke(&mut store, &describe, 404);
    assert_eq!(
        action(
            "GET",
            &["role-aliases".into(), name.clone(), "credentials".into()]
        ),
        None
    );
}
