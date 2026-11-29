use super::*;
use crate::{Store as IotStore, request_resource, route_for_service, tagging_resource};

const REGION: &str = "us-east-1";
const ACCOUNT: &str = "123456789012";
const FUNCTION: &str = "arn:aws:lambda:us-east-1:123456789012:function:signer:live";
const NAME: &str = "device_signer-1=,@";
const TOKEN: &str = "36c69b92-e4fb-4343-91d2-3198948bc4c5";

fn request(method: &str, name: Option<&str>, body: Option<Value>) -> Request {
    let mut path = vec![ROOT.into()];
    path.extend(name.map(str::to_owned));
    Request {
        action: route_for_service(method, &path, "iot")
            .expect("SDK route")
            .into(),
        path,
        query: BTreeMap::new(),
        body: body.map_or_else(Vec::new, |body| serde_json::to_vec(&body).unwrap()),
        region: REGION.into(),
        account: ACCOUNT.into(),
        now: 1_700_000_000,
        nonce: [0; 16],
        mqtt: false,
    }
}

fn create(name: &str) -> Request {
    request(
        "POST",
        Some(name),
        Some(json!({
            "lambdaFunctionArn": FUNCTION,
            "accountDefaultForOperations": [CSR],
            "clientToken": TOKEN,
            "tags": [{"Key":"fleet", "Value":"sensors"}],
        })),
    )
}

fn json_reply(response: Response) -> Value {
    assert_eq!(response.status, 200, "{:?}", response);
    serde_json::from_slice(&response.body).unwrap()
}

#[test]
fn sdk_routes_lifecycle_tags_and_generation() {
    let mut state = IotStore::default();
    let mut events = Vec::new();
    let create_request = create(NAME);
    let provider_arn = format!("arn:aws:iot:{REGION}:{ACCOUNT}:certificateprovider/{NAME}");
    assert_eq!(request_resource(&create_request).unwrap(), provider_arn);
    assert_eq!(
        tagging_resource(&create_request).unwrap().as_deref(),
        Some(provider_arn.as_str())
    );
    assert_eq!(
        json_reply(state.apply(&create_request, &mut events))["certificateProviderArn"],
        provider_arn
    );
    let initial = state.certificate_provider(REGION, ACCOUNT).unwrap().clone();
    assert!(state.certificate_provider(REGION, "999999999999").is_none());
    assert_eq!(state.apply(&create_request, &mut events).status, 200);
    assert_eq!(state.certificate_provider(REGION, ACCOUNT), Some(&initial));
    assert_eq!(state.apply(&create("other"), &mut events).status, 400);

    let mut tags = request("GET", Some(NAME), None);
    tags.action = "ListTagsForResource".into();
    tags.query
        .insert("resourceArn".into(), provider_arn.clone());
    assert_eq!(
        json_reply(state.apply(&tags, &mut events))["tags"],
        json!([{"Key":"fleet", "Value":"sensors"}])
    );

    let mut list = request("GET", None, None);
    assert_eq!(request_resource(&list).unwrap(), "*");
    list.query.insert("isAscendingOrder".into(), "false".into());
    let reply = json_reply(state.apply(&list, &mut events));
    assert_eq!(
        reply["certificateProviders"],
        json!([{"certificateProviderName": NAME, "certificateProviderArn": provider_arn}])
    );
    assert!(reply.get("nextToken").is_none());
    list.query.insert("nextToken".into(), "eA==".into());
    assert_eq!(state.apply(&list, &mut events).status, 400);
    list.query.clear();

    let mut update = request(
        "PUT",
        Some(NAME),
        Some(json!({"lambdaFunctionArn": FUNCTION.replace(":live", ":next")})),
    );
    update.now += 1;
    assert_eq!(state.apply(&update, &mut events).status, 200);
    let changed = state.certificate_provider(REGION, ACCOUNT).unwrap().clone();
    assert_ne!(changed, initial);
    assert_eq!(state.apply(&create_request, &mut events).status, 200);
    let description = json_reply(state.apply(&request("GET", Some(NAME), None), &mut events));
    assert_eq!(description["lambdaFunctionArn"], changed.function_arn);
    assert_eq!(description["accountDefaultForOperations"], json!([CSR]));
    assert_eq!(description["creationDate"], create_request.now);
    assert_eq!(description["lastModifiedDate"], update.now);

    let snapshot = serde_json::to_vec(&state).unwrap();
    assert!(!snapshot.windows(TOKEN.len()).any(|s| s == TOKEN.as_bytes()));
    state = serde_json::from_slice(&snapshot).unwrap();
    assert_eq!(state.certificate_provider(REGION, ACCOUNT), Some(&changed));
    let delete = request("DELETE", Some(NAME), None);
    assert_eq!(state.apply(&delete, &mut events).status, 200);
    assert_eq!(state.apply(&delete, &mut events).status, 404);
    assert_eq!(
        json_reply(state.apply(&list, &mut events))["certificateProviders"],
        json!([])
    );
    assert_eq!(state.apply(&create_request, &mut events).status, 200);
    let recreated = state.certificate_provider(REGION, ACCOUNT).unwrap();
    assert_eq!(recreated.function_arn, initial.function_arn);
    assert_ne!(recreated, &initial);
    assert!(events.is_empty());
}

#[test]
fn limits_and_namespace_are_enforced() {
    let mut state = Store::default();
    let create = |name, function, operations, token| {
        request(
            "POST",
            Some(name),
            Some(json!({
                "lambdaFunctionArn": function,
                "accountDefaultForOperations": operations,
                "clientToken": token,
            })),
        )
    };
    for request in [
        create("bad/slash", FUNCTION, json!([CSR]), TOKEN),
        create(NAME, FUNCTION, json!([]), TOKEN),
        create(NAME, FUNCTION, json!([CSR, CSR]), TOKEN),
        create(NAME, FUNCTION, json!(["CreateKeysAndCertificate"]), TOKEN),
        create(NAME, FUNCTION, json!([CSR]), "too-short"),
        create(
            NAME,
            "arn:aws:lambda:us-east-1:000000000000:function:foreign",
            json!([CSR]),
            TOKEN,
        ),
        create(
            NAME,
            "arn:aws:lambda:us-east-2:123456789012:function:foreign",
            json!([CSR]),
            TOKEN,
        ),
    ] {
        assert_eq!(state.apply(&request).status, 400);
        assert!(state.selected().is_none());
    }
    assert_eq!(
        state
            .apply(&create(NAME, FUNCTION, json!([CSR]), TOKEN))
            .status,
        200
    );
    let other_token = "e97b9cd4-ef2a-4a9e-ba4a-ee8d62302431";
    assert_eq!(
        state
            .apply(&create(NAME, FUNCTION, json!([CSR]), other_token))
            .status,
        409
    );
    assert_eq!(
        state
            .apply(&create("other", FUNCTION, json!([CSR]), other_token))
            .status,
        410
    );
}
