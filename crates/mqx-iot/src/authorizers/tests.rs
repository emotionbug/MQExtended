use openssl::{hash::MessageDigest, pkey::PKey, rsa::Rsa, sign::Signer};
use serde_json::{Value, json};

use super::*;
use crate::Request;

const REGION: &str = "us-east-1";
const ACCOUNT: &str = "123456789012";
const FUNCTION: &str = "arn:aws:lambda:us-east-1:123456789012:function:Test:live";

fn request(action: &str, path: &[&str], body: Option<Value>) -> Request {
    Request {
        action: action.into(),
        path: path.iter().map(|p| (*p).into()).collect(),
        query: BTreeMap::new(),
        body: body.map_or_else(Vec::new, |body| serde_json::to_vec(&body).unwrap()),
        region: REGION.into(),
        account: ACCOUNT.into(),
        now: 1234,
        nonce: [7; 16],
        mqtt: false,
    }
}

#[test]
fn native_crud_default_pagination_and_revisions() {
    let mut store = crate::Store::default();
    let create = |name, status| {
        request(
            "CreateAuthorizer",
            &["authorizer", name],
            Some(json!({
                "authorizerFunctionArn": FUNCTION, "signingDisabled": true, "status": status,
                "tags": [{"Key":"env","Value":"test"}],
            })),
        )
    };
    let create_a = create("alpha", "ACTIVE");
    assert_eq!(store.apply(&create_a, &mut Vec::new()).status, 200);
    assert_eq!(store.apply(&create_a, &mut Vec::new()).status, 409);
    assert_eq!(
        store
            .apply(&create("bravo", "INACTIVE"), &mut Vec::new())
            .status,
        200
    );
    assert!(resolve(&store, Some("bravo"), REGION, ACCOUNT).is_none());
    let default = request(
        "SetDefaultAuthorizer",
        &["default-authorizer"],
        Some(json!({"authorizerName":"alpha"})),
    );
    assert_eq!(store.apply(&default, &mut Vec::new()).status, 200);
    let selected = resolve(&store, None, REGION, ACCOUNT).unwrap();
    assert_eq!(selected.name, "alpha");
    let mut list = request("ListAuthorizers", &["authorizers"], None);
    list.query.extend([
        ("pageSize".into(), "1".into()),
        ("isAscendingOrder".into(), "false".into()),
    ]);
    let first: Value = serde_json::from_slice(&store.apply(&list, &mut Vec::new()).body).unwrap();
    assert_eq!(first["authorizers"][0]["authorizerName"], "bravo");
    list.query.insert(
        "marker".into(),
        first["nextMarker"].as_str().unwrap().into(),
    );
    let second: Value = serde_json::from_slice(&store.apply(&list, &mut Vec::new()).body).unwrap();
    assert_eq!(second["authorizers"][0]["authorizerName"], "alpha");
    assert!(second.get("nextMarker").is_none());
    let remove = request("DeleteAuthorizer", &["authorizer", "alpha"], None);
    assert_eq!(store.apply(&remove, &mut Vec::new()).status, 409);
    let clear = request("ClearDefaultAuthorizer", &["default-authorizer"], None);
    assert_eq!(store.apply(&clear, &mut Vec::new()).status, 200);
    let update = request(
        "UpdateAuthorizer",
        &["authorizer", "alpha"],
        Some(json!({"status":"INACTIVE"})),
    );
    assert_eq!(store.apply(&update, &mut Vec::new()).status, 200);
    assert!(!is_current(
        &store,
        "alpha",
        selected.revision,
        REGION,
        ACCOUNT
    ));
    assert_eq!(store.apply(&remove, &mut Vec::new()).status, 200);
    assert_eq!(store.apply(&create_a, &mut Vec::new()).status, 200);
    assert_ne!(
        resolve(&store, Some("alpha"), REGION, ACCOUNT)
            .unwrap()
            .incarnation,
        selected.incarnation
    );
}

#[test]
fn token_signing_and_test_context_use_wire_blob() {
    let rsa = Rsa::generate(2048).unwrap();
    let key = PKey::from_rsa(rsa).unwrap();
    let pem = String::from_utf8(key.public_key_to_pem().unwrap()).unwrap();
    let mut store = crate::Store::default();
    let add = request(
        "CreateAuthorizer",
        &["authorizer", "signed"],
        Some(json!({
            "authorizerFunctionArn": FUNCTION, "tokenKeyName":"device-token", "tokenSigningPublicKeys":{"key1":pem},
        })),
    );
    assert_eq!(store.apply(&add, &mut Vec::new()).status, 200);
    let definition = resolve(&store, Some("signed"), REGION, ACCOUNT).unwrap();
    let mut signer = Signer::new(MessageDigest::sha256(), &key).unwrap();
    let signature = STANDARD.encode(signer.sign_oneshot_to_vec(b"signed+token=").unwrap());
    assert_eq!(
        definition.verify(Some("signed+token="), Some(&signature)),
        Some(true)
    );
    assert_eq!(
        definition.verify(Some("signed token="), Some(&signature)),
        None
    );
    assert_eq!(definition.verify(Some("signed+token="), None), None);
    let test = request(
        "TestInvokeAuthorizer",
        &["authorizer", "signed", "test"],
        Some(json!({
            "token": "signed+token=", "tokenSignature":signature,
            "mqttContext":{"clientId":"my-device","username":"my-user","password":"AP9h"},
            "tlsContext":{"serverName":"iot.example"},
        })),
    );
    let event = serde_json::to_value(test_event(&test, &definition).unwrap()).unwrap();
    assert_eq!(event["signatureVerified"], true);
    assert_eq!(event["protocols"], json!(["tls", "mqtt"]));
    assert_eq!(event["protocolData"]["mqtt"]["password"], "AP9h");
    assert_eq!(event["protocolData"]["tls"]["serverName"], "iot.example");
    assert!(event.get("tokenSignature").is_none());
    assert!(
        !store
            .apply(&test, &mut Vec::new())
            .body
            .windows(12)
            .any(|value| value == b"signed+token")
    );
}

#[test]
fn callback_compiles_bounded_policies_and_denial_wins() {
    let body = json!({"isAuthenticated":true,"principalId":"A1","disconnectAfterInSeconds":1200,"refreshAfterInSeconds":300,
        "policyDocuments":[
            {"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"iot:*","Resource":"*"}},
            {"Version":"2012-10-17","Statement":{"Effect":"Deny","Action":"iot:Publish","Resource":"arn:aws:iot:us-east-1:123456789012:topic/${iot:ClientId}/blocked/*"}}
        ]
    });
    let grant = Callback::decode(&serde_json::to_vec(&body).unwrap()).unwrap();
    assert!(grant.policy.allows(
        Some("d"),
        "iot:Connect",
        "arn:aws:iot:us-east-1:123456789012:client/d"
    ));
    assert!(!grant.policy.allows(
        Some("d"),
        "iot:Publish",
        "arn:aws:iot:us-east-1:123456789012:topic/d/blocked/1"
    ));
    assert!(!grant.policy.allows(
        Some("d"),
        "iot:UpdateThing",
        "arn:aws:iot:us-east-1:123456789012:thing/d"
    ));
    let response: Value = serde_json::from_slice(&grant.test_response().body).unwrap();
    assert!(response["policyDocuments"][0].is_string());
    assert!(
        !Callback::decode(br#"{"isAuthenticated":false}"#)
            .unwrap()
            .is_authenticated
    );
    let mut bad = body;
    bad["refreshAfterInSeconds"] = json!(299);
    assert!(Callback::decode(&serde_json::to_vec(&bad).unwrap()).is_none());
    let duplicate = br#"{"isAuthenticated":true,"principalId":"A1","refreshAfterInSeconds":300,"policyDocuments":[{"Statement":{"Effect":"Deny","Effect":"Allow","Action":"iot:*","Resource":"*"}}]}"#;
    assert!(Callback::decode(duplicate).is_none());
}
