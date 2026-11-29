use serde_json::Value;

use super::*;

const REGION: &str = "us-east-1";
const ACCOUNT: &str = "123456789012";
const NOW: u64 = 1_800_000_000;
const THING: &str = "sensor-1";
const PUB: &str = "arn:aws:iot:us-east-1:123456789012:topic/plant/cold/sensor-1";
const SECRET: &str = "arn:aws:iot:us-east-1:123456789012:topic/plant/cold/secret";
const CLIENT: &str = "arn:aws:iot:us-east-1:123456789012:client/sensor-1";
const ROOT: &str = "arn:aws:iot:us-east-1:123456789012:thinggroup/parent";
// Public, self-signed test leaf. Its private key was discarded.
const CERT: &str = "-----BEGIN CERTIFICATE-----
MIIBwjCCAWmgAwIBAgIUKnL5p9sDgLoOtHms1HTFiXcjM4MwCgYIKoZIzj0EAwIw
JjEkMCIGA1UEAwwbTVFYIHBvbGljeSB0ZXN0IGNlcnRpZmljYXRlMB4XDTI2MTEy
OTA1MDMyMVoXDTM2MTEyNjA1MDMyMVowJjEkMCIGA1UEAwwbTVFYIHBvbGljeSB0
ZXN0IGNlcnRpZmljYXRlMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEGA6Ch/Go
Co2UHxsT7bJWn9FNyapbrApJEyYcFaGX2AHtaDQTnRy+bwVgLfaw48oqvaxTuTTZ
M/d5xYGr9+vosKN1MHMwHQYDVR0OBBYEFCtVOh0nr3APwMFCILkE6IMirl2qMB8G
A1UdIwQYMBaAFCtVOh0nr3APwMFCILkE6IMirl2qMAwGA1UdEwEB/wQCMAAwDgYD
VR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMCMAoGCCqGSM49BAMCA0cA
MEQCIALhdYX9PlG9ekyrG0exCI5FDFDQ9FqLn3wlzkUfK5KHAiBiPBoWqEWHIn8v
TpTFR93FvasazSd/Px/23p4C3gt5qg==
-----END CERTIFICATE-----\n";

fn request(method: &str, path: &[&str], body: Value) -> Request {
    let path: Vec<_> = path.iter().map(|s| (*s).to_owned()).collect();
    let action = crate::route_for_service(method, &path, "iot").expect("matched SDK route");
    Request {
        action: action.to_owned(),
        path,
        body: if body.is_null() {
            Vec::new()
        } else {
            serde_json::to_vec(&body).unwrap()
        },
        query: BTreeMap::new(),
        region: REGION.to_owned(),
        account: ACCOUNT.to_owned(),
        now: NOW,
        nonce: [0; 16],
        mqtt: false,
    }
}

fn data(response: Response, status: u16) -> Value {
    assert_eq!(response.status, status, "{response:?}");
    if response.body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&response.body).unwrap()
    }
}

fn invoke(store: &mut Store, request: &Request) -> Value {
    data(store.apply(request, &mut Vec::new()), 200)
}

fn write(store: &mut Store, method: &str, path: &[&str], body: Value) -> Value {
    invoke(store, &request(method, path, body))
}

fn policy(store: &mut Store, name: &str, statements: Value) -> String {
    let raw = json!({"Version":"2012-10-17","Statement":statements}).to_string();
    write(
        store,
        "POST",
        &["policies", name],
        json!({"policyDocument":raw}),
    );
    raw
}

fn attach(store: &mut Store, name: &str, arn: &str) {
    write(
        store,
        "PUT",
        &["target-policies", name],
        json!({"target":arn}),
    );
}

fn fixture() -> (Store, String) {
    let mut store = Store::default();
    let cert = write(
        &mut store,
        "POST",
        &["certificate", "register-no-ca"],
        json!({"certificatePem":CERT,"status":"ACTIVE"}),
    );
    let principal = cert["certificateArn"].as_str().unwrap().to_owned();
    write(&mut store, "POST", &["thing-types", "freezer"], json!({}));
    write(
        &mut store,
        "POST",
        &["things", THING],
        json!({
            "thingTypeName":"freezer", "attributePayload":{"attributes":{"zone":"cold"}},
        }),
    );
    write(&mut store, "POST", &["thing-groups", "parent"], json!({}));
    write(
        &mut store,
        "POST",
        &["thing-groups", "child"],
        json!({"parentGroupName":"parent"}),
    );
    write(
        &mut store,
        "PUT",
        &["thing-groups", "addThingToThingGroup"],
        json!({"thingGroupName":"child","thingName":THING}),
    );
    let mut binding = request("PUT", &["things", THING, "principals"], Value::Null);
    binding
        .query
        .insert("x-amzn-principal".into(), principal.clone());
    binding
        .query
        .insert("thingPrincipalType".into(), "EXCLUSIVE_THING".into());
    invoke(&mut store, &binding);
    (store, principal)
}

fn names(data: &Value) -> Vec<&str> {
    data.as_array()
        .unwrap()
        .iter()
        .map(|p| p["policyName"].as_str().unwrap())
        .collect()
}

#[test]
fn effective_policy_inventory_handles_thing_groups_certificates_and_default_versions() {
    let (mut store, cert) = fixture();
    let ancestor = policy(
        &mut store,
        "ancestor",
        json!({"Action":"iot:Publish","Resource":"*","Effect":"Deny"}),
    );
    attach(&mut store, "ancestor", ROOT);
    attach(&mut store, "ancestor", &cert); // No duplicate when attached twice through different paths.
    policy(
        &mut store,
        "direct",
        json!({"Action":"iot:Publish","Resource":"*","Effect":"Deny"}),
    );
    attach(&mut store, "direct", &cert);
    let updated_raw = r#"{"Statement":{"Effect":"Allow","Action":"iot:Publish","Resource":"*"}}"#;
    let mut version = request(
        "POST",
        &["policies", "direct", "version"],
        json!({"policyDocument":updated_raw}),
    );
    version.query.insert("setAsDefault".into(), "true".into());
    invoke(&mut store, &version);
    let mut from_both = request("POST", &["effective-policies"], json!({"principal":cert}));
    from_both.query.insert("thingName".into(), THING.into());
    assert_eq!(
        crate::resource(&from_both.action, &from_both.path, REGION, ACCOUNT),
        "*"
    );
    let all = invoke(&mut store, &from_both);
    assert_eq!(names(&all["effectivePolicies"]), ["ancestor", "direct"]);
    assert_eq!(
        all["effectivePolicies"][0]["policyDocument"],
        ancestor.as_str()
    );
    assert_eq!(all["effectivePolicies"][1]["policyDocument"], updated_raw);
    from_both.body.clear();
    assert_eq!(
        names(&invoke(&mut store, &from_both)["effectivePolicies"]),
        ["ancestor"]
    );
    let child = write(
        &mut store,
        "POST",
        &["effective-policies"],
        json!({"principal":"arn:aws:iot:us-east-1:123456789012:thinggroup/child"}),
    );
    assert_eq!(names(&child["effectivePolicies"]), ["ancestor"]);
    let bad = request(
        "POST",
        &["effective-policies"],
        json!({"principal":"arn:aws:iot:us-east-2:123456789012:thinggroup/child"}),
    );
    data(query(&store, &bad), 400);
    let missing = request(
        "POST",
        &["effective-policies"],
        json!({"principal":"arn:aws:iot:us-east-1:123456789012:thinggroup/missing"}),
    );
    data(query(&store, &missing), 404);
}

#[test]
fn simulation_matches_live_group_decisions_and_hypotheses_do_not_mutate() {
    let (mut store, cert) = fixture();
    policy(
        &mut store,
        "direct-allow",
        json!([
            {"Effect":"Allow","Action":"iot:Publish","Resource":"arn:aws:iot:us-east-1:123456789012:topic/plant/${iot:Connection.Thing.Attributes[zone]}/*",
             "Condition":{"StringEquals":{"iot:Connection.Thing.ThingTypeName":"freezer"},"Bool":{"iot:Connection.Thing.IsAttached":true}}},
            {"Effect":"Allow","Action":"iot:Connect","Resource":"arn:aws:iot:us-east-1:123456789012:client/${iot:ClientId}",
             "Condition":{"StringNotLike":{"iot:ClientId":"factory-*"},"Null":{"iot:Connection.Thing.Attributes[site]":true}}},
        ]),
    );
    policy(
        &mut store,
        "group-deny",
        json!({"Effect":"Deny","Action":"iot:Publish","Resource":SECRET}),
    );
    policy(
        &mut store,
        "unused",
        json!({"Effect":"Allow","Action":"iot:Subscribe","Resource":"*"}),
    );
    policy(
        &mut store,
        "hypothetical",
        json!({"Effect":"Allow","Action":"iot:Publish","Resource":"*"}),
    );
    attach(&mut store, "direct-allow", &cert);
    attach(&mut store, "group-deny", ROOT);
    attach(&mut store, "unused", &cert);
    let mut simulation = request(
        "POST",
        &["test-authorization"],
        json!({
            "principal":cert,
            "authInfos":[{"actionType":"PUBLISH","resources":[PUB,SECRET]}, {"actionType":"CONNECT","resources":[CLIENT]}],
        }),
    );
    simulation.query.insert("clientId".into(), THING.into());
    let decisions = |state: &Store| {
        [
            (THING, PUB),
            (THING, SECRET),
            ("other", SECRET),
            (THING, "*"),
        ]
        .map(|(client, arn)| {
            allows_device(state, &cert, client, "iot:Publish", arn, REGION, ACCOUNT)
        })
    };
    let expected = decisions(&store);
    assert_eq!(expected, [true, false, false, false]);
    let snapshot = rmp_serde::to_vec(&store).unwrap();
    store = rmp_serde::from_slice(&snapshot).unwrap();
    assert_eq!(decisions(&store), expected);
    let response = invoke(&mut store, &simulation);
    let results = response["authResults"].as_array().unwrap();
    assert_eq!(results[0]["authDecision"], "EXPLICIT_DENY");
    assert_eq!(names(&results[0]["allowed"]["policies"]), ["direct-allow"]);
    assert_eq!(
        names(&results[0]["denied"]["explicitDeny"]["policies"]),
        ["group-deny"]
    );
    assert_eq!(
        names(&results[0]["denied"]["implicitDeny"]["policies"]),
        ["group-deny", "unused"]
    );
    assert_eq!(results[0]["missingContextValues"], json!([]));
    assert_eq!(results[1]["authDecision"], "ALLOWED");
    assert!(allows_device(
        &store,
        &cert,
        THING,
        "iot:Publish",
        PUB,
        REGION,
        ACCOUNT
    ));
    assert!(!allows_device(
        &store,
        &cert,
        THING,
        "iot:Publish",
        SECRET,
        REGION,
        ACCOUNT
    ));

    let mut hypothesis = serde_json::from_slice::<Value>(&simulation.body).unwrap();
    hypothesis["policyNamesToAdd"] = json!(["hypothetical"]);
    hypothesis["policyNamesToSkip"] = json!(["direct-allow", "group-deny"]);
    simulation.body = serde_json::to_vec(&hypothesis).unwrap();
    let response = invoke(&mut store, &simulation);
    assert_eq!(response["authResults"][0]["authDecision"], "ALLOWED");
    assert_eq!(
        names(&response["authResults"][0]["allowed"]["policies"]),
        ["hypothetical"]
    );
    assert_eq!(response["authResults"][1]["authDecision"], "IMPLICIT_DENY");
    assert!(!allows_device(
        &store,
        &cert,
        THING,
        "iot:Publish",
        SECRET,
        REGION,
        ACCOUNT
    ));

    hypothesis.as_object_mut().unwrap().remove("principal");
    simulation.body = serde_json::to_vec(&hypothesis).unwrap();
    assert_eq!(
        invoke(&mut store, &simulation)["authResults"][0]["authDecision"],
        "ALLOWED"
    );
    hypothesis["policyNamesToSkip"] = json!(["hypothetical"]);
    simulation.body = serde_json::to_vec(&hypothesis).unwrap();
    data(query(&store, &simulation), 400);
}

#[test]
fn diagnostics_do_not_substitute_missing_values_or_borrow_an_unrelated_thing() {
    let (mut store, cert) = fixture();
    policy(
        &mut store,
        "vars",
        json!([
            {"Effect":"Allow","Action":"iot:Publish","Resource":"arn:aws:iot:us-east-1:123456789012:topic/plant/${iot:Connection.Thing.Attributes[tenant]}/sensor-1",
             "Condition":{"StringEquals":{"iot:ClientId":"sensor-1"}}},
            {"Effect":"Deny","Action":"iot:Publish","Resource":"arn:aws:iot:us-east-1:123456789012:topic/unrelated/${iot:Connection.Thing.ThingTypeName}"},
            {"Effect":"Allow","Action":"iot:Publish","Resource":"arn:aws:iot:us-east-1:123456789012:topic/plant/site-optional",
             "Condition":{"Null":{"iot:Connection.Thing.Attributes[tenant]":true}}},
        ]),
    );
    attach(&mut store, "vars", &cert);
    let mut simulation = request(
        "POST",
        &["test-authorization"],
        json!({
            "principal":cert,"authInfos":[{"actionType":"PUBLISH","resources":[PUB]}],
        }),
    );
    let result = invoke(&mut store, &simulation);
    assert_eq!(result["authResults"][0]["authDecision"], "IMPLICIT_DENY");
    assert_eq!(
        result["authResults"][0]["missingContextValues"],
        json!(["iot:ClientId", "iot:Connection.Thing.Attributes[tenant]",])
    );
    simulation.query.insert("clientId".into(), THING.into());
    assert_eq!(
        invoke(&mut store, &simulation)["authResults"][0]["missingContextValues"],
        json!(["iot:Connection.Thing.Attributes[tenant]",])
    );
    assert!(!allows_device(
        &store,
        &cert,
        THING,
        "iot:Publish",
        PUB,
        REGION,
        ACCOUNT
    ));

    write(
        &mut store,
        "POST",
        &["things", "other"],
        json!({
            "thingTypeName":"freezer", "attributePayload":{"attributes":{"tenant":"cold"}},
        }),
    );
    assert!(!allows_device(
        &store,
        &cert,
        "other",
        "iot:Publish",
        PUB,
        REGION,
        ACCOUNT
    ));
    let mut unrelated = request("POST", &["effective-policies"], json!({"principal":cert}));
    unrelated.query.insert("thingName".into(), "other".into());
    data(query(&store, &unrelated), 400);

    let mut wrong = request(
        "POST",
        &["test-authorization"],
        json!({
            "authInfos":[{"actionType":"CONNECT","resources":[PUB]}], "policyNamesToAdd":["vars"],
        }),
    );
    data(query(&store, &wrong), 400);
    wrong.body = serde_json::to_vec(&json!({
        "authInfos":[{"actionType":"CONNECT","resources":[CLIENT]}], "policyNamesToAdd":["missing"],
    }))
    .unwrap();
    data(query(&store, &wrong), 404);
}

#[test]
fn https_role_grants_do_not_use_missing_context_while_deny_remains_conservative() {
    let (mut store, cert) = fixture();
    let action = "iot:AssumeRoleWithCertificate";
    let resource = "arn:aws:iot:us-east-1:123456789012:rolealias/example";
    policy(
        &mut store,
        "role-no-context",
        json!({
            "Effect":"Allow","Action":action,"Resource":resource,
            "Condition":{"Null":{"iot:Connection.Thing.Attributes[site]":true}},
        }),
    );
    attach(&mut store, "role-no-context", &cert);
    assert!(
        !store
            .policy
            .allows(&cert, action, resource, Some(THING), None)
    );
    policy(
        &mut store,
        "role-deny",
        json!({
            "Effect":"Deny","Action":action,"Resource":resource,
            "Condition":{"StringEquals":{"iot:Connection.Thing.ThingTypeName":"freezer"}},
        }),
    );
    attach(&mut store, "role-deny", ROOT);
    assert!(
        store
            .policy
            .denies_targets([ROOT], action, resource, Some(THING))
    );
    assert!(!store.policy.denies_targets(
        [ROOT],
        action,
        "arn:aws:iot:us-east-1:123456789012:rolealias/other",
        Some(THING)
    ));
}
