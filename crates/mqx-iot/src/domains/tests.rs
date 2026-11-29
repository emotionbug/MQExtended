use super::*;

const REGION: &str = "us-east-1";
const ACCOUNT: &str = "123456789012";
const CERT: &str = "arn:aws:acm:us-east-1:123456789012:certificate/local-fixture";

fn call(method: &str, name: Option<&str>, body: Option<Value>) -> Request {
    let mut path = vec!["domainConfigurations".into()];
    if let Some(name) = name {
        path.push(name.into());
    }
    let action = crate::route_for_service(method, &path, "iot")
        .unwrap()
        .into();
    Request {
        action,
        path,
        query: BTreeMap::new(),
        body: body.map_or_else(Vec::new, |body| serde_json::to_vec(&body).unwrap()),
        region: REGION.into(),
        account: ACCOUNT.into(),
        now: 10,
        nonce: [0; 16],
        mqtt: false,
    }
}

fn fixture(domain_name: &str) -> Value {
    json!({
        "domainName": domain_name,
        "serverCertificateArns": [CERT],
        "serviceType": "DATA",
        "tlsConfig": {"securityPolicy": TLS_POLICY},
        "authenticationType": "AWS_SIGV4",
        "applicationProtocol": "MQTT_WSS",
        "tags": [{"Key": "env", "Value": "local"}],
    })
}

fn apply(store: &mut crate::Store, r: &Request, code: u16) -> Value {
    let response = store.apply(r, &mut Vec::new());
    assert_eq!(
        response.status,
        code,
        "{}",
        String::from_utf8_lossy(&response.body)
    );
    if response.body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&response.body).unwrap()
    }
}

#[test]
fn reaching_domain_capacity_does_not_insert_a_row() {
    let mut store = Store::default();
    for i in 0..MAX_DOMAINS {
        let name = format!("domain-{i}");
        let create = call(
            "POST",
            Some(&name),
            Some(fixture(&format!("ws.{name}.example"))),
        );
        assert_eq!(store.apply(&create).status, 200);
    }
    let create = call("POST", Some("extra"), Some(fixture("ws.extra.example")));
    let rejected = store.apply(&create);
    assert_eq!(rejected.status, 410);
    assert_eq!(
        rejected.headers["x-amzn-errortype"],
        "LimitExceededException"
    );
    assert_eq!(store.domains.len(), MAX_DOMAINS);
    assert!(store.binding("extra").is_none());
}

#[test]
fn sdk_lifecycle_tags_and_binding_survive_serialization() {
    let mut store = crate::Store::default();
    let request = call("POST", Some("alpha"), Some(fixture("Wss.Alpha.Example")));
    let mut wrong = create(&request).unwrap().binding;
    let binding = wrong.clone();
    wrong.server_certificate_arn.push_str("-other");
    assert_eq!(
        validate_request(&request, &[], |_| None)
            .unwrap_err()
            .status,
        400
    );
    assert_eq!(
        validate_request(&request, &[wrong.clone()], |_| None)
            .unwrap_err()
            .status,
        400
    );
    validate_request(&request, std::slice::from_ref(&binding), |_| None).unwrap();
    let expected_arn = crate::resource(&request.action, &request.path, REGION, ACCOUNT);
    assert!(
        expected_arn.starts_with("arn:aws:iot:us-east-1:123456789012:domainconfiguration/alpha/")
    );
    assert_eq!(
        crate::tagging_resource(&request).unwrap().unwrap().as_ref(),
        expected_arn
    );
    assert_eq!(
        apply(&mut store, &request, 200)["domainConfigurationArn"],
        expected_arn
    );
    assert_eq!(
        apply(&mut store, &request, 409)["message"],
        "Domain or configuration name already exists"
    );
    assert!(!store.domain_enabled(&wrong));
    assert!(store.domain_enabled(&binding));

    let describe = call("GET", Some("alpha"), None);
    let shown = apply(&mut store, &describe, 200);
    assert_eq!(shown["domainConfigurationStatus"], "ENABLED");
    assert_eq!(shown["domainType"], "CUSTOMER_MANAGED");
    assert_eq!(shown["domainName"], "wss.alpha.example");
    assert_eq!(shown["lastStatusChangeDate"], 10);
    assert_eq!(shown["serverCertificates"][0]["serverCertificateArn"], CERT);
    assert_eq!(shown["tlsConfig"]["securityPolicy"], TLS_POLICY);
    assert_eq!(shown["applicationProtocol"], "MQTT_WSS");
    assert_eq!(shown["authenticationType"], "AWS_SIGV4");

    let mut tags = describe.clone();
    tags.action = "ListTagsForResource".into();
    tags.path = vec!["tags".into()];
    tags.query
        .insert("resourceArn".into(), expected_arn.clone());
    assert_eq!(
        apply(&mut store, &tags, 200)["tags"],
        json!([{"Key": "env", "Value": "local"}])
    );
    let mut tagging = tags.clone();
    tagging.action = "TagResource".into();
    tagging.query.clear();
    tagging.body = serde_json::to_vec(
        &json!({"resourceArn": expected_arn, "tags":[{"Key":"extra", "Value":"present"}]}),
    )
    .unwrap();
    apply(&mut store, &tagging, 200);
    assert_eq!(
        apply(&mut store, &tags, 200)["tags"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    tagging.action = "UntagResource".into();
    tagging.path = vec!["untag".into()];
    tagging.body =
        serde_json::to_vec(&json!({"resourceArn":expected_arn, "tagKeys":["extra"]})).unwrap();
    apply(&mut store, &tagging, 200);
    assert_eq!(
        apply(&mut store, &tags, 200)["tags"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    tags.query
        .insert("resourceArn".into(), format!("{expected_arn}-wrong"));
    apply(&mut store, &tags, 400);

    // Updating transport options cannot activate a different, uninstalled role.
    let change = call(
        "PUT",
        Some("alpha"),
        Some(json!({"applicationProtocol":"HTTPS"})),
    );
    let lookup = |name: &str| store.domain_binding(name).cloned();
    assert_eq!(
        validate_request(&change, std::slice::from_ref(&binding), lookup)
            .unwrap_err()
            .status,
        400
    );
    let mut disable = call(
        "PUT",
        Some("alpha"),
        Some(json!({"domainConfigurationStatus":"DISABLED"})),
    );
    disable.now = 20;
    let delete = call("DELETE", Some("alpha"), None);
    apply(&mut store, &delete, 400);
    validate_request(&disable, &[], |_| panic!("disable requires no binding")).unwrap();
    apply(&mut store, &disable, 200);
    assert!(!store.domain_enabled(&binding));
    let snapshot = rmp_serde::to_vec_named(&store).unwrap();
    let mut store: crate::Store = rmp_serde::from_slice(&snapshot).unwrap();
    assert!(!store.domain_enabled(&binding));
    assert_eq!(
        apply(&mut store, &describe, 200)["lastStatusChangeDate"],
        20
    );
    let enable = call(
        "PUT",
        Some("alpha"),
        Some(json!({"domainConfigurationStatus":"ENABLED"})),
    );
    assert_eq!(
        validate_request(&enable, &[], |name| store.domain_binding(name).cloned())
            .unwrap_err()
            .status,
        400
    );
    validate_request(&enable, std::slice::from_ref(&binding), |name| {
        store.domain_binding(name).cloned()
    })
    .unwrap();
    apply(&mut store, &enable, 200);
    assert!(store.domain_enabled(&binding));
    apply(&mut store, &disable, 200);
    apply(&mut store, &delete, 200);
    apply(&mut store, &describe, 404);
}

#[test]
fn sdk_listing_and_explicit_unsupported_settings() {
    let mut store = crate::Store::default();
    for label in ["gamma", "alpha", "beta"] {
        let create = call(
            "POST",
            Some(label),
            Some(fixture(&format!("{label}.example"))),
        );
        apply(&mut store, &create, 200);
    }
    let mut list = call("GET", None, None);
    list.query.insert("pageSize".into(), "1".into());
    list.query.insert("serviceType".into(), "DATA".into());
    for (index, label) in ["alpha", "beta", "gamma"].into_iter().enumerate() {
        let page = apply(&mut store, &list, 200);
        assert_eq!(
            page["domainConfigurations"][0]["domainConfigurationName"],
            label
        );
        if index < 2 {
            list.query
                .insert("marker".into(), page["nextMarker"].as_str().unwrap().into());
        } else {
            assert!(page.get("nextMarker").is_none());
        }
    }
    list.query.insert("serviceType".into(), "JOBS".into());
    assert_eq!(
        apply(&mut store, &list, 200)["domainConfigurations"],
        json!([])
    );
    list.query.insert("marker".into(), "%%%".into());
    apply(&mut store, &list, 400);
    for change in [
        json!({"domainName": "*.example.com"}),
        json!({"serverCertificateArns": ["arn:aws:acm:us-west-2:123456789012:certificate/elsewhere"]}),
        json!({"authorizerConfig": {"defaultAuthorizerName": "elsewhere"}}),
        json!({"tlsConfig": {"securityPolicy":"IoTSecurityPolicy_TLS13_1_2_2022_10"}}),
        json!({"serverCertificateConfig": {"enableOCSPCheck": false}}),
        json!({"applicationProtocol": "DEFAULT"}),
        json!({"authenticationType": "AWS_X509"}),
        json!({"serviceType":"CREDENTIAL_PROVIDER"}),
    ] {
        let mut body = fixture("delta.example");
        body.as_object_mut()
            .unwrap()
            .extend(change.as_object().unwrap().clone());
        apply(&mut store, &call("POST", Some("delta"), Some(body)), 400);
    }
    for body in [
        json!({}),
        json!({"domainConfigurationStatus":null}),
        json!({"removeAuthorizerConfig":false}),
    ] {
        apply(&mut store, &call("PUT", Some("alpha"), Some(body)), 400);
    }
}
