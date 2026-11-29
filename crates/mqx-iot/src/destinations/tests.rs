use super::*;

const ACCOUNT: &str = "123456789012";
const REGION: &str = "us-east-1";
const URL: &str = "https://hooks.example.test/rules";
const DATA: &str = "https://hooks.example.test/rules/data";
const BINDING_ID: [u8; 32] = [13; 32];

fn req(action: &str, path: &[&str], body: &[u8], now: u64, nonce: u8) -> Request {
    Request {
        action: action.into(),
        path: path.iter().copied().map(str::to_owned).collect(),
        query: BTreeMap::new(),
        body: body.to_vec(),
        region: REGION.into(),
        account: ACCOUNT.into(),
        now,
        nonce: [nonce; 16],
        mqtt: false,
    }
}

fn create(url: &str, now: u64, nonce: u8) -> (Request, String, [u8; 32]) {
    let mut r = req(
        CREATE,
        &["destinations"],
        &serde_json::to_vec(&json!({
            "destinationConfiguration": {"httpUrlConfiguration": {"confirmationUrl": url}},
        }))
        .unwrap(),
        now,
        nonce,
    );
    let token = URL_SAFE_NO_PAD.encode([nonce; 32]);
    let proof = token_digest(&token).unwrap();
    stage(&mut r, BINDING_ID, Some(proof));
    (r, token, proof)
}

fn update_for(arn: &str, status: &str, now: u64, nonce: u8) -> Request {
    req(
        UPDATE,
        &["destinations", arn],
        &serde_json::to_vec(&json!({"arn": arn, "status": status})).unwrap(),
        now,
        nonce,
    )
}

fn confirm_for(arn: &str, token: &str, now: u64) -> Request {
    let mut r = req(CONFIRM, &["confirmdestination", token], b"", now, 200);
    sanitize_confirmation(&mut r.path).unwrap();
    r.path.push(arn.into());
    r
}

fn reply(response: Response) -> Value {
    assert_eq!(
        response.status,
        200,
        "{}",
        String::from_utf8_lossy(&response.body)
    );
    serde_json::from_slice(&response.body).unwrap()
}

#[test]
fn sdk_routes_namespace_status_and_single_use_expiring_challenges() {
    let wire = [
        ("POST", &["destinations"][..], CREATE),
        ("GET", &["destinations"][..], LIST),
        ("PATCH", &["destinations"][..], UPDATE),
        (
            "GET",
            &[
                "destinations",
                "arn:aws:iot:us-east-1:123456789012:ruledestination/http/id",
            ][..],
            GET,
        ),
        (
            "DELETE",
            &[
                "destinations",
                "arn:aws:iot:us-east-1:123456789012:ruledestination/http/id",
            ][..],
            DELETE,
        ),
        ("GET", &["confirmdestination", "opaque-token"][..], CONFIRM),
    ];
    for (verb, path, expected) in wire {
        assert_eq!(
            action(
                verb,
                &path.iter().map(|s| s.to_string()).collect::<Vec<_>>()
            ),
            Some(expected)
        );
        assert_eq!(crate::signing_service(expected), "iot");
    }
    let mut store = Store::default();
    let (mut creating, token, proof) = create(URL, 10, 1);
    let arn = created_arn(&creating);
    let initial = reply(store.apply(&creating));
    assert_eq!(initial["topicRuleDestination"]["arn"], arn);
    assert_eq!(initial["topicRuleDestination"]["status"], "IN_PROGRESS");
    assert!(
        initial["topicRuleDestination"]
            .get("statusReason")
            .is_some()
    );
    assert_eq!(store.by_challenge(proof).as_deref(), Some(arn.as_str()));
    assert_eq!(store.apply(&creating).status, 409);
    let (overlap, _, _) = create("https://hooks.example.test/rules/narrower", 10, 8);
    assert_eq!(store.apply(&overlap).status, 409);
    assert!(!serde_json::to_string(&store).unwrap().contains(&token));
    let mut restored: Store =
        rmp_serde::from_slice(&rmp_serde::to_vec_named(&store).unwrap()).unwrap();
    let mut enable = update_for(&arn, "ENABLED", 11, 2);
    stage(&mut enable, BINDING_ID, None);
    assert_eq!(restored.apply(&enable).status, 409);
    mark_delivered(&mut creating);
    assert!(
        reply(restored.apply(&creating))["topicRuleDestination"]
            .get("statusReason")
            .is_none()
    );
    let expired = confirm_for(&arn, &token, 310);
    assert_eq!(restored.apply(&expired).status, 400);
    let get = req(GET, &["destinations", &arn], b"", 311, 5);
    assert_eq!(
        reply(restored.apply(&get))["topicRuleDestination"]["status"],
        "ERROR"
    );

    let new_token = URL_SAFE_NO_PAD.encode([42; 32]);
    let new_proof = token_digest(&new_token).unwrap();
    let mut challenge = update_for(&arn, "IN_PROGRESS", 312, 4);
    stage(&mut challenge, BINDING_ID, Some(new_proof));
    assert_eq!(restored.apply(&challenge).status, 200);
    assert!(restored.by_challenge(proof).is_none());
    // A callback may prove delivery before the original POST returns.
    let confirm = confirm_for(&arn, &new_token, 313);
    assert_eq!(crate::request_resource(&confirm).unwrap(), arn);
    assert_eq!(restored.apply(&confirm).status, 200);
    mark_delivered(&mut challenge);
    assert_eq!(restored.apply(&challenge).status, 200);
    assert_eq!(restored.apply(&confirm).status, 400);
    assert_eq!(
        reply(restored.apply(&get))["topicRuleDestination"]["status"],
        "DISABLED"
    );
    enable.now = 314;
    assert_eq!(crate::request_resource(&enable).unwrap(), arn);
    assert_eq!(restored.apply(&enable).status, 200);
    assert_eq!(
        reply(restored.apply(&get))["topicRuleDestination"]["status"],
        "ENABLED"
    );
    let mut foreign = get.clone();
    foreign.account = "000000000000".into();
    assert_eq!(restored.apply(&foreign).status, 400);
    let delete = req(DELETE, &["destinations", &arn], b"", 315, 6);
    assert_eq!(restored.apply(&delete).status, 200);
    assert_eq!(restored.apply(&get).status, 404);
}

#[test]
fn list_pagination_and_unsupported_configurations() {
    let mut store = Store::default();
    for (url, seed) in [(URL, 1), ("https://hooks.example.test/other", 2)] {
        let (request, _, _) = create(url, 10, seed);
        assert_eq!(store.apply(&request).status, 200);
    }
    let mut list = req(LIST, &["destinations"], b"", 10, 3);
    list.query.insert("maxResults".into(), "1".into());
    let first = reply(store.apply(&list));
    assert_eq!(
        first["destinationSummaries"][0]["httpUrlSummary"]["confirmationUrl"],
        URL
    );
    list.query.insert(
        "nextToken".into(),
        first["nextToken"].as_str().unwrap().into(),
    );
    let second = reply(store.apply(&list));
    assert_eq!(
        second["destinationSummaries"][0]["httpUrlSummary"]["confirmationUrl"],
        "https://hooks.example.test/other"
    );
    assert!(second.get("nextToken").is_none());
    list.query.insert("nextToken".into(), "bogus".into());
    assert_eq!(store.apply(&list).status, 400);
    for body in [
        &b"{}"[..],
        &br#"{"destinationConfiguration":{"vpcConfiguration":{"subnetIds":[],"vpcId":"vpc-abc","roleArn":"arn:aws:iam::123456789012:role/no"}}}"#[..],
        &br#"{"destinationConfiguration":{"influxDBConfiguration":{"endpoint":"https://example.test","influxDBVersion":"V2","secretId":"remote"}}}"#[..],
        &br#"{"destinationConfiguration":{"httpUrlConfiguration":{"confirmationUrl":"https://example.test/?secret=value"}}}"#[..],
    ] {
        assert!(create_url(body).is_err());
    }
    let mut unsupported = vec!["confirmdestination".into(), "bad".into()];
    assert!(sanitize_confirmation(&mut unsupported).is_err());
    for url in [
        "http://hooks.example.test/rules",
        "https://other.example.test/rules",
        "https://hooks.example.test/rulesAndMore",
        "https://hooks.example.test/rules/../other",
        "https://hooks.example.test/rules%2Fdata",
    ] {
        assert!(!within_scope(url, &confirmation_uri(URL).unwrap()));
    }
    assert!(within_scope(
        "https://hooks.example.test:443/rules/data?next=1",
        &confirmation_uri(URL).unwrap()
    ));
}

#[test]
fn rule_creation_uses_the_same_origin_and_path_scope_as_dispatch() {
    let mut store = crate::Store::default();
    let mut events = Vec::new();
    let confirmation = "https://hooks.example.test:443/rules/";
    for (name, url, status) in [
        ("base", "https://hooks.example.test/rules", 200),
        (
            "child",
            "https://hooks.example.test/rules/data?source=rule",
            200,
        ),
        ("neighbor", "https://hooks.example.test/rules-v2", 400),
    ] {
        let r = req(
            "CreateTopicRule",
            &["rules", name],
            &serde_json::to_vec(&json!({
                "sql": "SELECT * FROM 'demo/event'",
                "actions": [{"http": {"url": url, "confirmationUrl": confirmation}}],
            }))
            .unwrap(),
            10,
            1,
        );
        assert_eq!(store.apply(&r, &mut events).status, status);
    }
}

#[test]
fn store_stamps_current_generation_and_rejects_stale_and_manual_bypass() {
    let mut store = crate::Store::default();
    let mut events = Vec::new();
    let (create, token, _) = create(URL, 10, 1);
    let arn = created_arn(&create);
    assert_eq!(store.apply(&create, &mut events).status, 200);
    let rule = req(
        "CreateTopicRule",
        &["rules", "demo"],
        &serde_json::to_vec(&json!({
            "sql":"SELECT * FROM 'demo/event'",
            "actions":[{"http": {"url": DATA, "confirmationUrl": URL}}],
        }))
        .unwrap(),
        11,
        2,
    );
    assert_eq!(store.apply(&rule, &mut events).status, 200);
    let manual = req(
        "CreateTopicRule",
        &["rules", "bypass"],
        &serde_json::to_vec(&json!({
            "sql":"SELECT * FROM 'demo/event'",
            "actions":[{"http": {"url": DATA}}],
        }))
        .unwrap(),
        11,
        2,
    );
    assert_eq!(store.apply(&manual, &mut events).status, 200);
    let publish = |store: &mut crate::Store| {
        assert!(store.ingest(
            "demo/event",
            br#"{"value":7}"#,
            "client",
            12,
            &mut Vec::new()
        ))
    };
    publish(&mut store);
    assert!(store.pending().is_none());
    assert_eq!(
        store
            .apply(&confirm_for(&arn, &token, 11), &mut events)
            .status,
        200
    );
    let mut enable = update_for(&arn, "ENABLED", 12, 3);
    stage(&mut enable, BINDING_ID, None);
    assert_eq!(store.apply(&enable, &mut events).status, 200);
    publish(&mut store);
    let (stale, first) = store.pending().unwrap();
    assert_eq!(first.destination_generation, Some([3; 16]));
    assert_eq!(store.dispatch_allowed(stale, Some(BINDING_ID)), Some(true));
    assert_eq!(store.dispatch_allowed(stale, None), Some(false));
    assert_eq!(store.dispatch_allowed(stale, Some([0; 32])), Some(false));
    let disable = update_for(&arn, "DISABLED", 13, 4);
    assert_eq!(store.apply(&disable, &mut events).status, 200);
    assert_eq!(store.dispatch_allowed(stale, Some(BINDING_ID)), Some(false));
    enable.nonce = [5; 16];
    enable.now = 14;
    assert_eq!(store.apply(&enable, &mut events).status, 200);
    assert_eq!(store.dispatch_allowed(stale, Some(BINDING_ID)), Some(false));
    assert!(store.complete(stale));
    assert!(
        store.pending().is_none(),
        "the unsigned manual connector bypass was not queued"
    );
    publish(&mut store);
    let (next, dispatch) = store.pending().unwrap();
    assert_eq!(dispatch.destination_generation, Some([5; 16]));
    let delete = req(DELETE, &["destinations", &arn], b"", 15, 6);
    assert_eq!(store.apply(&delete, &mut events).status, 200);
    assert_eq!(store.dispatch_allowed(next, Some(BINDING_ID)), Some(false));
}

#[test]
fn compact_restore_rebuilds_destination_scope_and_challenge_indexes() {
    let mut store = Store::default();
    let (first, token, proof) = create("https://hooks.example.test:443/foo/nested/", 10, 1);
    let (sibling, _, _) = create("https://hooks.example.test/foo-other", 11, 2);
    let (other_port, _, _) = create("https://hooks.example.test:8443/foo", 12, 3);
    for request in [&first, &sibling, &other_port] {
        assert_eq!(store.apply(request).status, 200);
    }
    let (parent, _, _) = create("https://hooks.example.test/foo", 13, 4);
    assert_eq!(store.apply(&parent).status, 409);
    let bytes = rmp_serde::to_vec(&store).unwrap();
    let mut restored: Store = rmp_serde::from_slice(&bytes).unwrap();
    let arn = created_arn(&first);
    for store in [&mut store, &mut restored] {
        assert_eq!(store.by_challenge(proof).as_deref(), Some(arn.as_str()));
        for url in [
            "https://hooks.example.test/foo/nested?x=1",
            "https://hooks.example.test:443/foo/nested/child",
            "https://hooks.example.test/foo/nested-other",
            "https://hooks.example.test:8443/foo/nested/child",
            "https://hooks.example.test/foo-other",
            "https://other.example.test/foo/nested",
        ] {
            let scanned = store
                .records
                .values()
                .find(|item| within_scope(url, &confirmation_uri(&item.url).unwrap()));
            assert_eq!(
                store.covering(url).map(|item| &item.url),
                scanned.map(|item| &item.url),
                "{url}"
            );
        }
        let mut delivered = first.clone();
        delivered.now = first.now + CHALLENGE_TTL_SECONDS;
        mark_delivered(&mut delivered);
        let response = reply(store.apply(&delivered));
        assert_eq!(response["topicRuleDestination"]["status"], "ERROR");
        assert_eq!(response["topicRuleDestination"]["lastUpdatedAt"], first.now);
        assert_eq!(
            store
                .apply(&confirm_for(&arn, &token, delivered.now))
                .status,
            400
        );
        assert_eq!(
            store
                .apply(&req(DELETE, &["destinations", &arn], b"", 311, 5))
                .status,
            200
        );
        assert!(store.by_challenge(proof).is_none());
        assert_eq!(store.apply(&parent).status, 200);
    }
}
