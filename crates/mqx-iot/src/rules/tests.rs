use super::*;

const ROLE: &str = "arn:aws:iam::123456789012:role/iot";

fn request(method: &str, path: &[&str], body: Value) -> Request {
    let path: Vec<_> = path.iter().map(|part| (*part).to_owned()).collect();
    Request {
        action: action(method, &path).unwrap().into(),
        path,
        query: BTreeMap::new(),
        body: serde_json::to_vec(&body).unwrap(),
        region: "us-east-1".into(),
        account: "123456789012".into(),
        now: 12,
        nonce: [0; 16],
        mqtt: false,
    }
}

fn republish(topic: &str) -> Value {
    json!({"republish": {"topic": topic, "roleArn": ROLE, "qos": 1}})
}

fn config(sql: &str, destination: &str) -> Value {
    json!({"sql": sql, "actions": [republish(destination)]})
}

fn create(store: &mut Store, name: &str, config: Value) -> Response {
    let mut events = Vec::new();
    let response = store.apply(&request("POST", &["rules", name], config), &mut events);
    assert!(events.is_empty());
    response
}

fn body(response: &Response) -> Value {
    serde_json::from_slice(&response.body).unwrap()
}

fn context(client_id: &str, now: u64) -> Context<'_> {
    Context {
        account: "123456789012",
        client_id,
        now,
    }
}

fn run(store: &Store, topic: &str, payload: &[u8]) -> (Vec<Event>, Vec<Dispatch>) {
    let mut events = Vec::new();
    let mut work = Vec::new();
    assert!(store.evaluate(
        topic,
        payload,
        context("sender", 47),
        &mut events,
        &mut work
    ));
    (events, work)
}

#[test]
fn crud_lists_with_opaque_cursor_and_keeps_state_on_invalid_replace() {
    let mut store = Store::default();
    assert!(store.is_empty());
    let original = config("SELECT * FROM 'src/+'", "dst/${topic(2)}");
    for name in ["B", "A"] {
        assert_eq!(create(&mut store, name, original.clone()).status, 200);
    }
    assert!(!store.is_empty());
    assert_eq!(create(&mut store, "A", original.clone()).status, 409);
    assert_eq!(create(&mut store, "a-b", original).status, 400);

    let mut list = request("GET", &["rules"], Value::Null);
    list.query.insert("maxResults".into(), "1".into());
    list.query.insert("topic".into(), "src/+".into());
    list.query.insert("ruleDisabled".into(), "false".into());
    let page = body(&store.apply(&list, &mut Vec::new()));
    assert_eq!(
        page["rules"][0],
        json!({
            "ruleArn": "arn:aws:iot:us-east-1:123456789012:rule/A", "ruleName": "A",
            "topicPattern": "src/+", "createdAt": 12, "ruleDisabled": false,
        })
    );
    list.query.insert(
        "nextToken".into(),
        page["nextToken"].as_str().unwrap().into(),
    );
    let page = body(&store.apply(&list, &mut Vec::new()));
    assert_eq!(page["rules"][0]["ruleName"], "B");
    assert!(page.get("nextToken").is_none());
    list.query.insert("nextToken".into(), "%invalid".into());
    assert_eq!(store.apply(&list, &mut Vec::new()).status, 400);

    let get = request("GET", &["rules", "A"], Value::Null);
    let before = store.apply(&get, &mut Vec::new());
    assert_eq!(body(&before)["rule"]["awsIotSqlVersion"], DEFAULT_VERSION);
    let replace = request(
        "PATCH",
        &["rules", "A"],
        config("SELECT * FROM 'src/+' GROUP BY x", "new"),
    );
    let error = store.apply(&replace, &mut Vec::new());
    assert_eq!(
        error.headers.get("x-amzn-errortype").unwrap(),
        "SqlParseException"
    );
    assert_eq!(store.apply(&get, &mut Vec::new()), before);

    let mut replace = request(
        "PATCH",
        &["rules", "A"],
        config("SELECT * FROM 'other'", "new"),
    );
    replace.now = 991;
    assert_eq!(store.apply(&replace, &mut Vec::new()).status, 200);
    assert_eq!(
        body(&store.apply(&get, &mut Vec::new()))["rule"]["createdAt"],
        12
    );

    let delete = request("DELETE", &["rules", "A"], Value::Null);
    for _ in 0..2 {
        assert_eq!(store.apply(&delete, &mut Vec::new()).status, 200);
    }
    assert_eq!(store.apply(&get, &mut Vec::new()).status, 404);
}

#[test]
fn projections_conditions_and_templates_use_original_message() {
    let mut store = Store::default();
    let query = "sElEcT sensor.temp + 2 * 3 AS temp, get(sensor, 'device-id') AS device, \
        topic() AS src, clientid() AS sender, timestamp() AS at, null AS absent, missing \
        FROM 'src/+' WHERE NOT sensor.temp < 1 AND ('TrUe' AND 4 IN vals)";
    assert_eq!(
        create(
            &mut store,
            "test",
            config(query, "out/${topic(2)}/${sensor.temp}/${clientid()}")
        )
        .status,
        200
    );
    let (events, work) = run(
        &store,
        "src/lab",
        br#"{"sensor":{"temp":4,"device-id":"a"},"vals":[3,4]}"#,
    );
    assert!(work.is_empty());
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].topic, "out/lab/4/sender");
    assert_eq!(events[0].qos, 1);
    assert!(!events[0].retain);
    assert_eq!(
        serde_json::from_slice::<Value>(&events[0].payload).unwrap(),
        json!({
            "temp":10, "device":"a", "src":"src/lab", "sender":"sender", "at":47000,
            "absent":null,
        })
    );
    for (topic, payload) in [
        ("src/lab/extra", &br#"{"sensor":{"temp":4},"vals":[4]}"#[..]),
        ("src/lab", &br#"{"sensor":{"temp":-1},"vals":[4]}"#[..]),
        ("src/lab", &br#"{"sensor":{"temp":4},"vals":[3]}"#[..]),
        ("src/lab", &br#"{"sensor":{},"vals":[4]}"#[..]),
    ] {
        assert!(run(&store, topic, payload).0.is_empty());
    }
}

#[test]
fn basic_ingest_routes_to_one_rule_and_hides_prefix() {
    let mut store = Store::default();
    assert_eq!(
        create(
            &mut store,
            "normal",
            config("SELECT * FROM 'src/+'", "out/${topic()}")
        )
        .status,
        200
    );
    assert_eq!(
        create(
            &mut store,
            "other",
            config("SELECT * FROM 'src/+'", "other")
        )
        .status,
        200
    );
    assert_eq!(
        create(&mut store, "direct", config("SELECT *", "out/direct")).status,
        200
    );
    let payload = b"\x00\xff";
    let (normal, _) = run(&store, "src/lab", payload);
    assert_eq!(normal.len(), 2);
    let (events, _) = run(&store, "$aws/rules/normal/src/lab", payload);
    assert_eq!(
        (
            events.len(),
            events[0].topic.as_str(),
            events[0].payload.as_slice()
        ),
        (1, "out/src/lab", &payload[..])
    );
    assert_eq!(
        run(&store, "$aws/rules/direct", payload).0[0].topic,
        "out/direct"
    );
    assert!(run(&store, "$aws/rules/normal/else", payload).0.is_empty());
    assert!(
        run(&store, "$aws/rules/unknown/src/lab", payload)
            .0
            .is_empty()
    );

    for (toggle, expected) in [("disable", 0), ("enable", 1)] {
        let request = request("POST", &["rules", "normal", toggle], Value::Null);
        assert_eq!(store.apply(&request, &mut Vec::new()).status, 200);
        assert_eq!(
            run(&store, "$aws/rules/normal/src/lab", payload).0.len(),
            expected
        );
    }
}

#[test]
fn external_connector_targets_are_materialized_with_aws_field_names() {
    let mut store = Store::default();
    let rule = json!({"sql": "SELECT reading FROM 'asset/+'", "actions": [
        {"s3": {"roleArn": ROLE, "bucketName": "test-bucket", "key": "${topic(2)}/${timestamp()}"}},
        {"sqs": {"roleArn": ROLE, "queueUrl": "https://sqs.us-east-1.amazonaws.com/123456789012/${queue}", "useBase64": true}},
        {"sns": {"roleArn": ROLE, "targetArn": "arn:aws:sns:us-east-1:123456789012:notify", "messageFormat": "RAW"}},
        {"lambda": {"functionArn": "arn:aws:lambda:us-east-1:123456789012:function:consume:live"}},
        {"http": {"url": "https://example.com/ingest/${topic(2)}", "confirmationUrl": "https://example.com/ingest"}}
    ]});
    assert_eq!(create(&mut store, "external", rule).status, 200);
    let (events, work) = run(&store, "asset/a", br#"{"reading":1,"queue":"my-queue"}"#);
    assert!(events.is_empty());
    assert_eq!(work.len(), 5);
    assert!(
        work.iter()
            .all(|item| item.rule == "external" && item.payload == br#"{"reading":1}"#)
    );
    assert_eq!(work[0].action["s3"]["key"], "a/47000");
    assert_eq!(
        work[1].action["sqs"]["queueUrl"],
        "https://sqs.us-east-1.amazonaws.com/123456789012/my-queue"
    );
    assert_eq!(work[1].action["sqs"]["useBase64"], true);
    assert_eq!(work[2].action["sns"]["messageFormat"], "RAW");
    assert_eq!(
        work[3].action["lambda"]["functionArn"],
        "arn:aws:lambda:us-east-1:123456789012:function:consume:live"
    );
    assert_eq!(
        work[4].action["http"]["url"],
        "https://example.com/ingest/a"
    );
    assert_eq!(
        run(&store, "asset/a", br#"{"reading":1,"queue":"fifo.fifo"}"#)
            .1
            .len(),
        4
    );
}

#[test]
fn unsupported_configs_do_not_install_rules() {
    let mut store = Store::default();
    for sql in [
        "SELECT * FROM 'invalid#'",
        "SELECT * FROM '$aws/rules/#'",
        "SELECT thing USING fake",
        "SELECT mystery(temp) AS t FROM 'src'",
        "SELECT * FROM 'src' WHERE a LIKE 'abc%'",
        "SELECT * FROM 'src' WHERE topic(1, 2) = 'x'",
        "SELECT * FROM 'src' WHERE false OR",
        "SELECT * FROM 'src' UNION SELECT * FROM 'other'",
    ] {
        let response = create(&mut store, "bad", config(sql, "dst"));
        assert_eq!(
            response.headers.get("x-amzn-errortype").unwrap(),
            "SqlParseException",
            "{sql}"
        );
    }
    for action in [
        json!({"s3": {"roleArn": ROLE, "bucketName": "bad/bucket", "key": "key"}}),
        json!({"s3": {"roleArn": ROLE, "bucketName": "test-bucket", "key": "key", "cannedAcl": "unsupported"}}),
        json!({"sqs": {"roleArn": ROLE, "queueUrl": "https://sqs.us-east-1.amazonaws.com/123456789012/queue.fifo"}}),
        json!({"sqs": {"roleArn": ROLE, "queueUrl": "https://example.com/123456789012/queue"}}),
        json!({"sns": {"roleArn": ROLE, "targetArn": "arn:aws:sns:us-east-1:123456789012:app/my_app"}}),
        json!({"lambda": {"functionArn": "name-only"}}),
        json!({"http": {"url": "https://example.com", "enableBatching": true}}),
        json!({"http": {"url": "https://example.com", "auth": {}}}),
        json!({"http": {"url": "https://example.com", "headers": []}}),
        json!({"http": {"url": "http://example.com"}}),
        json!({"http": {"url": "https://example.com.a", "confirmationUrl": "https://example.com"}}),
        json!({"dynamoDB": {}}),
        json!({"republish": {"topic": "dst", "roleArn": ROLE, "qos": 2}}),
        json!({"republish": {"topic": "dst", "roleArn": ROLE, "headers": {}}}),
        json!({"republish": {"topic": "dst"}}),
        republish("$aws/things/thing/shadow/update"),
        republish("$$aws/rules/foo"),
        republish("$SYS/x"),
        republish("dst/${mystery(a)}"),
        republish("dst/${a"),
        republish("dst/@{a}"),
    ] {
        let response = create(
            &mut store,
            "bad",
            json!({"sql": "SELECT * FROM 'src'", "actions": [action]}),
        );
        assert_eq!(
            response.headers.get("x-amzn-errortype").unwrap(),
            "InvalidRequestException",
            "{action}"
        );
    }
    let mut unsupported = config("SELECT * FROM 'src'", "dst");
    unsupported["awsIotSqlVersion"] = json!("beta");
    assert_eq!(create(&mut store, "bad", unsupported).status, 400);
    assert!(store.is_empty());
}

#[test]
fn error_action_reports_all_republish_resolution_failures_once() {
    let mut store = Store::default();
    let fallback = republish("failed/${topic()}");
    let rule = json!({"sql": "SELECT n FROM 'src'", "actions": [
        republish("${private}"), republish("${absent}"), republish("ok"),
    ], "errorAction": fallback});
    assert_eq!(create(&mut store, "error_test", rule).status, 200);
    let payload = br#"{"private":"$aws/rules/no","n":5}"#;
    let (events, work) = run(&store, "src", payload);
    assert!(work.is_empty());
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].topic, "ok");
    assert_eq!(events[1].topic, "failed/src");
    let envelope: Value = serde_json::from_slice(&events[1].payload).unwrap();
    assert_eq!(envelope["ruleName"], "error_test");
    assert_eq!(envelope["topic"], "src");
    assert_eq!(envelope["clientId"], "sender");
    assert_eq!(envelope["base64OriginalPayload"], STANDARD.encode(payload));
    assert_eq!(envelope["failures"].as_array().unwrap().len(), 2);
    assert_eq!(envelope["failures"][0]["failedAction"], "RepublishAction");

    let external = json!({"sql": "SELECT * FROM 'src'", "actions": [
        {"http": {"url": "https://example.com/ingest"}}
    ], "errorAction": fallback});
    assert_eq!(create(&mut store, "async_error", external).status, 400);
}

#[test]
fn both_snapshot_encodings_restore_executable_rules() {
    let mut store = Store::default();
    let mut rule = config("SELECT VALUE vals FROM 'src'", "out");
    rule["awsIotSqlVersion"] = json!("2016-03-23");
    rule["errorAction"] = republish("failed");
    assert_eq!(create(&mut store, "array", rule).status, 200);
    assert_eq!(
        create(&mut store, "plain", config("SELECT * FROM 'src'", "plain")).status,
        200
    );
    let json = serde_json::to_vec(&store).unwrap();
    let msgpack = rmp_serde::to_vec(&store).unwrap();
    let json_store = serde_json::from_slice::<Store>(&json).unwrap();
    let msgpack_store = rmp_serde::from_slice::<Store>(&msgpack).unwrap();
    for restored in [&json_store, &msgpack_store] {
        let (events, _) = run(restored, "src", br#"{"vals":[1,2]}"#);
        assert_eq!(events[0].payload, b"[1,2]");
        assert_eq!(events[1].payload, br#"{"vals":[1,2]}"#);
    }
}

#[test]
fn action_count_limit_is_inclusive_and_rejection_restores_both_output_vectors() {
    let mut store = Store::default();
    for i in 0..7 {
        let mut actions = vec![republish("dst"); if i == 6 { 4 } else { 10 }];
        if i == 0 {
            actions[0] = json!({"http": {"url": "https://example.com"}});
        }
        assert_eq!(
            create(
                &mut store,
                &format!("rule{i}"),
                json!({
                    "sql": "SELECT * FROM 'src'", "actions": actions,
                })
            )
            .status,
            200
        );
    }
    assert_eq!(
        create(
            &mut store,
            "zz_filtered",
            config("SELECT * FROM 'src' WHERE false", "dst")
        )
        .status,
        200
    );
    let (mut events, mut work) = run(&store, "src", b"small");
    assert_eq!(events.len() + work.len(), MAX_EFFECTS);
    assert_eq!(work.len(), 1);
    let old_events = events.clone();
    let old_work = work.clone();
    assert_eq!(
        create(
            &mut store,
            "zz_overflow",
            config("SELECT * FROM 'src'", "dst")
        )
        .status,
        200
    );
    assert!(!store.evaluate("src", b"new", context("sender", 47), &mut events, &mut work));
    assert_eq!(events, old_events);
    assert_eq!(work, old_work);
}

#[test]
fn byte_limits_reject_only_applicable_routes_and_admit_an_exact_fit() {
    let mut store = Store::default();
    assert_eq!(
        create(
            &mut store,
            "rule",
            json!({
                "sql": "SELECT * FROM 'src'", "actions": vec![republish("dst"); 8],
            })
        )
        .status,
        200
    );
    let exact = MAX_EFFECT_BYTES / 8 - "rule".len() - "dst".len();
    assert_eq!(run(&store, "src", &vec![0; exact]).0.len(), 8);
    let mut events = Vec::new();
    let mut work = Vec::new();
    assert!(!store.evaluate(
        "src",
        &vec![0; exact + 1],
        context("", 0),
        &mut events,
        &mut work
    ));
    assert!(events.is_empty() && work.is_empty());

    let payload = vec![0; MAX_PAYLOAD + 1];
    assert!(store.evaluate("other", &payload, context("", 0), &mut events, &mut work));
    assert!(store.evaluate(
        "$aws/rules/unknown/src",
        &payload,
        context("", 0),
        &mut events,
        &mut work
    ));
    assert!(!store.evaluate(
        "$aws/rules/rule/src",
        &payload,
        context("", 0),
        &mut events,
        &mut work
    ));
    assert!(!store.evaluate("src", &payload, context("", 0), &mut events, &mut work));
    assert!(events.is_empty() && work.is_empty());
}

#[test]
fn oversized_projection_rejects_eligible_effects_without_partial_routing() {
    let mut store = Store::default();
    assert_eq!(
        create(&mut store, "first", config("SELECT * FROM 'src'", "dst")).status,
        200
    );
    let query = "SELECT large AS a, large AS b FROM 'src'";
    assert_eq!(
        create(&mut store, "missing_target", config(query, "${missing}")).status,
        200
    );
    let body = serde_json::to_vec(&json!({"large": "x".repeat(70_000)})).unwrap();
    assert_eq!(run(&store, "src", &body).0.len(), 1);
    assert_eq!(
        create(&mut store, "valid_target", config(query, "dst")).status,
        200
    );
    let mut events = Vec::new();
    let mut work = Vec::new();
    assert!(!store.evaluate("src", &body, context("", 0), &mut events, &mut work));
    assert!(events.is_empty() && work.is_empty());
}

#[test]
fn regex_search_budget_is_shared_and_rolls_back_prior_rule_effects() {
    let mut store = Store::default();
    assert_eq!(
        create(&mut store, "A_emit", config("SELECT * FROM 'src'", "dst")).status,
        200
    );
    let guard = "SELECT * FROM 'src' WHERE regexp_matches(s, pattern)";
    assert_eq!(
        create(&mut store, "B_guard", config(guard, "dst")).status,
        200
    );
    let body =
        serde_json::to_vec(&json!({"s": "x".repeat(70_000), "pattern": "a".repeat(96)})).unwrap();
    let (mut events, mut work) = run(&store, "src", &body);
    assert_eq!(events.len(), 1);
    let previous = events.clone();

    assert_eq!(
        create(&mut store, "C_guard", config(guard, "dst")).status,
        200
    );
    assert!(!store.evaluate("src", &body, context("", 0), &mut events, &mut work));
    assert_eq!(events, previous);
    assert!(work.is_empty());
}

#[test]
fn indexed_routes_match_mosquitto_and_preserve_rule_order_across_compact_restore() {
    let mut store = Store::default();
    for (name, filter) in [
        ("f", "a"),
        ("e", "no/match"),
        ("d", "$SYS/#"),
        ("c", "a/+/#"),
        ("b", "a/#"),
        ("a", "#"),
    ] {
        let sql = format!("SELECT * FROM '{filter}'");
        assert_eq!(create(&mut store, name, config(&sql, name)).status, 200);
    }
    let check = |store: &Store| {
        for topic in ["a", "a/", "a/b", "a/b/c", "$SYS/x", "no/match", "/"] {
            let expected: Vec<_> = store
                .rules
                .iter()
                .filter(|(_, rule)| rule.matches(topic, false))
                .map(|(name, _)| name.as_str())
                .collect();
            let (events, work) = run(store, topic, b"{}");
            assert!(work.is_empty());
            assert_eq!(
                events
                    .iter()
                    .map(|event| event.topic.as_str())
                    .collect::<Vec<_>>(),
                expected,
                "{topic}"
            );
        }
    };
    check(&store);
    let bytes = rmp_serde::to_vec(&store).unwrap();
    let mut restored: Store = rmp_serde::from_slice(&bytes).unwrap();
    check(&restored);
    for control in [
        request("POST", &["rules", "a", "disable"], Value::Null),
        request("PATCH", &["rules", "f"], config("SELECT * FROM 'x'", "f")),
        request("DELETE", &["rules", "b"], Value::Null),
        request("POST", &["rules", "a", "enable"], Value::Null),
    ] {
        assert_eq!(restored.apply(&control, &mut Vec::new()).status, 200);
        check(&restored);
    }
    check(&store);
}

#[test]
fn error_action_payload_encoding_charges_the_publication_budget() {
    let mut store = Store::default();
    assert_eq!(
        create(&mut store, "a_emit", config("SELECT * FROM 'src'", "out")).status,
        200
    );
    let mut error = config("SELECT * FROM 'src'", "${missing}");
    error["errorAction"] = republish("error");
    assert_eq!(create(&mut store, "c_error", error).status, 200);
    let body = serde_json::to_vec(&json!({"s": "x".repeat(80_000)})).unwrap();
    let (mut events, mut work) = run(&store, "src", &body);
    assert_eq!(events.len(), 2);
    let previous = events.clone();

    let guard = format!(
        "SELECT * FROM 'src' WHERE regexp_matches(s, '{}')",
        "a".repeat(102)
    );
    assert_eq!(
        create(&mut store, "b_guard", config(&guard, "unused")).status,
        200
    );
    assert!(!store.evaluate("src", &body, context("", 0), &mut events, &mut work));
    assert_eq!(events, previous);
    assert!(work.is_empty());
}
