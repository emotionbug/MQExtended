use super::*;

const PREFIX: &str = "$aws/things/thing-1/shadow";
const NAMED: &str = "$aws/things/thing-1/shadow/name/$controller";

fn request(method: &str, path: &str, now: u64) -> Request {
    let path: Vec<String> = path[1..].split('/').map(str::to_owned).collect();
    Request {
        action: action(method, &path).unwrap().into(),
        path,
        query: BTreeMap::new(),
        body: Vec::new(),
        region: "us-west-2".into(),
        account: "123456789012".into(),
        now,
        nonce: [0; 16],
        mqtt: false,
    }
}

fn mqtt_request(prefix: &str, verb: &str, now: u64, body: &[u8]) -> Request {
    let mut request = request("GET", "/things/thing-1/shadow", now);
    let (action, path, query) = mqtt(&format!("{prefix}/{verb}")).unwrap();
    request.action = action.into();
    request.path = path;
    request.query = query;
    request.body = body.into();
    request.mqtt = true;
    request
}

fn doc(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap()
}

fn apply(store: &mut Store, request: &Request) -> (Response, Vec<Event>) {
    let mut events = Vec::new();
    let response = store.apply(request, &mut events);
    (response, events)
}

#[test]
fn exact_wire_routes() {
    let classic = ["things".into(), "thing-1".into(), "shadow".into()];
    for (method, verb, expected) in [
        ("GET", "get", GET),
        ("POST", "update", UPDATE),
        ("DELETE", "delete", DELETE),
    ] {
        assert_eq!(action(method, &classic), Some(expected));
        assert_eq!(
            mqtt(&format!("{PREFIX}/{verb}")),
            Some((expected, classic.to_vec(), BTreeMap::new()))
        );
        assert_eq!(
            mqtt(&format!("{NAMED}/{verb}")),
            Some((
                expected,
                classic.to_vec(),
                BTreeMap::from([("name".into(), "$controller".into())])
            ))
        );
    }
    for topic in [
        "$aws/things//shadow/update",
        "$aws/things/t/shadow/name//delete",
        "$aws/things/t/shadow/update/accepted",
        "$aws/things/t/shadow/name/#/get",
        "$aws/things/t/shadow/update/",
        "aws/things/t/shadow/get",
    ] {
        assert_eq!(mqtt(topic), None, "{topic}");
    }
    assert_eq!(action("PATCH", &classic), None);
    assert_eq!(
        request(
            "GET",
            "/api/things/shadow/ListNamedShadowsForThing/thing-1",
            10
        )
        .action,
        LIST
    );
}

#[test]
fn mqtt_patch_delta_and_documents_are_distinct() {
    let mut store = Store::default();
    let (response, events) = apply(
        &mut store,
        &mqtt_request(
            NAMED,
            "update",
            10,
            br#"{
        "state":{
            "desired":{"lamp":{"color":"red","power":true},"channels":[1,{"enable":true}]},
            "reported":{"lamp":{"color":"blue","power":true},"channels":[1],"device":"v2"}
        },"clientToken":"first"
    }"#,
        ),
    );
    assert_eq!(response.status, 200);
    assert_eq!(
        events
            .iter()
            .map(|event| event.topic.as_str())
            .collect::<Vec<_>>(),
        [
            "$aws/things/thing-1/shadow/name/$controller/update/accepted",
            "$aws/things/thing-1/shadow/name/$controller/update/delta",
            "$aws/things/thing-1/shadow/name/$controller/update/documents",
        ]
    );
    assert!(events.iter().all(|event| event.qos == 1 && !event.retain));
    assert_eq!(events[0].payload, response.body);
    let first = doc(&response.body);
    assert_eq!(first["version"], 1);
    assert_eq!(first["clientToken"], "first");
    assert_eq!(
        doc(&events[1].payload),
        json!({
            "state":{"lamp":{"color":"red"},"channels":[1,{"enable":true}]},
            "metadata":{"lamp":{"color":{"timestamp":10}},"channels":[{"timestamp":10},{"enable":{"timestamp":10}}]},
            "timestamp":10,"version":1,"clientToken":"first"
        })
    );
    let documents = doc(&events[2].payload);
    assert_eq!(documents["previous"], Value::Null);
    assert_eq!(documents["current"]["state"], first["state"]);
    assert_eq!(documents["current"]["metadata"], first["metadata"]);
    assert_eq!(documents["clientToken"], "first");
    assert!(documents["current"].get("timestamp").is_none());

    let (_, events) = apply(
        &mut store,
        &mqtt_request(
            NAMED,
            "update",
            20,
            br#"{
        "state":{"reported":{"lamp":{"color":"red"},"device":null}},"version":1
    }"#,
        ),
    );
    assert_eq!(
        doc(&events[0].payload),
        json!({
            "state":{"reported":{"lamp":{"color":"red"},"device":null}},
            "metadata":{"reported":{"lamp":{"color":{"timestamp":20}}}},
            "version":2,"timestamp":20
        })
    );
    assert_eq!(
        doc(&events[1].payload)["state"],
        json!({"channels":[1,{"enable":true}]})
    );
    let documents = doc(&events[2].payload);
    assert_eq!(documents["previous"]["state"]["reported"]["device"], "v2");
    assert!(
        documents["current"]["state"]["reported"]
            .get("device")
            .is_none()
    );
    assert_eq!(
        documents["current"]["metadata"]["reported"]["lamp"]["power"]["timestamp"],
        10
    );
    assert!(
        documents["current"]["metadata"]["reported"]
            .get("device")
            .is_none()
    );

    let (response, events) = apply(
        &mut store,
        &mqtt_request(NAMED, "get", 30, br#"{"clientToken":"read"}"#),
    );
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].topic, format!("{NAMED}/get/accepted"));
    assert_eq!(events[0].payload, response.body);
    let shadow = doc(&response.body);
    assert_eq!(shadow["clientToken"], "read");
    assert_eq!(shadow["timestamp"], 30);
    assert_eq!(
        shadow["state"]["delta"],
        json!({"channels":[1,{"enable":true}]})
    );
    assert_eq!(
        shadow["metadata"]["delta"]["channels"][1]["enable"]["timestamp"],
        10
    );

    let (response, _) = apply(
        &mut store,
        &mqtt_request(
            NAMED,
            "update",
            40,
            br#"{
        "state":{"desired":null,"reported":{"channels":[2]}}
    }"#,
        ),
    );
    assert_eq!(response.status, 200);
    let (response, _) = apply(&mut store, &mqtt_request(NAMED, "get", 50, b""));
    let shadow = doc(&response.body);
    assert!(shadow["state"].get("desired").is_none());
    assert!(shadow["state"].get("delta").is_none());
    assert_eq!(shadow["state"]["reported"]["channels"], json!([2]));
    assert_eq!(
        shadow["metadata"]["reported"]["channels"],
        json!([{"timestamp":40}])
    );
}

#[test]
fn http_updates_publish_changes_but_not_mqtt_replies() {
    let mut store = Store::default();
    let mut update = request("POST", "/things/thing-1/shadow", 1);
    update.body = br#"{"state":{"desired":{"power":true}},"clientToken":"web"}"#.into();
    let (response, events) = apply(&mut store, &update);
    assert_eq!(doc(&response.body)["clientToken"], "web");
    assert_eq!(
        events
            .iter()
            .map(|event| event.topic.as_str())
            .collect::<Vec<_>>(),
        [
            "$aws/things/thing-1/shadow/update/delta",
            "$aws/things/thing-1/shadow/update/documents",
        ]
    );

    update.now += 1;
    update.body = br#"{"state":{"reported":{"power":true,"unused":0}}}"#.into();
    let (response, events) = apply(&mut store, &update);
    assert_eq!(
        doc(&response.body)["state"],
        json!({"reported":{"power":true,"unused":0}})
    );
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].topic, format!("{PREFIX}/update/documents"));

    let get = request("GET", "/things/thing-1/shadow", 3);
    let (response, events) = apply(&mut store, &get);
    assert!(events.is_empty());
    assert!(doc(&response.body)["state"].get("delta").is_none());

    update.body = br#"{"state":null}"#.into();
    assert_eq!(apply(&mut store, &update).0.status, 200);
    let empty = doc(&apply(&mut store, &get).0.body);
    assert_eq!(
        empty,
        json!({"state":{},"metadata":{},"timestamp":3,"version":3})
    );

    let (response, events) = apply(&mut store, &request("DELETE", "/things/thing-1/shadow", 4));
    assert!(events.is_empty());
    assert_eq!(doc(&response.body), json!({"version":3,"timestamp":4}));
    let (response, events) = apply(&mut store, &get);
    assert_eq!(response.status, 404);
    assert!(events.is_empty());
}

#[test]
fn competing_versioned_writers_cannot_both_commit() {
    use std::sync::{Barrier, Mutex};
    use std::thread;

    let mut store = Store::default();
    let initial = mqtt_request(
        PREFIX,
        "update",
        1,
        br#"{"state":{"reported":{"serial":42}}}"#,
    );
    assert_eq!(apply(&mut store, &initial).0.status, 200);
    let store = Mutex::new(store);
    let barrier = Barrier::new(2);
    let mut outcomes = thread::scope(|scope| {
        let write = |value| {
            let body = serialize(
                &json!({"state":{"desired":{"value":value}},"version":1,"clientToken":value}),
            );
            let request = mqtt_request(PREFIX, "update", 2, &body);
            barrier.wait();
            (value, apply(&mut store.lock().unwrap(), &request))
        };
        let first = scope.spawn(move || write("a"));
        let second = scope.spawn(move || write("b"));
        [first.join().unwrap(), second.join().unwrap()]
    });
    outcomes.sort_by_key(|(_, (response, _))| response.status);
    let [(winner, (accepted, _)), (loser, (rejected, events))] = outcomes;
    assert_eq!(accepted.status, 200);
    assert_eq!(rejected.status, 409);
    assert_eq!(rejected.headers["x-amzn-errortype"], "ConflictException");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].topic, format!("{PREFIX}/update/rejected"));
    assert_eq!(
        doc(&events[0].payload),
        json!({"code":409,"message":"Version conflict","clientToken":loser})
    );
    let read = request("GET", "/things/thing-1/shadow", 3);
    let current = doc(&apply(&mut store.into_inner().unwrap(), &read).0.body);
    assert_eq!(current["state"]["desired"]["value"], winner);
    assert_eq!(current["state"]["reported"]["serial"], 42);
    assert_eq!(current["version"], 2);
}

#[test]
fn invalid_updates_emit_only_rejection_and_never_mutate() {
    let mut store = Store::default();
    let first = mqtt_request(
        PREFIX,
        "update",
        10,
        &serialize(&json!({"state":{"reported":{"chunk":"x".repeat(5000)}}})),
    );
    assert_eq!(apply(&mut store, &first).0.status, 200);
    let before = serialize(&store);
    let too_deep = serialize(&json!({"state":{"desired":{
        "a":{"b":{"c":{"d":{"e":{"f":{"g":true}}}}}}
    }}}));
    let cases: &[(&[u8], u16, &str)] = &[
        (b"{", 400, "Invalid JSON"),
        (
            b"\xff",
            415,
            "Unsupported document encoding; supported encoding is UTF-8",
        ),
        (
            br#"{"clientToken":"x"}"#,
            400,
            "Missing required node: state",
        ),
        (br#"{"state":[]}"#, 400, "State node must be an object"),
        (
            br#"{"state":{"desired":1}}"#,
            400,
            "Desired node must be an object",
        ),
        (
            br#"{"state":{"reported":false}}"#,
            400,
            "Reported node must be an object",
        ),
        (
            br#"{"state":{"delta":{}}}"#,
            400,
            "State contains an invalid node",
        ),
        (
            br#"{"state":{"desired":{"arr":[null]}}}"#,
            400,
            "Arrays cannot contain null values",
        ),
        (
            &too_deep,
            400,
            "JSON contains too many levels of nesting; maximum is 6",
        ),
        (br#"{"state":{},"version":-1}"#, 400, "Invalid version"),
        (
            br#"{"state":{},"clientToken":5}"#,
            400,
            "Invalid clientToken",
        ),
    ];
    for &(body, status, message) in cases {
        let update = mqtt_request(PREFIX, "update", 20, body);
        let (response, events) = apply(&mut store, &update);
        assert_eq!(response.status, status);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].topic, format!("{PREFIX}/update/rejected"));
        assert_eq!(doc(&events[0].payload)["message"], message);
        assert_eq!(serialize(&store), before);
    }
    let too_big = serialize(
        &json!({"state":{"desired":{"additional":"x".repeat(3200)},"reported":{"added":1}},"clientToken":"too-big"}),
    );
    let update = mqtt_request(PREFIX, "update", 30, &too_big);
    let (response, events) = apply(&mut store, &update);
    assert_eq!(response.status, 413);
    assert_eq!(doc(&events[0].payload)["clientToken"], "too-big");
    assert_eq!(serialize(&store), before);
    let long_token = serialize(&json!({"state":{},"clientToken":"é".repeat(33)}));
    assert_eq!(
        apply(&mut store, &mqtt_request(PREFIX, "update", 30, &long_token))
            .0
            .status,
        400
    );
    assert_eq!(serialize(&store), before);
}

#[test]
fn state_quota_excludes_client_token_and_envelope() {
    let overhead = serialize(&json!({"v":""})).len();
    let value = "x".repeat(SHADOW_LIMIT - overhead);
    let mut body =
        serialize(&json!({"state":{"desired":{"v":value}},"clientToken":"é".repeat(32)}));
    assert!(body.len() > SHADOW_LIMIT);
    let mut store = Store::default();
    assert_eq!(
        apply(&mut store, &mqtt_request(PREFIX, "update", 1, &body))
            .0
            .status,
        200
    );
    body.resize(PAYLOAD_LIMIT + 1, b' ');
    assert_eq!(
        apply(&mut store, &mqtt_request(PREFIX, "update", 2, &body))
            .0
            .status,
        413
    );
    let get = request("GET", "/things/thing-1/shadow", 3);
    assert_eq!(doc(&apply(&mut store, &get).0.body)["version"], 1);
}

#[test]
fn deletion_and_live_state_survive_json_and_messagepack() {
    let mut store = Store::default();
    let update = mqtt_request(
        NAMED,
        "update",
        10,
        br#"{"state":{"desired":{"a":[1,"x",true,{}]}}}"#,
    );
    assert_eq!(apply(&mut store, &update).0.status, 200);
    assert_eq!(
        apply(
            &mut store,
            &mqtt_request(
                PREFIX,
                "update",
                10,
                br#"{
        "state":{"reported":{"serial":42,"labels":[{"active":true},"device"]}}
    }"#
            )
        )
        .0
        .status,
        200
    );

    let (response, events) = apply(
        &mut store,
        &mqtt_request(
            NAMED,
            "delete",
            20,
            br#"{"version":2,"clientToken":"stale"}"#,
        ),
    );
    assert_eq!(response.status, 409);
    assert_eq!(events[0].topic, format!("{NAMED}/delete/rejected"));
    assert_eq!(doc(&events[0].payload)["clientToken"], "stale");
    let (response, events) = apply(
        &mut store,
        &mqtt_request(NAMED, "delete", 21, br#"{"clientToken":"delete"}"#),
    );
    assert_eq!(response.status, 200);
    assert_eq!(events[0].topic, format!("{NAMED}/delete/accepted"));
    assert_eq!(
        doc(&response.body),
        json!({"version":1,"timestamp":21,"clientToken":"delete"})
    );

    let before = serialize(&store);
    let mut restored: Store = rmp_serde::from_slice(&rmp_serde::to_vec(&store).unwrap()).unwrap();
    assert_eq!(serialize(&restored), before);
    restored = serde_json::from_slice(&before).unwrap();
    let (response, events) = apply(
        &mut restored,
        &mqtt_request(NAMED, "get", 30, br#"{"clientToken":"missing"}"#),
    );
    assert_eq!(response.status, 404);
    assert_eq!(events[0].topic, format!("{NAMED}/get/rejected"));
    assert_eq!(
        doc(&response.body),
        json!({"code":404,"message":"No shadow exists with name: '$controller'","clientToken":"missing"})
    );
    let live = doc(&apply(&mut restored, &mqtt_request(PREFIX, "get", 30, b""))
        .0
        .body);
    assert_eq!(live["state"]["reported"]["serial"], 42);
    assert_eq!(live["metadata"]["reported"]["serial"]["timestamp"], 10);
    assert_eq!(
        live["metadata"]["reported"]["labels"][0]["active"]["timestamp"],
        10
    );

    let mut expired = restored.clone();
    let recreated = mqtt_request(
        NAMED,
        "update",
        21 + VERSION_LIFETIME - 1,
        br#"{"state":{},"version":1}"#,
    );
    let (response, events) = apply(&mut restored, &recreated);
    assert_eq!(doc(&response.body)["version"], 2);
    assert_eq!(doc(&events[1].payload)["previous"], Value::Null);
    assert_eq!(doc(&events[1].payload)["current"]["state"], json!({}));
    let mut reset = recreated;
    reset.now += 2;
    reset.body = br#"{"state":{},"version":0}"#.into();
    assert_eq!(doc(&apply(&mut expired, &reset).0.body)["version"], 1);
}

#[test]
fn list_names_uses_a_scoped_cursor_and_omits_classic_and_deleted_shadows() {
    let mut store = Store::default();
    let mut update = request("POST", "/things/thing-1/shadow", 1);
    update.body = br#"{"state":{}}"#.into();
    assert_eq!(apply(&mut store, &update).0.status, 200);
    for name in ["second", "first", "retired"] {
        update.query.insert("name".into(), name.into());
        assert_eq!(apply(&mut store, &update).0.status, 200);
    }
    let mut delete = request("DELETE", "/things/thing-1/shadow", 2);
    delete.query = update.query;
    assert_eq!(apply(&mut store, &delete).0.status, 200);

    let mut list = request(
        "GET",
        "/api/things/shadow/ListNamedShadowsForThing/thing-1",
        3,
    );
    list.query.insert("pageSize".into(), "1".into());
    let (response, events) = apply(&mut store, &list);
    assert!(events.is_empty());
    let first = doc(&response.body);
    assert_eq!(first["results"], json!(["first"]));
    list.query.insert(
        "nextToken".into(),
        first["nextToken"].as_str().unwrap().into(),
    );
    assert_eq!(
        doc(&apply(&mut store, &list).0.body),
        json!({"results":["second"],"timestamp":3})
    );
    let mut wrong_scope = list.clone();
    wrong_scope.account = "000000000000".into();
    assert_eq!(apply(&mut store, &wrong_scope).0.status, 400);
    list.query.insert("pageSize".into(), "101".into());
    assert_eq!(apply(&mut store, &list).0.status, 400);

    let nonexistent = request(
        "GET",
        "/api/things/shadow/ListNamedShadowsForThing/other-thing",
        5,
    );
    assert_eq!(
        doc(&apply(&mut store, &nonexistent).0.body),
        json!({"results":[],"timestamp":5})
    );
}

#[test]
fn shadow_writes_reclaim_expired_tombstones_in_bounded_batches_after_restore() {
    let mut store = Store::default();
    for i in 0..MAX_EXPIRATIONS_PER_WRITE + 2 {
        let path = format!("/things/old{i:03}/shadow");
        let mut update = request("POST", &path, 1);
        update.body = br#"{"state":{}}"#.into();
        assert_eq!(apply(&mut store, &update).0.status, 200);
        assert_eq!(
            apply(&mut store, &request("DELETE", &path, 2)).0.status,
            200
        );
    }
    let path = "/things/recreated/shadow";
    let mut update = request("POST", path, 3);
    update.body = br#"{"state":{}}"#.into();
    assert_eq!(apply(&mut store, &update).0.status, 200);
    assert_eq!(apply(&mut store, &request("DELETE", path, 4)).0.status, 200);
    update.now = 5;
    assert_eq!(doc(&apply(&mut store, &update).0.body)["version"], 2);

    let bytes = rmp_serde::to_vec(&store).unwrap();
    let mut restored: Store = rmp_serde::from_slice(&bytes).unwrap();
    assert_eq!(store.tombstones, restored.tombstones);
    assert_eq!(restored.tombstones.len(), MAX_EXPIRATIONS_PER_WRITE + 2);
    let boundary = 2 + VERSION_LIFETIME;
    update.now = boundary - 1;
    assert_eq!(apply(&mut restored, &update).0.status, 200);
    update.now = boundary;
    update.body = br#"{"state":{},"version":1}"#.into();
    assert_eq!(apply(&mut restored, &update).0.status, 409);
    assert_eq!(restored.tombstones.len(), MAX_EXPIRATIONS_PER_WRITE + 2);

    update.body = br#"{"state":{}}"#.into();
    assert_eq!(apply(&mut restored, &update).0.status, 200);
    assert_eq!(restored.tombstones.len(), 2);
    assert!(restored.shadows(&update, "old000").is_none());
    assert!(restored.shadows(&update, "old065").is_some());
    update.now = boundary + 2;
    assert_eq!(apply(&mut restored, &update).0.status, 200);
    assert!(restored.tombstones.is_empty());
    assert!(restored.shadows(&update, "old065").is_none());
    assert_eq!(
        doc(&apply(&mut restored, &request("GET", path, update.now))
            .0
            .body)["version"],
        5
    );
}

#[test]
fn shadow_capacity_reserves_tombstone_versions_across_compact_restore() {
    let stored = MAX_EXPIRATIONS_PER_WRITE + 2;
    let mut update = request("POST", "/things/thing-1/shadow", 1);
    update.body = br#"{"state":{}}"#.into();
    let mut store = Store::from(SnapshotStore {
        accounts: BTreeMap::from([(
            update.account.clone(),
            BTreeMap::from([(
                update.region.clone(),
                BTreeMap::from([(
                    "thing-1".into(),
                    (0..stored)
                        .map(|i| (format!("named-{i}"), Record::Deleted { version: 7, at: 1 }))
                        .collect(),
                )]),
            )]),
        )]),
    });
    let bytes = rmp_serde::to_vec(&store).unwrap();
    let mut restored: Store = rmp_serde::from_slice(&bytes).unwrap();
    for store in [&mut store, &mut restored] {
        // Restore counts the real records. Simulate a full store without
        // allocating unrelated shadows that admission will never inspect.
        assert_eq!(store.records, stored);
        store.records = MAX_SHADOW_RECORDS;
        let (rejected, events) = apply(store, &update);
        assert_eq!(rejected.headers["x-amzn-errortype"], "ThrottlingException");
        assert!(events.is_empty());
        assert_eq!(rmp_serde::to_vec(&*store).unwrap(), bytes);

        let mut replace = update.clone();
        replace.query.insert("name".into(), "named-0".into());
        assert_eq!(doc(&apply(store, &replace).0.body)["version"], 8);
        assert_eq!(store.records, MAX_SHADOW_RECORDS);

        let mut later = update.clone();
        later.now = 1 + VERSION_LIFETIME;
        assert_eq!(doc(&apply(store, &later).0.body)["version"], 1);
        assert_eq!(
            store.records,
            MAX_SHADOW_RECORDS + 1 - MAX_EXPIRATIONS_PER_WRITE
        );
    }
    assert_eq!(
        rmp_serde::to_vec(&store).unwrap(),
        rmp_serde::to_vec(&restored).unwrap()
    );
}
