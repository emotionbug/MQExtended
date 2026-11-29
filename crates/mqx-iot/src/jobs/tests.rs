use super::*;
use crate::events::{self, EventType};

const NOW: u64 = 1_731_234_000;
const ACCOUNT: &str = "123456789012";
const REGION: &str = "us-east-1";
const DATA: &str = "iot-jobs-data";
const CONTROL: &str = "iot";
const CREATE_INSTALL: &[u8] = br#"{"document": "{\"task\":\"fixture\"}", "targets": ["arn:aws:iot:us-east-1:123456789012:thing/demo"]}"#;

fn registry(target: Target, name: &str) -> Option<Snapshot<'static>> {
    match (target, name) {
        (Target::Thing, "demo") => Some(Snapshot::Thing("demo-id")),
        (Target::Thing, "nested") => Some(Snapshot::Thing("nested-id")),
        (Target::Thing, "other") => Some(Snapshot::Thing("other-id")),
        (Target::Group, "parent") => Some(Snapshot::Group(vec!["nested".into(), "demo".into()])),
        (Target::Group, "overflow") => {
            Some(Snapshot::Group(vec!["demo".into(); MAX_TARGET_THINGS + 1]))
        }
        _ => None,
    }
}

fn req(scope: &str, method: &str, path: &str, body: &[u8]) -> Request {
    let path: Vec<_> = path
        .trim_start_matches('/')
        .split('/')
        .map(str::to_owned)
        .collect();
    Request {
        action: action(method, &path, scope)
            .expect("SDK route recognized")
            .into(),
        path,
        query: BTreeMap::new(),
        body: body.to_vec(),
        region: REGION.into(),
        account: ACCOUNT.into(),
        now: NOW,
        nonce: [0; 16],
        mqtt: false,
    }
}

fn mqtt_req(topic: &str, body: &[u8]) -> Request {
    let (action, path, query) = mqtt(topic).expect("recognized Jobs request topic");
    Request {
        action: action.into(),
        path,
        query,
        body: body.to_vec(),
        region: REGION.into(),
        account: ACCOUNT.into(),
        now: NOW,
        nonce: [0; 16],
        mqtt: true,
    }
}

fn payload(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).expect("valid response JSON")
}

fn ok(store: &mut Store, r: Request, events: &mut Vec<Event>) -> Value {
    ok_with_config(store, r, &events::Store::default(), events)
}

fn ok_with_config(
    store: &mut Store,
    r: Request,
    config: &events::Store,
    events: &mut Vec<Event>,
) -> Value {
    let result = store.apply(&r, config, events, registry);
    assert_eq!(
        result.status,
        200,
        "{}",
        String::from_utf8_lossy(&result.body)
    );
    if result.body.is_empty() {
        Value::Null
    } else {
        payload(&result.body)
    }
}

fn error(store: &mut Store, r: &Request, status: u16, kind: &str) -> Value {
    let mut events = Vec::new();
    let before = rmp_serde::to_vec_named(store).unwrap();
    let result = store.apply(r, &events::Store::default(), &mut events, registry);
    assert_eq!(
        result.status,
        status,
        "{}",
        String::from_utf8_lossy(&result.body)
    );
    assert_eq!(result.headers["x-amzn-errortype"], kind);
    assert!(events.is_empty());
    assert_eq!(before, rmp_serde::to_vec_named(store).unwrap());
    payload(&result.body)
}

#[test]
fn botocore_wire_shapes_and_terminal_lifecycle() {
    // Request bodies/paths are from botocore's rest-json serializer. Routing receives decoded
    // URI segments, including the %24next emitted by the data Describe operation.
    let mut store = Store::default();
    let mut events = Vec::new();
    assert_eq!(
        ok(
            &mut store,
            req(CONTROL, "PUT", "/jobs/install", CREATE_INSTALL),
            &mut events
        ),
        json!({
            "jobArn": "arn:aws:iot:us-east-1:123456789012:job/install", "jobId": "install",
        })
    );
    assert_eq!(
        events.iter().map(|e| e.topic.as_str()).collect::<Vec<_>>(),
        [
            "$aws/things/demo/jobs/notify",
            "$aws/things/demo/jobs/notify-next",
        ]
    );
    assert!(events.iter().all(|e| e.qos == 1 && !e.retain));
    assert_eq!(
        payload(&events[1].payload)["execution"]["jobDocument"],
        json!({"task": "fixture"})
    );
    events.clear();

    let job = ok(
        &mut store,
        req(CONTROL, "GET", "/jobs/install", b""),
        &mut events,
    );
    assert_eq!(job["job"]["status"], "IN_PROGRESS");
    assert_eq!(job["job"]["createdAt"], NOW);
    assert_eq!(job["job"]["jobProcessDetails"]["numberOfQueuedThings"], 1);
    let doc = ok(
        &mut store,
        req(CONTROL, "GET", "/jobs/install/job-document", b""),
        &mut events,
    );
    assert_eq!(doc, json!({"document": "{\"task\":\"fixture\"}"}));
    let mut control = req(CONTROL, "GET", "/things/demo/jobs/install", b"");
    control.query.insert("executionNumber".into(), "1".into());
    let ctrl = ok(&mut store, control.clone(), &mut events);
    assert_eq!(
        ctrl,
        json!({"execution": {
            "thingArn": "arn:aws:iot:us-east-1:123456789012:thing/demo", "jobId": "install",
            "status": "QUEUED", "queuedAt": NOW, "lastUpdatedAt": NOW, "forceCanceled": false,
            "executionNumber": 1, "versionNumber": 1,
        }})
    );
    let mut describe_next = req(DATA, "GET", "/things/demo/jobs/$next", b"");
    describe_next
        .query
        .insert("includeJobDocument".into(), "false".into());
    assert_eq!(signing_service(&describe_next.action), Some(DATA));
    assert_eq!(signing_service(&control.action), Some(CONTROL));
    assert_eq!(
        resource(&describe_next.action, &describe_next.path, REGION, ACCOUNT).as_deref(),
        Some("arn:aws:iot:us-east-1:123456789012:thing/demo")
    );
    assert_eq!(
        ok(&mut store, describe_next.clone(), &mut events),
        json!({"execution": {
            "thingName": "demo", "jobId": "install", "status": "QUEUED", "queuedAt": NOW,
            "lastUpdatedAt": NOW, "executionNumber": 1, "versionNumber": 1,
        }})
    );

    let mut start = req(
        DATA,
        "PUT",
        "/things/demo/jobs/$next",
        br#"{"statusDetails":{"progress":"one"}}"#,
    );
    start.now += 2;
    let started = ok(&mut store, start, &mut events);
    assert_eq!(
        started["execution"],
        json!({
            "jobId": "install", "thingName": "demo", "jobDocument": "{\"task\":\"fixture\"}",
            "status": "IN_PROGRESS", "statusDetails": {"progress": "one"}, "versionNumber": 2,
            "executionNumber": 1, "startedAt": NOW + 2, "queuedAt": NOW, "lastUpdatedAt": NOW + 2,
        })
    );
    let again = req(
        DATA,
        "PUT",
        "/things/demo/jobs/$next",
        br#"{"statusDetails":{"progress":"ignored-on-retry"}}"#,
    );
    assert_eq!(ok(&mut store, again, &mut events), started);
    assert_eq!(
        ok(&mut store, control.clone(), &mut events)["execution"]["statusDetails"],
        json!({"detailsMap":{"progress":"one"}})
    );
    assert!(events.is_empty());

    let mut update = req(DATA, "POST", "/things/demo/jobs/install",
        br#"{"executionNumber": 1, "expectedVersion": 2, "status": "SUCCEEDED", "includeJobExecutionState": true}"#);
    update.now += 3;
    assert_eq!(
        ok(&mut store, update.clone(), &mut events),
        json!({"executionState": {
            "status": "SUCCEEDED", "statusDetails": {"progress":"one"}, "versionNumber": 3,
        }})
    );
    assert_eq!(
        payload(&events[0].payload),
        json!({"jobs": {}, "timestamp": NOW + 3})
    );
    assert_eq!(payload(&events[1].payload), json!({"timestamp": NOW + 3}));
    events.clear();
    assert_eq!(ok(&mut store, describe_next, &mut events), json!({}));
    assert_eq!(
        ok(
            &mut store,
            req(DATA, "GET", "/things/demo/jobs", b""),
            &mut events
        ),
        json!({"inProgressJobs": [], "queuedJobs": []})
    );
    error(
        &mut store,
        &req(DATA, "GET", "/things/demo/jobs/install", b""),
        410,
        "TerminalStateException",
    );
    error(&mut store, &update, 409, "InvalidStateTransitionException");
    assert_eq!(
        ok(&mut store, control, &mut events)["execution"]["status"],
        "SUCCEEDED"
    );
    let completed = ok(
        &mut store,
        req(CONTROL, "GET", "/jobs/install", b""),
        &mut events,
    );
    assert_eq!(completed["job"]["status"], "COMPLETED");
    assert_eq!(completed["job"]["completedAt"], NOW + 3);
}

#[test]
fn snapshot_fanout_pages_and_isolation() {
    let mut store = Store::default();
    let mut events = Vec::new();
    let group_create = br#"{"targets":["arn:aws:iot:us-east-1:123456789012:thinggroup/parent","arn:aws:iot:us-east-1:123456789012:thing/demo"],"document":"{}","targetSelection":"SNAPSHOT"}"#;
    ok(
        &mut store,
        req(CONTROL, "PUT", "/jobs/group-job", group_create),
        &mut events,
    );
    assert_eq!(events.len(), 4);
    assert!(events[0].topic.starts_with("$aws/things/demo/"));
    assert!(events[2].topic.starts_with("$aws/things/nested/"));
    let mut list = req(CONTROL, "GET", "/jobs/group-job/things", b"");
    list.query.insert("maxResults".into(), "1".into());
    let first = ok(&mut store, list.clone(), &mut events);
    assert_eq!(
        first["executionSummaries"],
        json!([{
            "thingArn": "arn:aws:iot:us-east-1:123456789012:thing/demo",
            "jobExecutionSummary": {"status":"QUEUED","executionNumber":1,"retryAttempt":0,"queuedAt":NOW,"lastUpdatedAt":NOW},
        }])
    );
    list.query.insert(
        "nextToken".into(),
        first["nextToken"].as_str().unwrap().into(),
    );
    let second = ok(&mut store, list.clone(), &mut events);
    assert_eq!(
        second["executionSummaries"][0]["thingArn"],
        "arn:aws:iot:us-east-1:123456789012:thing/nested"
    );
    assert!(second.get("nextToken").is_none());
    list.query.insert("status".into(), "QUEUED".into());
    error(&mut store, &list, 400, "InvalidRequestException");
    error(
        &mut store,
        &req(DATA, "GET", "/things/other/jobs/group-job", b""),
        404,
        "ResourceNotFoundException",
    );
    error(
        &mut store,
        &req(
            DATA,
            "POST",
            "/things/other/jobs/group-job",
            br#"{"status":"IN_PROGRESS","includeJobDocument":true}"#,
        ),
        404,
        "ResourceNotFoundException",
    );
    let mut describe = req(DATA, "GET", "/things/demo/jobs/group-job", b"");
    describe.account = "432109876543".into();
    error(&mut store, &describe, 404, "ResourceNotFoundException");
    describe.account = ACCOUNT.into();
    describe.region = "us-west-2".into();
    error(&mut store, &describe, 404, "ResourceNotFoundException");
    describe.region = REGION.into();
    let mut fresh_events = Vec::new();
    let recreated = |target, name: &str| match (target, name) {
        (Target::Thing, "demo") => Some(Snapshot::Thing("new-owner")),
        _ => registry(target, name),
    };
    let result = store.apply(
        &describe,
        &events::Store::default(),
        &mut fresh_events,
        recreated,
    );
    assert_eq!(result.status, 404);
    assert!(!payload(&result.body).to_string().contains("jobDocument"));
    let response = store.apply(
        &req(CONTROL, "PUT", "/jobs/group-job/cancel", b"{}"),
        &events::Store::default(),
        &mut fresh_events,
        recreated,
    );
    assert_eq!(response.status, 200);
    assert!(
        fresh_events
            .iter()
            .all(|e| e.topic.starts_with("$aws/things/nested/"))
    );
}

#[test]
fn mqtt_queue_order_optimistic_conflict_and_restart() {
    let mut store = Store::default();
    let mut events = Vec::new();
    for id in ["z-first", "a-second"] {
        ok(
            &mut store,
            req(CONTROL, "PUT", &format!("/jobs/{id}"), CREATE_INSTALL),
            &mut events,
        );
    }
    events.clear();
    let get = mqtt_req("$aws/things/demo/jobs/get", br#"{"clientToken":"pending"}"#);
    let pending = ok(&mut store, get.clone(), &mut events);
    assert_eq!(pending["queuedJobs"][0]["jobId"], "z-first");
    assert_eq!(pending["queuedJobs"][1]["jobId"], "a-second");
    assert_eq!(pending["clientToken"], "pending");
    assert_eq!(pending["timestamp"], NOW);
    assert_eq!(
        reply_topic(&get, 200).as_deref(),
        Some("$aws/things/demo/jobs/get/accepted")
    );
    assert!(events.is_empty());
    let manual_start = mqtt_req(
        "$aws/things/demo/jobs/a-second/update",
        br#"{"status":"IN_PROGRESS","expectedVersion":"1","clientToken":"start"}"#,
    );
    assert_eq!(
        ok(&mut store, manual_start, &mut events),
        json!({"clientToken":"start","timestamp":NOW})
    );
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].topic, "$aws/things/demo/jobs/notify-next");
    assert_eq!(
        payload(&events[0].payload)["execution"]["jobId"],
        "a-second"
    );
    events.clear();
    let bytes = rmp_serde::to_vec_named(&store).unwrap();
    let mut store: Store = rmp_serde::from_slice(&bytes).unwrap();
    let start = mqtt_req(
        "$aws/things/demo/jobs/start-next",
        br#"{"clientToken":"retry"}"#,
    );
    let resumed = ok(&mut store, start, &mut events);
    assert_eq!(resumed["execution"]["jobId"], "a-second");
    assert_eq!(resumed["execution"]["versionNumber"], 2);
    assert_eq!(
        resumed["execution"]["jobDocument"],
        json!({"task":"fixture"})
    );
    let stale = mqtt_req(
        "$aws/things/demo/jobs/a-second/update",
        br#"{"status":"FAILED","expectedVersion":1,"clientToken":"stale"}"#,
    );
    let rejection = error(&mut store, &stale, 409, "InvalidStateTransitionException");
    assert_eq!(
        reply_topic(&stale, 409).as_deref(),
        Some("$aws/things/demo/jobs/a-second/update/rejected")
    );
    assert_eq!(rejection["code"], "VersionMismatch");
    assert_eq!(
        rejection["executionState"],
        json!({"status":"IN_PROGRESS","versionNumber":2})
    );
    assert_eq!(rejection["clientToken"], "stale");
    let mut delete = req(CONTROL, "DELETE", "/jobs/a-second", b"");
    delete.query.insert("force".into(), "true".into());
    ok(&mut store, delete, &mut events);
    ok(
        &mut store,
        req(CONTROL, "PUT", "/jobs/a-second", CREATE_INSTALL),
        &mut events,
    );
    let previous_execution = req(
        DATA,
        "POST",
        "/things/demo/jobs/a-second",
        br#"{"status":"IN_PROGRESS","executionNumber":2,"expectedVersion":1}"#,
    );
    error(
        &mut store,
        &previous_execution,
        404,
        "ResourceNotFoundException",
    );
    let spoof = mqtt_req(
        "$aws/things/demo/jobs/a-second/get",
        br#"{"thingName":"other","clientToken":"forged"}"#,
    );
    assert_eq!(
        error(&mut store, &spoof, 400, "InvalidRequestException")["clientToken"],
        "forged"
    );
    assert!(reserved_mqtt("$aws/things/demo/jobs/a-second/get/accepted"));
    assert!(mqtt("$aws/things/demo/jobs/a-second/get/accepted").is_none());
    assert!(mqtt("$aws/things/demo/jobs/$next/update").is_none());
    assert!(!reserved_mqtt(
        "$aws/things/demo/jobs-not/jobs/a-second/get"
    ));
}

#[test]
fn rejects_unsupported_options_and_partial_target_expansion() {
    let mut store = Store::default();
    let mut events = Vec::new();
    for body in [
        br#"{"documentSource":"https://example.test/s3","targets":["arn:aws:iot:us-east-1:123456789012:thing/demo"]}"#.as_slice(),
        br#"{"targets":["arn:aws:iot:us-east-1:123456789012:thing/demo"],"document":"{}","targetSelection":"CONTINUOUS"}"#,
        br#"{"targets":["arn:aws:iot:us-east-1:432109876543:thing/demo"],"document":"{}"}"#,
        br#"{"targets":["arn:aws:iot:us-east-1:123456789012:thing/demo"],"document":"[]"}"#,
        br#"{"targets":["arn:aws:iot:us-east-1:123456789012:thing/demo"],"document":"{}","schedulingConfig":null}"#,
    ] {
        error(&mut store, &req(CONTROL, "PUT", "/jobs/install", body), 400, "InvalidRequestException");
    }
    let missing_target = br#"{"targets":["arn:aws:iot:us-east-1:123456789012:thing/demo","arn:aws:iot:us-east-1:123456789012:thing/absent"],"document":"{}"}"#;
    error(
        &mut store,
        &req(CONTROL, "PUT", "/jobs/install", missing_target),
        404,
        "ResourceNotFoundException",
    );
    let overflow = br#"{"targets":["arn:aws:iot:us-east-1:123456789012:thinggroup/overflow"],"document":"{}"}"#;
    error(
        &mut store,
        &req(CONTROL, "PUT", "/jobs/install", overflow),
        410,
        "LimitExceededException",
    );
    ok(
        &mut store,
        req(CONTROL, "PUT", "/jobs/install", CREATE_INSTALL),
        &mut events,
    );
    error(
        &mut store,
        &req(
            DATA,
            "PUT",
            "/things/demo/jobs/$next",
            br#"{"stepTimeoutInMinutes":1}"#,
        ),
        400,
        "InvalidRequestException",
    );
    let duplicate = mqtt_req(
        "$aws/things/demo/jobs/install/update",
        br#"{"status":"IN_PROGRESS","expectedVersion":2,"expectedVersion":1}"#,
    );
    assert_eq!(
        error(&mut store, &duplicate, 400, "InvalidRequestException")["code"],
        "InvalidRequest"
    );
}

#[test]
fn control_cancellation_respects_force_versions_and_terminal_executions() {
    let mut store = Store::default();
    let mut events = Vec::new();
    let group =
        br#"{"targets":["arn:aws:iot:us-east-1:123456789012:thinggroup/parent"],"document":"{}"}"#;
    ok(
        &mut store,
        req(CONTROL, "PUT", "/jobs/rollout", group),
        &mut events,
    );
    ok(
        &mut store,
        req(DATA, "PUT", "/things/demo/jobs/$next", b"{}"),
        &mut events,
    );
    events.clear();

    let delete_job = req(CONTROL, "DELETE", "/jobs/rollout", b"");
    error(
        &mut store,
        &delete_job,
        409,
        "InvalidStateTransitionException",
    );
    let stale_cancel = req(
        CONTROL,
        "PUT",
        "/things/demo/jobs/rollout/cancel",
        br#"{"expectedVersion":1}"#,
    );
    error(&mut store, &stale_cancel, 409, "VersionConflictException");
    let mut cancel = req(
        CONTROL,
        "PUT",
        "/things/demo/jobs/rollout/cancel",
        br#"{"expectedVersion":2,"statusDetails":{"reason":"service-window"}}"#,
    );
    error(&mut store, &cancel, 409, "InvalidStateTransitionException");
    ok(
        &mut store,
        req(
            CONTROL,
            "PUT",
            "/jobs/rollout/cancel",
            br#"{"reasonCode":"MAINTENANCE","comment":"end rollout"}"#,
        ),
        &mut events,
    );
    assert_eq!(events.len(), 2);
    assert!(
        events
            .iter()
            .all(|e| e.topic.starts_with("$aws/things/nested/"))
    );
    let desc = ok(
        &mut store,
        req(CONTROL, "GET", "/jobs/rollout", b""),
        &mut events,
    );
    assert_eq!(desc["job"]["status"], "CANCELED");
    assert_eq!(desc["job"]["forceCanceled"], false);
    assert_eq!(desc["job"]["reasonCode"], "MAINTENANCE");
    assert_eq!(
        desc["job"]["jobProcessDetails"]["numberOfInProgressThings"],
        1
    );
    assert_eq!(
        desc["job"]["jobProcessDetails"]["numberOfCanceledThings"],
        1
    );

    cancel.query.insert("force".into(), "true".into());
    assert_eq!(ok(&mut store, cancel, &mut events), Value::Null);
    let list = ok(
        &mut store,
        req(CONTROL, "GET", "/things/demo/jobs", b""),
        &mut events,
    );
    assert_eq!(list["executionSummaries"][0]["jobId"], "rollout");
    assert_eq!(
        list["executionSummaries"][0]["jobExecutionSummary"]["status"],
        "CANCELED"
    );
    let wrong_exec = req(
        CONTROL,
        "DELETE",
        "/things/demo/jobs/rollout/executionNumber/2",
        b"",
    );
    error(&mut store, &wrong_exec, 404, "ResourceNotFoundException");
    let delete_exec = req(
        CONTROL,
        "DELETE",
        "/things/demo/jobs/rollout/executionNumber/1",
        b"",
    );
    assert_eq!(ok(&mut store, delete_exec, &mut events), Value::Null);
    assert_eq!(ok(&mut store, delete_job, &mut events), Value::Null);
    error(
        &mut store,
        &req(CONTROL, "GET", "/jobs/rollout", b""),
        404,
        "ResourceNotFoundException",
    );
}

fn update_event_config(config: &mut events::Store, body: &[u8]) {
    let mut request = req(CONTROL, "GET", "/jobs", body);
    request.action = "UpdateEventConfigurations".into();
    assert_eq!(config.apply(&request).status, 200);
}

#[test]
fn sends_opt_in_lifecycle_monitoring_events_without_synthetic_states_or_documents() {
    let mut store = Store::default();
    let mut config = events::Store::default();
    let mut emitted = Vec::new();
    ok_with_config(
        &mut store,
        req(CONTROL, "PUT", "/jobs/install", CREATE_INSTALL),
        &config,
        &mut emitted,
    );
    assert_eq!(emitted.len(), 2);
    assert!(emitted.iter().all(|e| e.topic.starts_with("$aws/things/")));
    emitted.clear();

    update_event_config(
        &mut config,
        br#"{"eventConfigurations":{"JOB":{"Enabled":true},"JOB_EXECUTION":{"Enabled":true}}}"#,
    );
    assert!(config.enabled(EventType::Job));
    assert!(config.enabled(EventType::JobExecution));
    ok_with_config(
        &mut store,
        req(DATA, "PUT", "/things/demo/jobs/$next", b"{}"),
        &config,
        &mut emitted,
    );
    assert!(emitted.is_empty());
    let mut done = mqtt_req("$aws/things/demo/jobs/install/update",
        br#"{"status":"SUCCEEDED","expectedVersion":2,"statusDetails":{"result":"ok"},"clientToken":"private","includeJobDocument":true}"#);
    done.now += 3;
    done.nonce[0] = 1;
    let reply = ok_with_config(&mut store, done.clone(), &config, &mut emitted);
    assert_eq!(reply["clientToken"], "private");
    assert_eq!(reply["jobDocument"], json!({"task":"fixture"}));
    assert_eq!(
        emitted[0].topic,
        "$aws/events/jobExecution/install/succeeded"
    );
    assert_eq!(emitted[1].topic, "$aws/events/job/install/completed");
    assert_eq!(emitted.len(), 4);
    for event in &emitted[..2] {
        assert_eq!(event.qos, 1);
        assert!(!event.retain);
        let text = std::str::from_utf8(&event.payload).unwrap();
        assert!(
            !text.contains("jobDocument")
                && !text.contains("clientToken")
                && !text.contains("fixture")
        );
    }
    let execution = payload(&emitted[0].payload);
    let job = payload(&emitted[1].payload);
    let execution_event_id = execution["eventId"].as_str().unwrap();
    let job_event_id = job["eventId"].as_str().unwrap();
    assert_ne!(execution_event_id, job_event_id);
    assert!(uuid::Uuid::parse_str(execution_event_id).is_ok());
    assert!(uuid::Uuid::parse_str(job_event_id).is_ok());
    assert_eq!(
        execution,
        json!({
            "eventType":"JOB_EXECUTION", "eventId":execution_event_id, "operation":"succeeded", "timestamp":NOW + 3,
            "jobId":"install", "thingArn":"arn:aws:iot:us-east-1:123456789012:thing/demo",
            "status":"SUCCEEDED", "statusDetails":{"result":"ok"},
        })
    );
    assert_eq!(
        job,
        json!({
            "eventType":"JOB", "eventId":job_event_id, "operation":"completed", "timestamp":NOW + 3,
            "jobId":"install", "status":"COMPLETED", "targetSelection":"SNAPSHOT",
            "targets":["arn:aws:iot:us-east-1:123456789012:thing/demo"],
            "createdAt":NOW * 1000, "lastUpdatedAt":(NOW + 3) * 1000, "completedAt":(NOW + 3) * 1000,
            "jobProcessDetails":{
                "numberOfCanceledThings":0, "numberOfRejectedThings":0, "numberOfFailedThings":0,
                "numberOfRemovedThings":0, "numberOfSucceededThings":1,
            },
        })
    );
    emitted.clear();
    assert_eq!(
        store.apply(&done, &config, &mut emitted, registry).status,
        409
    );
    assert!(emitted.is_empty());

    update_event_config(
        &mut config,
        br#"{"eventConfigurations":{"JOB_EXECUTION":{"Enabled":false}}}"#,
    );
    ok_with_config(
        &mut store,
        req(CONTROL, "DELETE", "/jobs/install", b""),
        &config,
        &mut emitted,
    );
    assert_eq!(emitted.len(), 1);
    assert_eq!(emitted[0].topic, "$aws/events/job/install/deleted");
    assert_eq!(payload(&emitted[0].payload)["status"], "DELETED");
}

#[test]
fn cancellation_emits_distinct_execution_events_for_all_committed_targets() {
    let mut store = Store::default();
    let mut config = events::Store::default();
    let mut emitted = Vec::new();
    let group =
        br#"{"targets":["arn:aws:iot:us-east-1:123456789012:thinggroup/parent"],"document":"{}"}"#;
    update_event_config(
        &mut config,
        br#"{"eventConfigurations":{"JOB":{"Enabled":true},"JOB_EXECUTION":{"Enabled":true}}}"#,
    );
    ok_with_config(
        &mut store,
        req(CONTROL, "PUT", "/jobs/group", group),
        &config,
        &mut emitted,
    );
    emitted.clear();
    let cancel = req(CONTROL, "PUT", "/jobs/group/cancel", b"{}");
    let mut replica = store.clone();
    let mut replay = Vec::new();
    ok_with_config(&mut store, cancel.clone(), &config, &mut emitted);
    ok_with_config(&mut replica, cancel, &config, &mut replay);
    assert_eq!(emitted, replay);
    assert_eq!(
        emitted[..3]
            .iter()
            .map(|e| e.topic.as_str())
            .collect::<Vec<_>>(),
        [
            "$aws/events/jobExecution/group/canceled",
            "$aws/events/jobExecution/group/canceled",
            "$aws/events/job/group/canceled",
        ]
    );
    let demo = payload(&emitted[0].payload);
    let nested = payload(&emitted[1].payload);
    assert_eq!(
        demo["thingArn"],
        "arn:aws:iot:us-east-1:123456789012:thing/demo"
    );
    assert_eq!(
        nested["thingArn"],
        "arn:aws:iot:us-east-1:123456789012:thing/nested"
    );
    assert_ne!(demo["eventId"], nested["eventId"]);
    emitted.clear();
    ok_with_config(
        &mut store,
        req(CONTROL, "DELETE", "/jobs/group", b""),
        &config,
        &mut emitted,
    );
    assert_eq!(
        emitted.iter().map(|e| e.topic.as_str()).collect::<Vec<_>>(),
        [
            "$aws/events/jobExecution/group/deleted",
            "$aws/events/jobExecution/group/deleted",
            "$aws/events/job/group/deleted",
        ]
    );
    assert_eq!(payload(&emitted[0].payload)["status"], "DELETED");
}

#[test]
fn create_job_and_common_tags_use_botocore_wire_shapes() {
    const ARN: &str = "arn:aws:iot:us-east-1:123456789012:job/install";
    let mut store = Store::default();
    let mut emitted = Vec::new();
    let create = br#"{"targets": ["arn:aws:iot:us-east-1:123456789012:thing/demo"], "document": "{}", "tags": [{"Key": "environment", "Value": "test"}]}"#;
    ok(
        &mut store,
        req(CONTROL, "PUT", "/jobs/install", create),
        &mut emitted,
    );
    let mut tag_request = req(CONTROL, "GET", "/jobs", b"");
    tag_request.action = "ListTagsForResource".into();
    tag_request.path = vec!["tags".into()];
    tag_request.query.insert("resourceArn".into(), ARN.into());
    let tags = |store: &mut Store| payload(&store.tags(&tag_request, ARN).body)["tags"].clone();
    assert_eq!(
        tags(&mut store),
        json!([{"Key":"environment","Value":"test"}])
    );
    let mut update = tag_request.clone();
    update.action = "TagResource".into();
    update.query.clear();
    update.body = br#"{"resourceArn":"arn:aws:iot:us-east-1:123456789012:job/install","tags":[{"Key":"environment","Value":"local"}]}"#.to_vec();
    assert_eq!(store.tags(&update, ARN).status, 200);
    assert_eq!(
        tags(&mut store),
        json!([{"Key":"environment","Value":"local"}])
    );
    update.action = "UntagResource".into();
    update.path = vec!["untag".into()];
    update.body = br#"{"resourceArn":"arn:aws:iot:us-east-1:123456789012:job/install","tagKeys":["environment"]}"#.to_vec();
    assert_eq!(store.tags(&update, ARN).status, 200);
    assert_eq!(tags(&mut store), json!([]));
}

#[test]
fn deleting_a_thing_completes_its_pending_executions_without_reusing_them() {
    let mut store = crate::Store::default();
    let mut emitted = Vec::new();
    let control = |method: &str, path: &str, body: &[u8]| {
        let mut request = req(CONTROL, "GET", "/jobs", body);
        request.path = path[1..].split('/').map(str::to_owned).collect();
        request.action = crate::route_for_service(method, &request.path, CONTROL)
            .unwrap()
            .into();
        request
    };
    let mut create = control("POST", "/things/demo", b"{}");
    create.nonce = [1; 16];
    assert_eq!(store.apply(&create, &mut emitted).status, 200);
    let configure = control(
        "PATCH",
        "/event-configurations",
        br#"{"eventConfigurations":{"JOB":{"Enabled":true},"JOB_EXECUTION":{"Enabled":true}}}"#,
    );
    assert_eq!(store.apply(&configure, &mut emitted).status, 200);
    for id in ["rolling", "waiting"] {
        let job = req(CONTROL, "PUT", &format!("/jobs/{id}"), CREATE_INSTALL);
        assert_eq!(store.apply(&job, &mut emitted).status, 200);
    }
    let start = req(DATA, "PUT", "/things/demo/jobs/$next", b"{}");
    assert_eq!(
        payload(&store.apply(&start, &mut emitted).body)["execution"]["jobId"],
        "rolling"
    );
    emitted.clear();

    let mut delete = control("DELETE", "/things/demo", b"");
    delete.query.insert("expectedVersion".into(), "2".into());
    let before = rmp_serde::to_vec_named(&store).unwrap();
    assert_eq!(store.apply(&delete, &mut emitted).status, 409);
    assert!(emitted.is_empty());
    assert_eq!(rmp_serde::to_vec_named(&store).unwrap(), before);

    delete.query.clear();
    delete.now += 1;
    delete.nonce = [2; 16];
    assert_eq!(store.apply(&delete, &mut emitted).status, 200);
    assert_eq!(
        emitted.iter().map(|e| e.topic.as_str()).collect::<Vec<_>>(),
        [
            "$aws/events/jobExecution/rolling/removed",
            "$aws/events/job/rolling/completed",
            "$aws/events/jobExecution/waiting/removed",
            "$aws/events/job/waiting/completed",
        ]
    );
    assert_eq!(payload(&emitted[0].payload)["status"], "REMOVED");
    assert_eq!(
        payload(&emitted[1].payload)["jobProcessDetails"]["numberOfRemovedThings"],
        1
    );
    emitted.clear();
    assert_eq!(store.apply(&delete, &mut emitted).status, 200);
    assert!(emitted.is_empty());

    let mut restored: crate::Store =
        rmp_serde::from_slice(&rmp_serde::to_vec_named(&store).unwrap()).unwrap();
    create.nonce = [3; 16];
    assert_eq!(restored.apply(&create, &mut emitted).status, 200);
    let history = req(CONTROL, "GET", "/jobs/rolling/things", b"");
    let response = restored.apply(&history, &mut emitted);
    assert_eq!(
        payload(&response.body)["executionSummaries"][0]["jobExecutionSummary"]["status"],
        "REMOVED"
    );
    let queue = req(DATA, "GET", "/things/demo/jobs", b"");
    assert_eq!(
        payload(&restored.apply(&queue, &mut emitted).body),
        json!({"inProgressJobs": [], "queuedJobs": []})
    );
    let old = req(DATA, "GET", "/things/demo/jobs/rolling", b"");
    assert_eq!(restored.apply(&old, &mut emitted).status, 404);
    assert!(emitted.is_empty());
}

#[test]
fn paginated_jobs_resume_after_the_row_that_supplied_the_cursor_is_deleted() {
    let mut store = Store::default();
    let mut emitted = Vec::new();
    for id in ["c", "a", "b"] {
        ok(
            &mut store,
            req(CONTROL, "PUT", &format!("/jobs/{id}"), CREATE_INSTALL),
            &mut emitted,
        );
    }
    let mut list = req(CONTROL, "GET", "/things/demo/jobs", b"");
    list.query.insert("maxResults".into(), "1".into());
    list.query.insert("status".into(), "QUEUED".into());
    let page = ok(&mut store, list.clone(), &mut emitted);
    assert_eq!(page["executionSummaries"][0]["jobId"], "a");
    list.query.insert(
        "nextToken".into(),
        page["nextToken"].as_str().unwrap().into(),
    );

    let mut delete = req(CONTROL, "DELETE", "/jobs/a", b"");
    delete.query.insert("force".into(), "true".into());
    ok(&mut store, delete, &mut emitted);
    list.query.insert("maxResults".into(), "2".into());
    let tail = ok(&mut store, list, &mut emitted);
    let rows = tail["executionSummaries"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["jobId"], "b");
    assert_eq!(rows[1]["jobId"], "c");
    assert!(tail.get("nextToken").is_none());
}

#[test]
fn device_job_indexes_match_authoritative_executions_after_compact_restore() {
    let mut store = Store::default();
    let mut events = Vec::new();
    for id in ["c", "a", "b"] {
        ok(
            &mut store,
            req(CONTROL, "PUT", &format!("/jobs/{id}"), CREATE_INSTALL),
            &mut events,
        );
    }
    let update = req(
        DATA,
        "POST",
        "/things/demo/jobs/a",
        br#"{"status":"IN_PROGRESS"}"#,
    );
    ok(&mut store, update.clone(), &mut events);
    let bytes = rmp_serde::to_vec(&store).unwrap();
    let mut restored: Store = rmp_serde::from_slice(&bytes).unwrap();

    let verify = |store: &Store| {
        let tenant = store.tenant(&update).unwrap();
        let history: Vec<_> = tenant
            .jobs
            .iter()
            .filter_map(|(id, job)| Some((id.as_str(), job.execution("demo", "demo-id")?)))
            .collect();
        let mut expected: Vec<_> = history
            .iter()
            .copied()
            .filter(|(_, e)| e.status.pending())
            .collect();
        expected.sort_unstable_by_key(|(_, e)| e.queue_key());
        assert_eq!(
            tenant
                .pending("demo", "demo-id")
                .map(|(id, _, e)| (id, e.number))
                .collect::<Vec<_>>(),
            expected
                .into_iter()
                .map(|(id, e)| (id, e.number))
                .collect::<Vec<_>>()
        );
        assert_eq!(
            tenant
                .executions_for("demo", "demo-id", (Bound::Unbounded, Bound::Unbounded))
                .map(|(id, _, e)| (id, e.number))
                .collect::<Vec<_>>(),
            history
                .into_iter()
                .map(|(id, e)| (id, e.number))
                .collect::<Vec<_>>()
        );
        for job in tenant.jobs.values() {
            assert_eq!(
                job.pending,
                job.executions
                    .values()
                    .filter(|e| e.status.pending())
                    .count()
            );
        }
        assert!(tenant.next("demo", "replacement-id").is_none());
    };
    verify(&store);
    verify(&restored);
    let mut delete = req(
        CONTROL,
        "DELETE",
        "/things/demo/jobs/b/executionNumber/3",
        b"",
    );
    delete.query.insert("force".into(), "true".into());
    let mut cancel = req(CONTROL, "PUT", "/jobs/c/cancel", b"{}");
    cancel.query.insert("force".into(), "true".into());
    for r in [
        req(
            DATA,
            "POST",
            "/things/demo/jobs/a",
            br#"{"status":"SUCCEEDED"}"#,
        ),
        mqtt_req("$aws/things/demo/jobs/start-next", b"{}"),
        delete,
        cancel,
        req(CONTROL, "DELETE", "/jobs/a", b""),
    ] {
        events.clear();
        let mut restored_events = Vec::new();
        assert_eq!(
            ok(&mut store, r.clone(), &mut events),
            ok(&mut restored, r, &mut restored_events)
        );
        assert_eq!(events, restored_events);
        verify(&store);
        verify(&restored);
    }
}

#[test]
fn create_job_reclaims_expired_terminal_history_only_if_admitted() {
    let mut store = Store::default();
    let mut tenant = Tenant::default();
    for (id, start) in std::iter::once(0)
        .chain((1..MAX_EXECUTIONS).step_by(MAX_TARGET_THINGS))
        .enumerate()
    {
        let completed = id == 0;
        let end = if completed {
            1
        } else {
            (start + MAX_TARGET_THINGS).min(MAX_EXECUTIONS)
        };
        let executions = (start..end)
            .map(|i| {
                (
                    format!("node-{}", i % MAX_TARGET_THINGS),
                    Execution {
                        thing_id: format!("device-{}", i % MAX_TARGET_THINGS),
                        number: i as i64 + 1,
                        version: 1,
                        status: if completed {
                            Status::Succeeded
                        } else {
                            Status::Queued
                        },
                        details: None,
                        queued: NOW,
                        started: None,
                        updated: NOW,
                        force_canceled: false,
                    },
                )
            })
            .collect();
        tenant.insert_job(
            &format!("batch-{id:02}"),
            Job {
                document: "{}".into(),
                targets: vec![format!("arn:aws:iot:{REGION}:{ACCOUNT}:thinggroup/fleet")],
                description: None,
                created: NOW,
                updated: NOW,
                completed: completed.then_some(NOW),
                cancellation: None,
                executions,
                tags: BTreeMap::new(),
                pending: if completed { 0 } else { end - start },
            },
        );
    }
    store
        .regions
        .insert(REGION.into(), BTreeMap::from([(ACCOUNT.into(), tenant)]));
    store.last_execution = MAX_EXECUTIONS as i64;
    let bytes = rmp_serde::to_vec(&store).unwrap();
    let mut restored: Store = rmp_serde::from_slice(&bytes).unwrap();
    let mut create = req(CONTROL, "PUT", "/jobs/new", CREATE_INSTALL);
    for store in [&mut store, &mut restored] {
        create.now = NOW + JOB_HISTORY_SECONDS - 1;
        error(store, &create, 410, "LimitExceededException");

        create.now += 1;
        let mut oversized = create.clone();
        oversized.body = format!(
            r#"{{"document":"{{}}","targets":["arn:aws:iot:{REGION}:{ACCOUNT}:thing/demo","arn:aws:iot:{REGION}:{ACCOUNT}:thing/other"]}}"#
        ).into_bytes();
        error(store, &oversized, 410, "LimitExceededException");
        assert_eq!(rmp_serde::to_vec(&*store).unwrap(), bytes);

        ok(store, create.clone(), &mut Vec::new());
        let tenant = store.tenant(&create).unwrap();
        assert!(!tenant.jobs.contains_key("batch-00"));
        assert!(tenant.jobs.contains_key("batch-01"));
        assert!(!tenant.by_thing["node-0"].all.contains("batch-00"));
        assert_eq!(
            tenant.next("demo", "demo-id").unwrap().2.number,
            MAX_EXECUTIONS as i64 + 1
        );
        assert_eq!(
            tenant
                .jobs
                .values()
                .map(|job| job.executions.len())
                .sum::<usize>(),
            MAX_EXECUTIONS
        );
    }
}
