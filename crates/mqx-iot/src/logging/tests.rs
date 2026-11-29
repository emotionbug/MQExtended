use serde_json::Value;

use super::*;

const ACCOUNT: &str = "123456789012";
const REGION: &str = "us-east-1";
const ROLE: &str = "arn:aws:iam::123456789012:role/logging";
const PRINCIPAL: &str = "aaaabbbbccccddddeeeeffff0000111122223333444455556666777788889999";
const DEVICE: &str = "arn:aws:iot:us-east-1:123456789012:cert/aaaabbbbccccddddeeeeffff0000111122223333444455556666777788889999";

fn sink() -> Sink {
    Sink {
        role_arn: ROLE.into(),
        region: REGION.into(),
        log_group_name: "AWSIotLogsV2".into(),
        fingerprint: [19; 32],
    }
}

fn request(action: &str, query: &[(&str, &str)], body: Option<Value>, nonce: u8) -> Request {
    Request {
        action: action.into(),
        path: Vec::new(),
        query: query.iter().map(|&(k, v)| (k.into(), v.into())).collect(),
        body: body.map_or_else(Vec::new, |body| serde_json::to_vec(&body).unwrap()),
        region: REGION.into(),
        account: ACCOUNT.into(),
        now: 1_700_000_000,
        nonce: [nonce; 16],
        mqtt: false,
    }
}

fn change(kind: &str, name: &str, level: Level) -> Request {
    request(
        "SetV2LoggingLevel",
        &[],
        Some(json!({"logTarget":{"targetType":kind,"targetName":name},"logLevel":level})),
        0,
    )
}

fn initial(level: Level) -> Request {
    request(
        "SetV2LoggingOptions",
        &[],
        Some(json!({"roleArn":ROLE,"defaultLogLevel":level})),
        1,
    )
}

fn apply(store: &mut Store, request: Request, binding: Option<&Sink>) -> Response {
    match Control::parse(&request) {
        Ok(control) => store.apply(control, binding, |group| group == "fleet"),
        Err(error) => error,
    }
}

fn event(kind: EventKind) -> Event<'static> {
    Event {
        kind,
        client_id: "device-a",
        principal_id: Some(PRINCIPAL),
        source_ip: Some("2001:db8::1".parse().unwrap()),
        timestamp_ms: 1_700_000_000_123,
    }
}

#[test]
fn exact_model_validation_binding_and_pagination() {
    let mut store = Store::default();
    let sink = sink();
    for (method, uri, op) in [
        ("GET", "v2LoggingOptions", "GetV2LoggingOptions"),
        ("POST", "v2LoggingOptions", "SetV2LoggingOptions"),
        ("GET", "v2LoggingLevel", "ListV2LoggingLevels"),
        ("POST", "v2LoggingLevel", "SetV2LoggingLevel"),
        ("DELETE", "v2LoggingLevel", "DeleteV2LoggingLevel"),
    ] {
        let path = [uri.into()];
        assert_eq!(crate::route_for_service(method, &path, "iot"), Some(op));
        assert_eq!(crate::signing_service(op), "iot");
        assert_eq!(crate::resource(op, &path, REGION, ACCOUNT), "*");
    }
    assert_eq!(
        apply(
            &mut store,
            request("GetV2LoggingOptions", &[], None, 0),
            None
        )
        .status,
        404
    );
    assert_eq!(apply(&mut store, initial(Level::Info), None).status, 503);
    assert_eq!(
        apply(
            &mut store,
            request(
                "SetV2LoggingOptions",
                &[],
                Some(json!({"roleArn":ROLE,"defaultLogLevel":"INFO","eventConfigurations":[]})),
                0
            ),
            Some(&sink)
        )
        .status,
        400
    );
    assert_eq!(
        apply(
            &mut store,
            request("GetV2LoggingOptions", &[("verbose", "true")], None, 0),
            Some(&sink)
        )
        .status,
        400
    );
    assert_eq!(
        Control::parse(&initial(Level::Info)).unwrap().pass_role(),
        Some(ROLE)
    );
    assert_eq!(
        apply(&mut store, initial(Level::Info), Some(&sink)).status,
        200
    );
    assert_eq!(
        apply(
            &mut store,
            change("CLIENT_ID", "device-b", Level::Debug),
            None
        )
        .status,
        503
    );
    assert_eq!(
        apply(
            &mut store,
            change("THING_GROUP", "missing", Level::Warn),
            Some(&sink)
        )
        .status,
        400
    );
    assert_eq!(
        apply(
            &mut store,
            change("CLIENT_ID", "device-b", Level::Debug),
            Some(&sink)
        )
        .status,
        200
    );
    assert_eq!(
        apply(
            &mut store,
            change("CLIENT_ID", "device-a", Level::Warn),
            Some(&sink)
        )
        .status,
        200
    );
    assert_eq!(
        apply(
            &mut store,
            change("DEFAULT", "default", Level::Debug),
            Some(&sink)
        )
        .status,
        400
    );
    let opts = apply(
        &mut store,
        request("GetV2LoggingOptions", &[("verbose", "false")], None, 0),
        None,
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&opts.body).unwrap(),
        json!({"roleArn":ROLE,"defaultLogLevel":"INFO","disableAllLogs":false})
    );
    let first = apply(
        &mut store,
        request(
            "ListV2LoggingLevels",
            &[("targetType", "CLIENT_ID"), ("maxResults", "1")],
            None,
            0,
        ),
        None,
    );
    let first = serde_json::from_slice::<Value>(&first.body).unwrap();
    assert_eq!(
        first["logTargetConfigurations"],
        json!([{"logLevel":"WARN","logTarget":{"targetType":"CLIENT_ID","targetName":"device-a"}}])
    );
    let token = first["nextToken"].as_str().unwrap();
    let second = apply(
        &mut store,
        request(
            "ListV2LoggingLevels",
            &[("targetType", "CLIENT_ID"), ("nextToken", token)],
            None,
            0,
        ),
        None,
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&second.body).unwrap(),
        json!({"logTargetConfigurations":[{"logLevel":"DEBUG","logTarget":{"targetType":"CLIENT_ID","targetName":"device-b"}}]})
    );
    assert_eq!(
        apply(
            &mut store,
            request(
                "ListV2LoggingLevels",
                &[("targetType", "THING_GROUP"), ("nextToken", token)],
                None,
                0
            ),
            None
        )
        .status,
        400
    );
    assert_eq!(
        apply(
            &mut store,
            request(
                "DeleteV2LoggingLevel",
                &[("targetType", "CLIENT_ID"), ("targetName", "device-b")],
                None,
                0
            ),
            None
        )
        .status,
        200
    );
}

#[test]
fn effective_levels_honor_resource_overrides_and_global_disable() {
    let mut store = Store::default();
    let sink = sink();
    assert_eq!(
        apply(&mut store, initial(Level::Error), Some(&sink)).status,
        200
    );
    assert!(
        store
            .record(ACCOUNT, event(EventKind::Publish), |_| None)
            .is_none()
    );
    assert!(
        store
            .record(ACCOUNT, event(EventKind::PublishDenied), |_| None)
            .is_some()
    );
    assert_eq!(
        apply(
            &mut store,
            change("THING_GROUP", "fleet", Level::Info),
            Some(&sink)
        )
        .status,
        200
    );
    assert!(
        store
            .record(ACCOUNT, event(EventKind::Publish), |groups| groups
                .get("fleet")
                .copied())
            .is_some()
    );
    assert_eq!(
        apply(
            &mut store,
            change("CLIENT_ID", "device-a", Level::Disabled),
            Some(&sink)
        )
        .status,
        200
    );
    assert!(
        store
            .record(ACCOUNT, event(EventKind::PublishDenied), |_| None)
            .is_none()
    );
    assert_eq!(
        apply(
            &mut store,
            change("SOURCE_IP", "2001:0db8:0::1", Level::Warn),
            Some(&sink)
        )
        .status,
        200
    );
    assert!(
        store
            .record(ACCOUNT, event(EventKind::PublishThrottled), |_| None)
            .is_some()
    );
    assert!(
        store
            .record(ACCOUNT, event(EventKind::Publish), |_| None)
            .is_none()
    );
    assert_eq!(
        apply(
            &mut store,
            change("PRINCIPAL_ID", PRINCIPAL, Level::Debug),
            Some(&sink)
        )
        .status,
        200
    );
    let dispatch = store
        .record(ACCOUNT, event(EventKind::Publish), |_| None)
        .unwrap();
    assert!(store.dispatch_allowed(&dispatch, Some(sink.fingerprint)));
    assert!(!store.dispatch_allowed(&dispatch, None));
    assert!(!store.dispatch_allowed(&dispatch, Some([0; 32])));
    assert_eq!(
        apply(
            &mut store,
            request(
                "SetV2LoggingOptions",
                &[],
                Some(json!({"disableAllLogs":true})),
                2
            ),
            None
        )
        .status,
        200
    );
    assert!(
        store
            .record(ACCOUNT, event(EventKind::PublishDenied), |_| None)
            .is_none()
    );
    assert!(!store.dispatch_allowed(&dispatch, Some(sink.fingerprint)));
    assert_eq!(
        apply(
            &mut store,
            request(
                "SetV2LoggingOptions",
                &[],
                Some(json!({"disableAllLogs":false})),
                3
            ),
            Some(&sink)
        )
        .status,
        200
    );
    assert!(!store.dispatch_allowed(&dispatch, Some(sink.fingerprint)));
}

#[test]
fn source_ip_overrides_match_ipv4_peers_on_both_socket_families() {
    let sink = sink();
    for configured in ["192.0.2.10", "::ffff:c000:20a"] {
        let mut store = Store::default();
        assert_eq!(
            apply(&mut store, initial(Level::Disabled), Some(&sink)).status,
            200
        );
        assert_eq!(
            apply(
                &mut store,
                change("SOURCE_IP", configured, Level::Info),
                Some(&sink)
            )
            .status,
            200
        );
        for (peer, expected) in [
            ("192.0.2.10", true),
            ("::ffff:192.0.2.10", true),
            ("::192.0.2.10", false),
        ] {
            let event = Event {
                source_ip: Some(peer.parse().unwrap()),
                ..event(EventKind::Publish)
            };
            assert_eq!(store.record(ACCOUNT, event, |_| None).is_some(), expected);
        }
    }
}

#[test]
fn logging_configuration_and_bounded_outbox_survive_snapshot_round_trip() {
    let mut store = crate::Store::default();
    let sink = sink();
    for req in [
        initial(Level::Disabled),
        change("CLIENT_ID", "device-a", Level::Info),
    ] {
        assert_eq!(
            store
                .apply_logging(Control::parse(&req).unwrap(), Some(&sink))
                .status,
            200
        );
    }
    for _ in 0..crate::MAX_PENDING_ACTIONS / 2 {
        assert!(store.record_logging(DEVICE, event(EventKind::Connect)));
    }
    assert!(!store.record_logging(DEVICE, event(EventKind::Connect)));
    let bytes = rmp_serde::to_vec(&store).unwrap();
    let mut restored: crate::Store = rmp_serde::from_slice(&bytes).unwrap();
    let (id, dispatch) = restored.pending().unwrap();
    let record = serde_json::from_slice::<Value>(&dispatch.payload).unwrap();
    assert_eq!(
        record,
        json!({"accountId":ACCOUNT,"clientId":"device-a","eventType":"Connect","logLevel":"INFO","principalId":PRINCIPAL,"protocol":"MQTT","sourceIp":"2001:db8::1","status":"Success","timestamp":"2023-11-14 22:13:20.123"})
    );
    assert_eq!(
        restored.dispatch_allowed(id, Some(sink.fingerprint)),
        Some(true)
    );
    assert!(restored.complete(id));
    assert!(restored.record_logging(DEVICE, event(EventKind::Connect)));
}

#[test]
fn logging_outbox_reserves_bytes_before_admission() {
    let mut store = crate::Store::default();
    let sink = sink();
    assert_eq!(
        store
            .apply_logging(Control::parse(&initial(Level::Info)).unwrap(), Some(&sink))
            .status,
        200
    );
    let event = event(EventKind::Connect);
    let bytes = store
        .logging
        .as_ref()
        .unwrap()
        .record(ACCOUNT, event, |_| None)
        .unwrap()
        .payload
        .len();
    let mut create = request(
        "CreateTopicRule",
        &[],
        Some(json!({
            "sql": "SELECT * FROM 'load'",
            "actions": [{"lambda": {"functionArn": "arn:aws:lambda:us-east-1:123456789012:function:load"}}]
        })),
        0,
    );
    create.path = vec!["rules".into(), "load".into()];
    let mut events = Vec::new();
    assert_eq!(store.apply(&create, &mut events).status, 200);

    let limit = crate::MAX_PENDING_PAYLOAD / 2;
    let block = vec![b'x'; 128 * 1024];
    for chunk in (0..limit - bytes).step_by(block.len()) {
        let len = (limit - bytes - chunk).min(block.len());
        assert!(store.ingest("load", &block[..len], "sender", 0, &mut events));
    }
    assert!(store.ingest("load", b"x", "sender", 0, &mut events));
    assert_eq!(store.pending_payload, limit - bytes + 1);
    let sequence = store.sequence;
    assert!(!store.record_logging(DEVICE, event));
    assert_eq!(store.sequence, sequence);
    assert_eq!(store.pending_payload, limit - bytes + 1);

    assert!(store.complete(1));
    assert!(store.ingest("load", &block[..block.len() - 1], "sender", 0, &mut events));
    assert!(store.record_logging(DEVICE, event));
    assert_eq!(store.pending_payload, limit);
}

#[test]
fn full_logging_table_does_not_create_empty_group_overrides() {
    let mut store = Store::default();
    let sink = sink();
    assert_eq!(
        apply(&mut store, initial(Level::Warn), Some(&sink)).status,
        200
    );
    store.levels.insert(
        Target::ClientId,
        (0..MAX_OVERRIDES)
            .map(|i| (format!("known-{i}"), Level::Info))
            .collect(),
    );
    let bytes = rmp_serde::to_vec(&store).unwrap();
    let mut restored: Store = rmp_serde::from_slice(&bytes).unwrap();
    for store in [&mut store, &mut restored] {
        let group = change("THING_GROUP", "fleet", Level::Info);
        let limit = apply(store, group.clone(), Some(&sink));
        assert_eq!(limit.headers["x-amzn-errortype"], "LimitExceededException");
        assert_eq!(rmp_serde::to_vec(&*store).unwrap(), bytes);

        let delete = |kind, name| {
            request(
                "DeleteV2LoggingLevel",
                &[("targetType", kind), ("targetName", name)],
                None,
                0,
            )
        };
        assert_eq!(
            apply(store, delete("CLIENT_ID", "known-0"), None).status,
            200
        );
        assert_eq!(apply(store, group, Some(&sink)).status, 200);
        assert!(
            store
                .record(ACCOUNT, event(EventKind::Publish), |groups| groups
                    .get("fleet")
                    .copied())
                .is_some()
        );
        let mut direct = event(EventKind::Publish);
        direct.client_id = "known-1";
        assert!(
            store
                .record(ACCOUNT, direct, |_| panic!("direct match admits event"))
                .is_some()
        );
        assert_eq!(
            apply(store, delete("THING_GROUP", "fleet"), None).status,
            200
        );
        assert!(
            store
                .record(ACCOUNT, event(EventKind::Publish), |_| panic!(
                    "no group overrides"
                ))
                .is_none()
        );
    }
}
