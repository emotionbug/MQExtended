use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::PKey,
    x509::{X509, X509NameBuilder},
};
use serde_json::{Value, json};

use super::*;

async fn api(broker: &Broker, action: &str, path: &[&str], body: Value) -> Value {
    let response = broker
        .iot_request(iot_request(
            action,
            path,
            &serde_json::to_vec(&body).unwrap(),
        ))
        .await
        .unwrap();
    assert!(
        (200..300).contains(&response.status),
        "{action}: {:?}",
        response
    );
    if response.body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&response.body).unwrap()
    }
}

async fn enrollment(broker: &Broker, serial: u32) -> String {
    let now = iot_request("", &[], b"").now as i64;
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, "lifecycle test device")
        .unwrap();
    let name = name.build();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    let serial = BigNum::from_u32(serial).unwrap().to_asn1_integer().unwrap();
    cert.set_serial_number(&serial).unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&Asn1Time::from_unix(now - 60).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::from_unix(now + 3600).unwrap())
        .unwrap();
    cert.sign(&key, MessageDigest::sha256()).unwrap();
    let cert = cert.build();
    let info = api(
        broker,
        "RegisterCertificateWithoutCA",
        &["certificate", "register-no-ca"],
        json!({"certificatePem": String::from_utf8(cert.to_pem().unwrap()).unwrap(), "status":"ACTIVE"}),
    ).await;
    let target = info["certificateArn"].as_str().unwrap();
    let der = cert.to_der().unwrap();
    assert!(
        broker
            .iot_certificate_target_with_sni(&der, false)
            .is_none()
    );
    assert_eq!(
        broker
            .iot_certificate_target_with_sni(&der, true)
            .as_deref(),
        Some(target)
    );
    target.to_owned()
}

async fn policy(broker: &Broker, name: &str, target: &str, statements: Value) {
    api(
        broker,
        "CreatePolicy",
        &["policies", name],
        json!({"policyDocument": json!({
        "Version":"2012-10-17", "Statement":statements,
    }).to_string()}),
    )
    .await;
    api(
        broker,
        "AttachPolicy",
        &["target-policies", name],
        json!({"target":target}),
    )
    .await;
}

fn client(broker: &Broker, target: &str) -> Client {
    Client::spawn(
        broker,
        ConnectionInfo {
            peer_addr: Some("192.0.2.20:5555".parse().unwrap()),
            cert_identity: CertIdentity::IotDevice {
                target: target.into(),
            },
            ..ConnectionInfo::default()
        },
    )
    .0
}

async fn event(peer: &mut Client, topic: &str) -> Value {
    let Some(Packet::Publish(message)) = peer.recv().await else {
        panic!("expected lifecycle event on {topic}");
    };
    assert_eq!(message.topic, topic);
    assert!(!message.retain);
    peer.send(Packet::PubAck(message.packet_id.unwrap())).await;
    serde_json::from_slice(&message.payload).unwrap()
}

#[tokio::test]
async fn enrolled_sessions_emit_correlated_presence_and_authorized_subscription_events() {
    let broker = broker(iot_config());
    let observer_target = enrollment(&broker, 1).await;
    let sensor_target = enrollment(&broker, 2).await;
    policy(&broker, "observer", &observer_target, json!([
        {"Effect":"Allow", "Action":["iot:Connect", "iot:Subscribe", "iot:Receive"], "Resource":"*"}
    ])).await;
    policy(&broker, "sensor", &sensor_target, json!([
        {"Effect":"Allow", "Action":"iot:Connect", "Resource":"arn:aws:iot:us-east-1:123456789012:client/sensor"},
        {"Effect":"Allow", "Action":"iot:Subscribe", "Resource":"arn:aws:iot:us-east-1:123456789012:topicfilter/allowed"}
    ])).await;
    let connected_topic = "$aws/events/presence/connected/sensor";
    let disconnected_topic = "$aws/events/presence/disconnected/sensor";
    let subscribe_topic = "$aws/events/subscriptions/subscribed/sensor";
    let unsubscribe_topic = "$aws/events/subscriptions/unsubscribed/sensor";
    let refused_topic = "$aws/events/presence/connect_failed/unapproved";
    api(&broker, "CreateTopicRule", &["rules", "observe_connection"], json!({
        "sql": format!("SELECT clientId FROM '{connected_topic}'"),
        "actions": [
            {"republish":{"topic":"event-log","qos":0,"roleArn":"arn:aws:iam::123456789012:role/iot"}}
        ],
    })).await;
    let mut observer = client(&broker, &observer_target);
    observer
        .connect(request("observer", true), Code::Accepted, false)
        .await;
    observer
        .subscribe(
            &[
                (connected_topic, Q1),
                (disconnected_topic, Q1),
                (refused_topic, Q1),
                (subscribe_topic, Q1),
                (unsubscribe_topic, Q1),
            ],
            &[Q1; 5],
        )
        .await;
    let mut local = connected(&broker, "local-observer", true, false).await;
    local
        .subscribe(&[(connected_topic, Q1), ("event-log", Q0)], &[Q1, Q0])
        .await;
    local
        .send(Packet::Publish(publish(connected_topic, b"forged", Q1, 1)))
        .await;
    local.expect(Packet::PubAck(mid(1))).await;
    observer.ping().await;
    local.ping().await;

    let mut rejected = client(&broker, &sensor_target);
    rejected
        .connect(request("unapproved", true), Code::NotAuthorized, false)
        .await;
    let failed = event(&mut observer, refused_topic).await;
    assert_eq!(failed["connectFailureReason"], "AUTHORIZATION_FAILED");
    assert!(failed.get("versionNumber").is_none());

    let mut sensor = client(&broker, &sensor_target);
    sensor
        .connect(request("sensor", true), Code::Accepted, false)
        .await;
    let start = event(&mut observer, connected_topic).await;
    assert_eq!(start["eventType"], "connected");
    assert_eq!(start["ipAddress"], "192.0.2.20");
    assert_eq!(
        start["principalIdentifier"],
        sensor_target.rsplit_once('/').unwrap().1
    );
    assert!(start.get("thingName").is_none());
    local
        .expect(Packet::Publish(publish(
            "event-log",
            br#"{"clientId":"sensor"}"#,
            Q0,
            0,
        )))
        .await;
    local.ping().await;

    sensor
        .send(Packet::Subscribe(Subscribe {
            packet_id: mid(5),
            filters: vec![("denied".into(), Q0), ("allowed".into(), Q0)],
        }))
        .await;
    sensor
        .expect(Packet::SubAck(SubAck {
            packet_id: mid(5),
            return_codes: vec![
                SubscribeReturnCode::Failure,
                SubscribeReturnCode::Success(Q0),
            ],
        }))
        .await;
    let subscribe = event(&mut observer, subscribe_topic).await;
    assert_eq!(subscribe["topics"], json!(["allowed"]));
    assert_eq!(subscribe["sessionIdentifier"], start["sessionIdentifier"]);
    sensor
        .send(Packet::Unsubscribe(Unsubscribe {
            packet_id: mid(6),
            filters: vec!["absent".into(), "allowed".into()],
        }))
        .await;
    sensor.expect(Packet::UnsubAck(mid(6))).await;
    let unsubscribe = event(&mut observer, unsubscribe_topic).await;
    assert_eq!(unsubscribe["topics"], json!(["allowed"]));
    assert_eq!(unsubscribe["sessionIdentifier"], start["sessionIdentifier"]);
    sensor.disconnect().await;
    let end = event(&mut observer, disconnected_topic).await;
    assert_eq!(end["sessionIdentifier"], start["sessionIdentifier"]);
    assert_eq!(end["versionNumber"], start["versionNumber"]);
    assert_eq!(end["disconnectReason"], "CLIENT_INITIATED_DISCONNECT");
    assert_eq!(end["clientInitiatedDisconnect"], true);

    api(&broker, "CreateThing", &["things", "assigned"], json!({})).await;
    let mut attach = iot_request(
        "AttachThingPrincipal",
        &["things", "assigned", "principals"],
        b"",
    );
    attach
        .query
        .insert("x-amzn-principal".into(), sensor_target.clone());
    attach
        .query
        .insert("thingPrincipalType".into(), "EXCLUSIVE_THING".into());
    assert_eq!(broker.iot_request(attach).await.unwrap().status, 200);

    let mut again = client(&broker, &sensor_target);
    again
        .connect(request("sensor", true), Code::Accepted, false)
        .await;
    let next = event(&mut observer, connected_topic).await;
    assert_ne!(next["sessionIdentifier"], start["sessionIdentifier"]);
    assert!(next["versionNumber"].as_u64().unwrap() > end["versionNumber"].as_u64().unwrap());
    assert_eq!(next["thingName"], "assigned");
    again.disconnect().await;
    let end = event(&mut observer, disconnected_topic).await;
    let (_, image) = broker.persistence_snapshot(false).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.mqx");
    image.write_snapshot(&path).unwrap();
    let restored = Broker::new(iot_config());
    let image = mqx_broker::PersistentState::read_snapshot(&path)
        .unwrap()
        .unwrap();
    assert!(restored.restore_persistence(image).await.unwrap());
    let mut observer = client(&restored, &observer_target);
    observer
        .connect(request("observer", true), Code::Accepted, false)
        .await;
    observer.subscribe(&[(connected_topic, Q1)], &[Q1]).await;
    let mut sensor = client(&restored, &sensor_target);
    sensor
        .connect(request("sensor", true), Code::Accepted, false)
        .await;
    let later = event(&mut observer, connected_topic).await;
    assert!(later["versionNumber"].as_u64().unwrap() > end["versionNumber"].as_u64().unwrap());
}

#[tokio::test]
async fn disabled_event_namespace_is_ordinary_mqtt() {
    let broker = broker(BrokerConfig::default());
    let topic = "$aws/events/presence/connected/manually-configured";
    let mut source = connected(&broker, "source", true, false).await;
    let mut sink = connected(&broker, "sink", true, false).await;
    sink.subscribe(&[(topic, Q0)], &[Q0]).await;
    let publication = publish(topic, b"ordinary", Q0, 0);
    source.send(Packet::Publish(publication.clone())).await;
    sink.expect(Packet::Publish(publication)).await;
}

#[tokio::test]
async fn committed_billing_group_permissions_do_not_expand_from_one_resource() {
    let broker = broker(iot_config());
    let target = enrollment(&broker, 3).await;
    api(&broker, "CreateThing", &["things", "device"], json!({})).await;
    api(
        &broker,
        "CreateBillingGroup",
        &["billing-groups", "site"],
        json!({}),
    )
    .await;

    const THING: &str = "arn:aws:iot:us-east-1:123456789012:thing/device";
    const GROUP: &str = "arn:aws:iot:us-east-1:123456789012:billinggroup/site";
    policy(&broker, "billing-thing", &target, json!([
        {"Effect":"Allow","Action":"iot:AddThingToBillingGroup","Resource":THING},
        {"Effect":"Allow","Action":"iot:CreateThing","Resource":"arn:aws:iot:us-east-1:123456789012:thing/new"},
        {"Effect":"Allow","Action":"iot:CreateBillingGroup","Resource":"arn:aws:iot:us-east-1:123456789012:billinggroup/new"}
    ])).await;

    let member_body = br#"{"thingName":"device","billingGroupName":"site"}"#;
    let add = iot_request(
        "AddThingToBillingGroup",
        &["billing-groups", "addThingToBillingGroup"],
        member_body,
    );
    for denied in [
        add.clone(),
        iot_request(
            "CreateThing",
            &["things", "new"],
            br#"{"billingGroupName":"site"}"#,
        ),
        iot_request(
            "CreateBillingGroup",
            &["billing-groups", "new"],
            br#"{"tags":[{"Key":"site","Value":"east"}]}"#,
        ),
    ] {
        let response = broker
            .iot_authorized_request(denied, Some(target.clone()))
            .await
            .unwrap();
        assert_eq!(response.status, 403, "{response:?}");
    }
    assert_eq!(
        api(
            &broker,
            "ListThingsInBillingGroup",
            &["billing-groups", "site", "things"],
            Value::Null
        )
        .await,
        json!({"things":[]})
    );

    policy(&broker, "billing-group", &target, json!([
        {"Effect":"Allow","Action":["iot:AddThingToBillingGroup","iot:RemoveThingFromBillingGroup"],"Resource":GROUP}
    ])).await;
    let response = broker
        .iot_authorized_request(add, Some(target.clone()))
        .await
        .unwrap();
    assert_eq!(response.status, 200, "{response:?}");

    let remove = iot_request(
        "RemoveThingFromBillingGroup",
        &["billing-groups", "removeThingFromBillingGroup"],
        member_body,
    );
    let response = broker
        .iot_authorized_request(remove, Some(target))
        .await
        .unwrap();
    assert_eq!(response.status, 403, "{response:?}");
    assert_eq!(
        api(
            &broker,
            "ListThingsInBillingGroup",
            &["billing-groups", "site", "things"],
            Value::Null
        )
        .await,
        json!({"things":["device"]})
    );
}
