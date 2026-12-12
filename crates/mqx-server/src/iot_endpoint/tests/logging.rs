use bytes::BytesMut;
use mqx_broker::{CertIdentity, ConnectionInfo};
use mqx_codec::{Connect, Packet, PacketId, ProtocolVersion, Publish, QoS, encode};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::{
    IotDispatch,
    iot_connectors::tests::{Capture, signed_at},
};

use super::*;

const ROLE: &str = "arn:aws:iam::123456789012:role/IoTDelivery";
const GROUP: &str = "AWSIotLogsV2";
const STREAM: &str = "broker-test";
const LOGS: &str = "logs.us-east-1.amazonaws.com";
const REGION: &str = "us-east-1";
const ACCOUNT: &str = "123456789012";

#[tokio::test]
async fn logging_uses_exact_operator_grants_and_delivers_committed_mqtt_metadata_over_tls() {
    let capture = Capture::new(&[LOGS]).await;
    let connectors = json!({
        "logging": {"role_arn": ROLE, "log_group_name": GROUP},
        "bindings": [capture.aws_binding(json!({
            "service": "aws", "action": "cloudwatchLogs", "role_arn": ROLE,
            "resource": GROUP, "log_stream": STREAM,
        }))],
    });
    assert!(IotDispatch::check(Some(json!({"logging": connectors["logging"]}))).is_err());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = CertifiedIssuer::self_signed(ca_params, KeyPair::generate().unwrap()).unwrap();
    let mut server_params = CertificateParams::new(vec!["localhost".into()]).unwrap();
    server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let server_key = KeyPair::generate().unwrap();
    let server_cert = server_params.signed_by(&server_key, &ca).unwrap();
    fs::write(dir.path().join("server.pem"), server_cert.pem()).unwrap();
    fs::write(dir.path().join("server.key"), server_key.serialize_pem()).unwrap();
    let secret = "operator-fixture-only-secret";
    let grants = [
        "GetV2LoggingOptions",
        "SetV2LoggingOptions",
        "ListV2LoggingLevels",
        "SetV2LoggingLevel",
        "DeleteV2LoggingLevel",
    ]
    .map(|op| json!({"action":format!("iot:{op}"),"resource":"*"}))
    .to_vec();
    let mut privileged = grants.clone();
    privileged.push(json!({"action":"iam:PassRole","resource":ROLE}));
    let raw = json!({
        "endpoint_address": addr.to_string(), "bind": addr,
        "certfile":"server.pem", "keyfile":"server.key", "region": REGION, "account": ACCOUNT,
        "connectors": connectors,
        "credentials": [
            {"access_key":"LOGGINGREADWRITE1","secret_key":secret,"allow":grants},
            {"access_key":"LOGGINGFULLSCOPE1","secret_key":secret,"allow":privileged},
        ],
    });
    let config_path = dir.path().join("iot.json");
    let mut invalid = raw.clone();
    invalid["credentials"][1]["allow"][5]["resource"] = json!("*");
    assert!(Config::from_file(&config_path, serde_json::from_value(invalid).unwrap()).is_err());
    fs::write(&config_path, raw.to_string()).unwrap();
    let config = Config::load(&config_path, &[]).unwrap();
    let Some(ListenerAcceptor::Rustls(acceptor)) =
        acceptor_for(addr.port(), ListenerProtocol::HttpApi, &config.tls).unwrap()
    else {
        panic!("expected TLS")
    };
    let mut endpoint = IotEndpoint {
        listener,
        acceptor,
        namespace: Arc::new(config.namespace),
        connectors: config.connectors,
        credentials_provider: None,
        https_domains: Vec::new(),
    };
    let worker = IotDispatch::new(endpoint.take_connectors(), endpoint.destinations()).unwrap();
    let broker = Broker::new(BrokerConfig {
        iot: Some(endpoint.namespace()),
        iot_logging: worker.logging_sink(),
        ..BrokerConfig::default()
    });
    let server = tokio::spawn(endpoint.run(broker.clone(), Arc::new(|| true)));
    let mut roots = RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();
    let tls = ClientConfig::builder_with_provider(aws_lc_rs::default_provider().into())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tls = TlsConnector::from(Arc::new(tls));
    let make_client = |access: &str| Client {
        addr,
        authority: addr.to_string(),
        tls: tls.clone(),
        credential: sigv4::Credential {
            access_key: access.into(),
            secret_key: secret.into(),
            session_token: None,
        },
    };
    let limited = make_client("LOGGINGREADWRITE1");
    let operator = make_client("LOGGINGFULLSCOPE1");
    let set_options =
        br#"{"roleArn":"arn:aws:iam::123456789012:role/IoTDelivery","defaultLogLevel":"ERROR"}"#;
    let options = "/v2LoggingOptions";
    assert_eq!(
        limited
            .send(limited.signed(Method::POST, options, "iot", set_options))
            .await
            .0,
        403
    );
    assert_eq!(
        operator
            .send(operator.signed(Method::GET, options, "iotdata", b""))
            .await
            .0,
        403
    );
    assert_eq!(
        operator
            .send(operator.signed(Method::POST, options, "iot", set_options))
            .await
            .0,
        200
    );
    let set_level =
        br#"{"logTarget":{"targetType":"SOURCE_IP","targetName":"192.0.2.20"},"logLevel":"INFO"}"#;
    assert_eq!(
        operator
            .send(operator.signed(Method::POST, "/v2LoggingLevel", "iot", set_level))
            .await
            .0,
        200
    );
    let (status, body) = limited
        .send(limited.signed(Method::GET, options, "iot", b""))
        .await;
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["defaultLogLevel"],
        "ERROR"
    );
    let list = "/v2LoggingLevel?targetType=SOURCE_IP";
    let (status, body) = operator
        .send(operator.signed(Method::GET, list, "iot", b""))
        .await;
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({"logTargetConfigurations":[{
            "logTarget":{"targetType":"SOURCE_IP","targetName":"192.0.2.20"},"logLevel":"INFO"
        }]})
    );
    let delete = "/v2LoggingLevel?targetType=SOURCE_IP&targetName=192.0.2.21";
    assert_eq!(
        operator
            .send(operator.signed(Method::DELETE, delete, "iot", b""))
            .await
            .0,
        200
    );

    let device = rcgen::generate_simple_self_signed(vec!["test-device".into()]).unwrap();
    let registered = broker_api(
        &broker,
        "RegisterCertificateWithoutCA",
        &["certificate", "register-no-ca"],
        json!({"certificatePem":device.cert.pem(), "status":"ACTIVE"}),
    )
    .await;
    let principal = registered["certificateArn"].as_str().unwrap();
    broker_api(&broker, "CreatePolicy", &["policies", "test-log-device"], json!({"policyDocument":json!({
        "Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["iot:Connect","iot:Publish"],"Resource":"*"}]
    }).to_string()})).await;
    broker_api(
        &broker,
        "AttachPolicy",
        &["target-policies", "test-log-device"],
        json!({"target":principal}),
    )
    .await;
    let denied = broker
        .iot_authorized_request(
            model_request("GetV2LoggingOptions", &["v2LoggingOptions"], Vec::new()),
            Some(principal.into()),
        )
        .await
        .unwrap();
    assert_eq!(denied.status, 403);
    let (mut client, stream) = tokio::io::duplex(4096);
    let connection_broker = broker.clone();
    let identity = CertIdentity::IotDevice {
        target: principal.into(),
    };
    let session = tokio::spawn(async move {
        connection_broker
            .serve(
                stream,
                ConnectionInfo {
                    peer_addr: Some("192.0.2.20:5555".parse().unwrap()),
                    cert_identity: identity,
                    ..ConnectionInfo::default()
                },
            )
            .await
    });
    let packet = Packet::Connect(Connect {
        protocol: ProtocolVersion::V311,
        is_bridge: false,
        clean_session: true,
        keep_alive: 0,
        client_id: "sensor".into(),
        will: None,
        username: None,
        password: None,
    });
    let mut frame = BytesMut::new();
    encode(&packet, &mut frame).unwrap();
    client.write_all(&frame).await.unwrap();
    let mut ack = [0; 4];
    timeout(Duration::from_secs(5), client.read_exact(&mut ack))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ack, [0x20, 2, 0, 0]);
    frame.clear();
    encode(
        &Packet::Publish(Publish {
            dup: false,
            qos: QoS::AtLeastOnce,
            retain: false,
            topic: "never-log-private-topic".into(),
            packet_id: PacketId::new(1),
            payload: Bytes::from_static(b"never-log-private-payload"),
        }),
        &mut frame,
    )
    .unwrap();
    client.write_all(&frame).await.unwrap();
    timeout(Duration::from_secs(5), client.read_exact(&mut ack))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ack, [0x40, 2, 0, 1]);

    let worker_broker = broker.clone();
    let dispatch = tokio::spawn(async move { worker.run(worker_broker).await });
    for expected in ["Connect", "Publish-In"] {
        let sent = timeout(
            Duration::from_secs(8),
            capture.reply(hyper::StatusCode::OK, None, b"{}"),
        )
        .await
        .unwrap();
        signed_at(&sent, "logs", LOGS);
        assert_eq!(sent.parts.method, Method::POST);
        assert_eq!(
            sent.parts.headers["x-amz-target"],
            "Logs_20140328.PutLogEvents"
        );
        assert_eq!(
            sent.parts.headers[header::CONTENT_TYPE],
            "application/x-amz-json-1.1"
        );
        let wire: Value = serde_json::from_slice(&sent.body).unwrap();
        assert_eq!(wire["logGroupName"], GROUP);
        assert_eq!(wire["logStreamName"], STREAM);
        let event = &wire["logEvents"][0];
        assert!(event["timestamp"].as_i64().unwrap() > 0);
        let message = event["message"].as_str().unwrap();
        assert!(!message.contains("never-log-private"));
        let log: Value = serde_json::from_str(message).unwrap();
        assert_eq!(log["eventType"], expected);
        assert_eq!(log["logLevel"], "INFO");
        assert_eq!(log["clientId"], "sensor");
        assert_eq!(log["sourceIp"], "192.0.2.20");
        assert_eq!(log["principalId"], principal.rsplit_once('/').unwrap().1);
    }
    dispatch.abort();
    session.abort();
    server.abort();
}

async fn broker_api(broker: &Broker, action: &str, path: &[&str], body: Value) -> Value {
    let response = broker
        .iot_request(model_request(
            action,
            path,
            serde_json::to_vec(&body).unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status, 200, "{action}: {response:?}");
    if response.body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&response.body).unwrap()
    }
}

fn model_request(action: &str, path: &[&str], body: Vec<u8>) -> mqx_iot::Request {
    mqx_iot::Request {
        action: action.into(),
        path: path.iter().map(|p| (*p).into()).collect(),
        query: Default::default(),
        body,
        region: REGION.into(),
        account: ACCOUNT.into(),
        now: Utc::now().timestamp() as u64,
        nonce: [1; 16],
        mqtt: false,
    }
}
