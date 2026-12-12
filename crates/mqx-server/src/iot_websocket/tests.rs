use std::{fmt::Write, fs, io::ErrorKind, net::SocketAddr, sync::Arc, time::Duration};

use bytes::{Bytes, BytesMut};
use chrono::{DateTime, TimeDelta, Utc};
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, client::conn::http1, header};
use hyper_util::rt::TokioIo;
use mqx_broker::{Broker, BrokerConfig, ConnectionInfo, PeerTransport};
use mqx_codec::v5 as mqtt;
use mqx_iot::sigv4::{self, Credential};
use openssl::sha::sha256;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, KeyUsagePurpose};
use ring::hmac;
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::oneshot,
    time::timeout,
};
use tokio_rustls::{TlsConnector, client::TlsStream};

use crate::{IotEndpoint, Server, ServerConfig};

const REGION: &str = "us-east-1";
const ACCOUNT: &str = "123456789012";
const STS_TOKEN: &str = "local+fixture/=";

fn hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(2 * bytes.len());
    for byte in bytes {
        write!(hex, "{byte:02x}").unwrap();
    }
    hex
}

// AWS IoT Device SDK shape: no X-Amz-Expires, with optional STS token added
// after signing. Generate the wire request independently of the verifier.
pub(crate) fn presign(
    host: &str,
    path: &str,
    region: &str,
    time: DateTime<Utc>,
    credential: &Credential,
) -> String {
    let date = time.format("%Y%m%d").to_string();
    let stamp = time.format("%Y%m%dT%H%M%SZ");
    let service = "iotdevicegateway";
    let query = format!(
        "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential={}%2F{date}%2F{region}%2F{service}%2Faws4_request&X-Amz-Date={stamp}&X-Amz-SignedHeaders=host",
        credential.access_key
    );
    let request = format!(
        "GET\n{path}\n{query}\nhost:{host}\n\nhost\n{}",
        hex(&sha256(b""))
    );
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{stamp}\n{date}/{region}/{service}/aws4_request\n{}",
        hex(&sha256(request.as_bytes()))
    );
    let prefixed = format!("AWS4{}", credential.secret_key);
    let mut key = hmac::Key::new(hmac::HMAC_SHA256, prefixed.as_bytes());
    for part in [date.as_str(), region, service, "aws4_request"] {
        let tag = hmac::sign(&key, part.as_bytes());
        key = hmac::Key::new(hmac::HMAC_SHA256, tag.as_ref());
    }
    let signature = hmac::sign(&key, to_sign.as_bytes());
    let token = if credential.session_token.is_some() {
        "&X-Amz-Security-Token=local%2Bfixture%2F%3D"
    } else {
        ""
    };
    format!(
        "{path}?{query}&X-Amz-Signature={}{token}",
        hex(signature.as_ref())
    )
}

async fn tls(connector: &TlsConnector, addr: SocketAddr) -> TlsStream<TcpStream> {
    connector
        .connect(
            ServerName::try_from("localhost").unwrap(),
            TcpStream::connect(addr).await.unwrap(),
        )
        .await
        .unwrap()
}

struct Api<'a> {
    tls: &'a TlsConnector,
    addr: SocketAddr,
    credential: &'a Credential,
}

impl Api<'_> {
    async fn call(&self, method: Method, path: &str, service: &str, body: Bytes) -> (u16, Bytes) {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, self.addr.to_string())
            .body(Full::new(body.clone()))
            .unwrap();
        let (mut parts, payload) = request.into_parts();
        sigv4::sign(
            &parts.method,
            &parts.uri,
            &mut parts.headers,
            &body,
            self.credential,
            Utc::now(),
            REGION,
            service,
        )
        .unwrap();
        let stream = tls(self.tls, self.addr).await;
        let (mut client, driver) = http1::handshake(TokioIo::new(stream)).await.unwrap();
        let driver = tokio::spawn(driver);
        let response = client
            .send_request(Request::from_parts(parts, payload))
            .await
            .unwrap();
        let code = response.status().as_u16();
        let data = response.into_body().collect().await.unwrap().to_bytes();
        drop(client);
        let _ = driver.await;
        (code, data)
    }
}

fn upgrade_request(target: &str, host: &str) -> String {
    format!(
        "GET {target} HTTP/1.1\r\nhOSt:\t{host}  \t\r\n\
         Upgrade: websocket\r\nConnection: keep-alive, Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Protocol: mqtt\r\nSec-WebSocket-Version: 13\r\n\r\n"
    )
}

pub(crate) async fn upgrade(
    io: &mut (impl AsyncRead + AsyncWrite + Unpin),
    target: &str,
    host: &str,
) -> u16 {
    io.write_all(upgrade_request(target, host).as_bytes())
        .await
        .unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(io.read_u8().await.unwrap());
        assert!(head.len() <= 512);
    }
    let text = std::str::from_utf8(&head).unwrap();
    let status = text[9..12].parse().unwrap();
    if status == 101 {
        assert!(text.contains("Sec-WebSocket-Protocol: mqtt\r\n"));
        assert!(text.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"));
    }
    status
}

pub(crate) struct WsClient<S> {
    io: S,
    input: BytesMut,
}

impl<S: AsyncRead + AsyncWrite + Unpin> WsClient<S> {
    pub(crate) fn new(io: S) -> Self {
        Self {
            io,
            input: BytesMut::new(),
        }
    }

    async fn send(&mut self, packet: mqtt::Packet) {
        let mut payload = BytesMut::new();
        mqtt::encode(&packet, &mut payload).unwrap();
        assert!(payload.len() < 126);
        let mask = [0x10, 0x20, 0x30, 0x40];
        self.io
            .write_all(&[0x82, 0x80 | payload.len() as u8])
            .await
            .unwrap();
        self.io.write_all(&mask).await.unwrap();
        for (i, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[i % 4];
        }
        self.io.write_all(&payload).await.unwrap();
    }

    async fn recv(&mut self) -> mqtt::Packet {
        loop {
            if let Some(packet) =
                mqtt::decode(&mut self.input, mqtt::DecodeContext::for_client(0)).unwrap()
            {
                return packet;
            }
            let first = self.io.read_u8().await.unwrap();
            assert!(
                matches!(first & 0x0f, 0 | 2),
                "not a binary data frame: {first:#x}"
            );
            let len = self.io.read_u8().await.unwrap();
            assert!(len < 126, "expected a short unmasked server frame");
            let offset = self.input.len();
            self.input.resize(offset + usize::from(len), 0);
            self.io.read_exact(&mut self.input[offset..]).await.unwrap();
        }
    }

    pub(crate) async fn connect(&mut self, client_id: &str) -> mqtt::ReasonCode {
        self.send(mqtt::Packet::Connect(mqtt::Connect {
            private_protocol_bit: false,
            clean_start: true,
            keep_alive: 20,
            properties: Vec::new(),
            client_id: client_id.into(),
            will: None,
            username: None,
            password: None,
        }))
        .await;
        let mqtt::Packet::ConnAck(ack) = self.recv().await else {
            panic!("expected CONNACK")
        };
        ack.reason
    }

    async fn publish(&mut self, topic: &str, payload: &'static [u8], id: u16) -> mqtt::ReasonCode {
        self.send(mqtt::Packet::Publish(mqtt::Publish {
            dup: false,
            qos: mqtt::QoS::AtLeastOnce,
            retain: false,
            topic: topic.into(),
            packet_id: mqtt::PacketId::new(id),
            properties: Vec::new(),
            payload: Bytes::from_static(payload),
        }))
        .await;
        let mqtt::Packet::PubAck(ack) = self.recv().await else {
            panic!("expected PUBACK")
        };
        assert_eq!(ack.packet_id.get(), id);
        ack.reason
    }
}

#[tokio::test]
async fn presigned_tls_websocket_is_a_device_not_an_http_or_anonymous_principal() {
    timeout(Duration::from_secs(15), exercise_presigned_listener())
        .await
        .expect("local AWS IoT WebSocket test timed out");
}

async fn exercise_presigned_listener() {
    let reservations: [_; 3] =
        std::array::from_fn(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
    let [api_addr, wss_addr, standard_addr] = reservations
        .each_ref()
        .map(|socket| socket.local_addr().unwrap());
    let authority = format!("localhost:{}", wss_addr.port());
    let dir = tempfile::tempdir().unwrap();
    let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca = CertifiedIssuer::self_signed(ca_params, KeyPair::generate().unwrap()).unwrap();
    let server_key = KeyPair::generate().unwrap();
    let server_cert = CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .signed_by(&server_key, &ca)
        .unwrap();
    let certfile = dir.path().join("server.pem");
    let keyfile = dir.path().join("server.key");
    fs::write(&certfile, server_cert.pem()).unwrap();
    fs::write(&keyfile, server_key.serialize_pem()).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();
    let tls_connector = TlsConnector::from(Arc::new(
        ClientConfig::builder_with_provider(rustls::crypto::aws_lc_rs::default_provider().into())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ));

    let device_cert = CertificateParams::default()
        .self_signed(&KeyPair::generate().unwrap())
        .unwrap();
    let cert_id = hex(&sha256(device_cert.der().as_ref()));
    let arn = format!("arn:aws:iot:{REGION}:{ACCOUNT}:");
    let target = format!("{arn}cert/{cert_id}");
    let admin = Credential {
        access_key: "MQXTESTADMIN".into(),
        secret_key: "local-only-admin-key-for-test".into(),
        session_token: None,
    };
    let device = Credential {
        access_key: "MQXTESTDEVICE".into(),
        secret_key: "local-only-device-key-for-test".into(),
        session_token: Some(STS_TOKEN.into()),
    };
    let http_bound = Credential {
        access_key: "MQXTESTHTTPBOUND".into(),
        secret_key: "local-only-http-bound-key-for-test".into(),
        session_token: None,
    };
    let http_metadata = Credential {
        access_key: "MQXTESTHTTPMETADATA".into(),
        secret_key: "local-only-http-metadata-key-for-test".into(),
        session_token: None,
    };
    let endpoint_config = dir.path().join("iot.json");
    fs::write(
        &endpoint_config,
        json!({
            "bind": api_addr, "endpoint_address": api_addr.to_string(),
            "certfile": "server.pem", "keyfile": "server.key", "region": REGION, "account": ACCOUNT,
            "credentials": [
                { "access_key": admin.access_key, "secret_key": admin.secret_key,
                  "allow": [
                      {"action":"iot:RegisterCertificateWithoutCA","resource":"*"},
                      {"action":"iot:UpdateCertificate","resource":target},
                      {"action":"iot:CreatePolicy","resource":format!("{arn}policy/device")},
                      {"action":"iot:CreatePolicyVersion","resource":format!("{arn}policy/device")},
                      {"action":"iot:AttachPolicy","resource":"*"},
                      {"action":"iot:Publish","resource":"*"},
                      {"action":"iot:GetConnection","resource":format!("{arn}client/allowed"),"include_socket_information":true}
                  ] },
                { "access_key": device.access_key, "secret_key": device.secret_key,
                  "session_token": STS_TOKEN, "policy_target": target, "allow_wss": true },
                { "access_key": http_bound.access_key, "secret_key": http_bound.secret_key,
                  "policy_target": target, "allow": [
                      {"action":"iot:Publish","resource":"*"},
                      {"action":"iot:GetConnection","resource":format!("{arn}client/allowed"),"include_socket_information":true}
                  ] },
                { "access_key": http_metadata.access_key, "secret_key": http_metadata.secret_key,
                  "allow": [{"action":"iot:GetConnection","resource":format!("{arn}client/allowed")}] }
            ]
        })
        .to_string(),
    )
    .unwrap();
    let main_config = dir.path().join("broker.json");
    fs::write(
        &main_config,
        json!({
            "aws_iot_config": endpoint_config, "allow_anonymous": true,
            "listeners": [
                { "port": wss_addr.port(), "host": "127.0.0.1", "protocol": "websockets",
                  "aws_iot_websocket": authority, "certfile": certfile, "keyfile": keyfile },
                { "port": standard_addr.port(), "host": "127.0.0.1", "protocol": "websockets" }
            ]
        })
        .to_string(),
    )
    .unwrap();

    let config = ServerConfig::load(&main_config).unwrap();
    drop(reservations);
    let endpoint = IotEndpoint::bind(&endpoint_config).await.unwrap();
    let broker = Broker::new(BrokerConfig {
        iot: Some(endpoint.namespace()),
        allow_anonymous: true,
        ..BrokerConfig::default()
    });
    let server = Server::bind_with_iot(&config, Some(&endpoint))
        .await
        .unwrap()
        .with_broker_observation(broker.clone());
    let endpoint_task = tokio::spawn(endpoint.run(broker.clone(), Arc::new(|| true)));
    let (stop, stopped) = oneshot::channel();
    let shutdown = broker.clone();
    let server_task = tokio::spawn(server.run_until(
        move |connection| {
            let broker = broker.clone();
            async move {
                let info = ConnectionInfo {
                    peer_addr: connection.peer_addr,
                    cert_identity: connection.cert_identity.into_broker(&broker),
                    ..ConnectionInfo::default()
                };
                let _ = broker
                    .serve_accepted_with(
                        connection.stream,
                        info,
                        connection.accepted_at,
                        PeerTransport {
                            iot_socket: connection.iot_socket,
                            ..PeerTransport::default()
                        },
                    )
                    .await;
            }
        },
        async {
            let _ = stopped.await;
        },
        move || shutdown.shutdown(),
    ));
    let api = Api {
        tls: &tls_connector,
        addr: api_addr,
        credential: &admin,
    };
    let url =
        |credential: &Credential| presign(&authority, "/mqtt", REGION, Utc::now(), credential);

    // A valid signature cannot upgrade before the configured cert exists.
    let mut missing = tls(&tls_connector, wss_addr).await;
    assert_eq!(upgrade(&mut missing, &url(&device), &authority).await, 403);
    drop(missing);
    let (code, body) = api
        .call(
            Method::POST,
            "/certificate/register-no-ca",
            "iot",
            Bytes::from(json!({"certificatePem":device_cert.pem(), "status":"ACTIVE"}).to_string()),
        )
        .await;
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["certificateArn"],
        target
    );

    let mut policy = json!({ "Version": "2012-10-17", "Statement": [
        {"Effect":"Allow", "Action":"iot:Connect", "Resource":format!("{arn}client/allowed")},
        {"Effect":"Allow", "Action":"iot:Subscribe", "Resource":format!("{arn}topicfilter/demo/#")},
        {"Effect":"Allow", "Action":["iot:Publish", "iot:Receive"], "Resource":format!("{arn}topic/demo/events")},
        {"Effect":"Allow", "Action":"iot:GetConnection", "Resource":format!("{arn}client/allowed"),
         "Condition":{"Bool":{"iot:IncludeSocketInformation":"false"}}}
    ]});
    for (method, uri, payload) in [
        (
            Method::POST,
            "/policies/device",
            json!({"policyDocument":policy.to_string()}),
        ),
        (
            Method::PUT,
            "/target-policies/device",
            json!({"target":target}),
        ),
    ] {
        let (code, body) = api
            .call(method, uri, "iot", Bytes::from(payload.to_string()))
            .await;
        assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
    }

    let forged = Credential {
        secret_key: "not-the-device-key".into(),
        ..device.clone()
    };
    let wrong_host = "other.invalid";
    let now = Utc::now();
    for (path, host) in [
        ("/mqtt".into(), authority.as_str()),
        (url(&http_bound), &authority),
        (url(&forged), &authority),
        (
            url(&device).replace("local%2Bfixture%2F%3D", "wrong"),
            &authority,
        ),
        (
            presign(wrong_host, "/mqtt", REGION, now, &device),
            wrong_host,
        ),
        (
            presign(&authority, "/elsewhere", REGION, now, &device),
            &authority,
        ),
        (
            presign(&authority, "/mqtt", "us-west-2", now, &device),
            &authority,
        ),
        (
            presign(
                &authority,
                "/mqtt",
                REGION,
                now - TimeDelta::minutes(6),
                &device,
            ),
            &authority,
        ),
    ] {
        let mut stream = tls(&tls_connector, wss_addr).await;
        assert_eq!(upgrade(&mut stream, &path, host).await, 403);
    }

    let mut insecure = TcpStream::connect(wss_addr).await.unwrap();
    insecure
        .write_all(upgrade_request(&url(&device), &authority).as_bytes())
        .await
        .unwrap();
    let mut reply = [0; 12];
    match insecure.read(&mut reply).await {
        Ok(_) => assert!(!reply.starts_with(b"HTTP/")),
        Err(error) => assert_eq!(error.kind(), ErrorKind::ConnectionReset),
    }

    let mut forbidden = tls(&tls_connector, wss_addr).await;
    assert_eq!(
        upgrade(&mut forbidden, &url(&device), &authority).await,
        101
    );
    assert_eq!(
        WsClient::new(forbidden).connect("forbidden").await,
        mqtt::ReasonCode::NOT_AUTHORIZED
    );
    let mut stream = tls(&tls_connector, wss_addr).await;
    assert_eq!(upgrade(&mut stream, &url(&device), &authority).await, 101);
    let source = stream.get_ref().0.local_addr().unwrap();
    let mut client = WsClient::new(stream);
    assert_eq!(client.connect("allowed").await, mqtt::ReasonCode::SUCCESS);
    client
        .send(mqtt::Packet::Subscribe(mqtt::Subscribe {
            packet_id: mqtt::PacketId::new(1).unwrap(),
            properties: Vec::new(),
            subscriptions: ["demo/#", "other/#"]
                .into_iter()
                .map(|filter| mqtt::Subscription {
                    filter: filter.into(),
                    qos: mqtt::QoS::AtLeastOnce,
                    no_local: true,
                    retain_as_published: false,
                    retain_handling: mqtt::RetainHandling::SendAlways,
                })
                .collect(),
        }))
        .await;
    let mqtt::Packet::SubAck(ack) = client.recv().await else {
        panic!("expected SUBACK")
    };
    assert_eq!(
        ack.reasons,
        [
            mqtt::ReasonCode::GRANTED_QOS_1,
            mqtt::ReasonCode::NOT_AUTHORIZED
        ]
    );
    assert!(client.publish("demo/events", b"local", 2).await.0 < 0x80);
    assert_eq!(
        client.publish("demo/blocked", b"denied", 3).await,
        mqtt::ReasonCode::NOT_AUTHORIZED
    );

    let metadata_only = Api {
        credential: &http_metadata,
        ..api
    };
    let policy_limited = Api {
        credential: &http_bound,
        ..api
    };
    for caller in [&api, &metadata_only, &policy_limited] {
        for path in [
            "/connections/allowed",
            "/connections/allowed?includeSocketInformation=false",
        ] {
            let (status, body) = caller
                .call(Method::GET, path, "iotdata", Bytes::new())
                .await;
            assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
            let info: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(info["connected"], true);
            for field in [
                "sourceIp",
                "sourcePort",
                "targetIp",
                "targetPort",
                "vpcEndpointId",
            ] {
                assert!(info.get(field).is_none());
            }
        }
    }
    let socket_query = "/connections/allowed?includeSocketInformation=true";
    for caller in [&metadata_only, &policy_limited] {
        let (status, body) = caller
            .call(Method::GET, socket_query, "iotdata", Bytes::new())
            .await;
        assert_eq!(status, 403);
        assert!(
            serde_json::from_slice::<Value>(&body)
                .unwrap()
                .get("sourceIp")
                .is_none()
        );
    }
    let (status, body) = api
        .call(Method::GET, socket_query, "iotdata", Bytes::new())
        .await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let info: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(info["sourceIp"], source.ip().to_string());
    assert_eq!(info["sourcePort"], source.port());
    assert_eq!(info["targetIp"], wss_addr.ip().to_string());
    assert_eq!(info["targetPort"], wss_addr.port());
    assert!(info.get("vpcEndpointId").is_none());
    let unrelated = "/connections/other?includeSocketInformation=true";
    assert_eq!(
        api.call(Method::GET, unrelated, "iotdata", Bytes::new())
            .await
            .0,
        403
    );
    for (path, data) in [
        (
            "/topics/demo%2Fblocked",
            b"not granted to receive".as_slice(),
        ),
        ("/topics/demo%2Fevents", b"granted".as_slice()),
    ] {
        assert_eq!(
            api.call(Method::POST, path, "iotdata", Bytes::from_static(data))
                .await
                .0,
            200
        );
    }
    let mqtt::Packet::Publish(message) = client.recv().await else {
        panic!("expected delivery")
    };
    assert_eq!(message.topic, "demo/events");
    assert_eq!(message.payload, Bytes::from_static(b"granted"));

    // A policy update applies to an already connected signed client.
    policy["Statement"][2]["Effect"] = json!("Deny");
    // A conditional deny overrides a broader allow, even for an omitted query parameter.
    policy["Statement"][3]["Effect"] = json!("Deny");
    policy["Statement"].as_array_mut().unwrap().push(json!({
        "Effect":"Allow", "Action":"iot:GetConnection", "Resource":format!("{arn}client/allowed")
    }));
    let (code, body) = api
        .call(
            Method::POST,
            "/policies/device/version?setAsDefault=true",
            "iot",
            Bytes::from(json!({"policyDocument":policy.to_string()}).to_string()),
        )
        .await;
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
    assert_eq!(
        client.publish("demo/events", b"revoked grant", 4).await,
        mqtt::ReasonCode::NOT_AUTHORIZED
    );
    let (status, body) = policy_limited
        .call(Method::GET, socket_query, "iotdata", Bytes::new())
        .await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["sourcePort"],
        source.port()
    );
    assert_eq!(
        policy_limited
            .call(Method::GET, "/connections/allowed", "iotdata", Bytes::new())
            .await
            .0,
        403
    );

    let (code, body) = api
        .call(
            Method::PUT,
            &format!("/certificates/{cert_id}?newStatus=INACTIVE"),
            "iot",
            Bytes::new(),
        )
        .await;
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
    let mut inactive = tls(&tls_connector, wss_addr).await;
    assert_eq!(upgrade(&mut inactive, &url(&device), &authority).await, 403);

    let mut standard = TcpStream::connect(standard_addr).await.unwrap();
    assert_eq!(upgrade(&mut standard, "/elsewhere", "localhost").await, 101);
    assert_eq!(
        WsClient::new(standard).connect("ordinary").await,
        mqtt::ReasonCode::SUCCESS
    );
    drop((client, inactive));
    stop.send(()).unwrap();
    server_task.await.unwrap().unwrap();
    endpoint_task.abort();
    assert!(endpoint_task.await.unwrap_err().is_cancelled());
}
