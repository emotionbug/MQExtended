use std::{
    pin::Pin,
    sync::atomic::{AtomicBool, Ordering},
    task::{Context, Poll},
};

use bytes::{Bytes, BytesMut};
use futures_util::task::AtomicWaker;
use mqx_auth::AclFile;
use mqx_codec::{
    ConnAck, Connect, ConnectReturnCode, DecodeContext, Packet, ProtocolVersion, SubAck, Subscribe,
    decode, encode,
};
use serde_json::Value;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf},
    sync::Notify,
    task::JoinHandle,
    time::{Instant, advance, timeout},
};

use super::*;
use crate::{
    Broker, BrokerError, CertIdentity, ConnectionInfo, IotSocketInfo, ListenerPolicy,
    PeerTransport, SecurityHandle,
};

const REGION: &str = "us-east-1";
const ACCOUNT: &str = "123456789012";
const DEVICE: &str = "device /é";
const TOPIC: &str = "thing/inbox";
const WILL_TOPIC: &str = "thing/will";
const WAIT: Duration = Duration::from_secs(3);
const Q0: QoS = QoS::AtMostOnce;
const Q1: QoS = QoS::AtLeastOnce;

// Public, locally generated fixture (no private key). The duplex transport
// starts at the broker's authenticated-certificate identity boundary.
const CERT: &str = "-----BEGIN CERTIFICATE-----
MIIBvDCCAWKgAwIBAgIBATAKBggqhkjOPQQDAjArMSkwJwYDVQQDDCBtcXggbG9j
YWwgZGlyZWN0IGNvbm5lY3Rpb24gdGVzdDAgFw0yMDAxMDEwMDAwMDBaGA8yMTIw
MDEwMTAwMDAwMFowKzEpMCcGA1UEAwwgbXF4IGxvY2FsIGRpcmVjdCBjb25uZWN0
aW9uIHRlc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATPxiBJqzFHHrQ/B7/p
WY4qvcDIMeVByM4DdDJOXtFbTRZ6viYPW0zN75VPX8os5wBF+O5m/hq5B1s7U3if
wHQuo3UwczAdBgNVHQ4EFgQUVNZTJOuVgRG4PHeAG1zwb601eeUwHwYDVR0jBBgw
FoAUVNZTJOuVgRG4PHeAG1zwb601eeUwDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8E
BAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwIwCgYIKoZIzj0EAwIDSAAwRQIhAJd7
R97kj6X8xnh7Horh1hfhS96sqbHopLJOfGSaxC8tAiAhgqebhFp0RleSFfdVK2cf
P8TVC0LL4xvz7zClNnAaig==
-----END CERTIFICATE-----
";

fn request(
    broker: &Broker,
    action: &str,
    path: &[&str],
    query: &[(&str, &str)],
    body: Vec<u8>,
) -> Request {
    Request {
        action: action.into(),
        path: path.iter().map(|s| (*s).into()).collect(),
        query: query
            .iter()
            .map(|(k, v)| ((*k).into(), (*v).into()))
            .collect(),
        body,
        region: REGION.into(),
        account: ACCOUNT.into(),
        now: broker.now().as_secs(),
        nonce: [7; 16],
        mqtt: false,
    }
}

async fn call(broker: &Broker, action: &str, path: &[&str], query: &[(&str, &str)]) -> Response {
    broker
        .iot_request(request(broker, action, path, query, vec![]))
        .await
        .unwrap()
}

fn json_ok(response: Response) -> Value {
    assert_eq!(
        response.status,
        200,
        "{}",
        String::from_utf8_lossy(&response.body)
    );
    serde_json::from_slice(&response.body).unwrap()
}

async fn setup() -> (Broker, String) {
    let broker = Broker::new(BrokerConfig {
        iot: Some((REGION.into(), ACCOUNT.into())),
        allow_anonymous: true,
        ..BrokerConfig::default()
    });
    let mut register = request(
        &broker,
        "RegisterCertificateWithoutCA",
        &["certificate", "register-no-ca"],
        &[],
        serde_json::to_vec(&json!({"certificatePem": CERT, "status": "ACTIVE"})).unwrap(),
    );
    assert!(
        mqx_iot::certificates::prepare(&mut register, None)
            .unwrap()
            .is_none()
    );
    let registered = json_ok(broker.iot_request(register).await.unwrap());
    let target = registered["certificateArn"].as_str().unwrap().to_owned();
    let arn = format!("arn:aws:iot:{REGION}:{ACCOUNT}:");
    let policy = json!({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "iot:Connect", "Resource": format!("{arn}client/*")},
        {"Effect": "Allow", "Action": "iot:Subscribe", "Resource": format!("{arn}topicfilter/*")},
        {"Effect": "Allow", "Action": "iot:Publish", "Resource": format!("{arn}topic/{WILL_TOPIC}")},
        {"Effect": "Allow", "Action": "iot:Receive", "Resource": format!("{arn}topic/{TOPIC}")}
    ]});
    for (action, path, body) in [
        (
            "CreatePolicy",
            vec!["policies", "device"],
            json!({"policyDocument": policy.to_string()}),
        ),
        (
            "AttachPolicy",
            vec!["target-policies", "device"],
            json!({"target": target}),
        ),
    ] {
        let request = request(
            &broker,
            action,
            &path,
            &[],
            serde_json::to_vec(&body).unwrap(),
        );
        let response = broker.iot_request(request).await.unwrap();
        assert!(
            (200..300).contains(&response.status),
            "{action}: {response:?}"
        );
    }
    (broker, target)
}

fn identity(target: &str) -> ConnectionInfo {
    ConnectionInfo {
        cert_identity: CertIdentity::IotDevice {
            target: target.into(),
        },
        ..Default::default()
    }
}

struct Client {
    io: DuplexStream,
    input: BytesMut,
    task: JoinHandle<Result<(), BrokerError>>,
}

impl Client {
    fn new(broker: &Broker, info: ConnectionInfo, gate: Option<Arc<WriteGate>>) -> Self {
        Self::with_socket(broker, info, gate, None)
    }

    fn with_socket(
        broker: &Broker,
        info: ConnectionInfo,
        gate: Option<Arc<WriteGate>>,
        iot_socket: Option<IotSocketInfo>,
    ) -> Self {
        let (io, server) = tokio::io::duplex(16 * 1024);
        let broker = broker.clone();
        Self {
            io,
            input: BytesMut::new(),
            task: tokio::spawn(async move {
                let stream = GatedStream { io: server, gate };
                if iot_socket.is_none() {
                    return broker.serve(stream, info).await;
                }
                broker
                    .serve_accepted_with(
                        stream,
                        info,
                        Instant::now(),
                        PeerTransport {
                            iot_socket,
                            ..PeerTransport::default()
                        },
                    )
                    .await
            }),
        }
    }

    async fn send(&mut self, packet: Packet) {
        let mut out = BytesMut::new();
        encode(&packet, &mut out).unwrap();
        self.io.write_all(&out).await.unwrap();
    }

    async fn recv(&mut self) -> Option<Packet> {
        timeout(WAIT, async {
            loop {
                if let Some(packet) = decode(
                    &mut self.input,
                    DecodeContext::for_client(0, Some(ProtocolVersion::V311)),
                )
                .unwrap()
                {
                    return Some(packet);
                }
                if self.io.read_buf(&mut self.input).await.unwrap() == 0 {
                    return None;
                }
            }
        })
        .await
        .expect("MQTT read timed out")
    }

    async fn connect(&mut self, id: &str, clean_session: bool, session_present: bool, will: bool) {
        self.send(Packet::Connect(Connect {
            protocol: ProtocolVersion::V311,
            clean_session,
            is_bridge: false,
            keep_alive: 30,
            client_id: id.into(),
            will: will.then(|| LastWill {
                topic: WILL_TOPIC.into(),
                payload: Bytes::from_static(b"will payload"),
                qos: Q1,
                retain: false,
            }),
            username: None,
            password: None,
        }))
        .await;
        assert_eq!(
            self.recv().await,
            Some(Packet::ConnAck(ConnAck {
                session_present,
                code: ConnectReturnCode::Accepted,
            }))
        );
    }

    async fn subscribe(&mut self, filters: &[(&str, QoS)]) {
        let packet_id = PacketId::new(1).unwrap();
        self.send(Packet::Subscribe(Subscribe {
            packet_id,
            filters: filters.iter().map(|(f, q)| ((*f).into(), *q)).collect(),
        }))
        .await;
        assert_eq!(
            self.recv().await,
            Some(Packet::SubAck(SubAck {
                packet_id,
                return_codes: filters
                    .iter()
                    .map(|(_, q)| SubscribeReturnCode::Success(*q))
                    .collect(),
            }))
        );
    }

    async fn ping(&mut self) {
        self.send(Packet::PingReq).await;
        assert_eq!(self.recv().await, Some(Packet::PingResp));
    }

    async fn publication(&mut self, topic: &str, qos: QoS, bytes: &[u8]) -> Option<PacketId> {
        let Some(Packet::Publish(message)) = self.recv().await else {
            panic!("expected an MQTT publication on {topic}");
        };
        assert_eq!(message.topic, topic);
        assert_eq!(message.qos, qos);
        assert_eq!(message.payload.as_ref(), bytes);
        assert!(!message.retain);
        message.packet_id
    }
}

#[tokio::test(start_paused = true)]
async fn connection_lifecycle_keeps_only_persistent_subscriptions_and_dispatches_wills() {
    let (broker, target) = setup().await;
    let mut observer = Client::new(&broker, ConnectionInfo::default(), None);
    observer.connect("observer", true, false, false).await;
    observer.subscribe(&[(WILL_TOPIC, Q0)]).await;
    let mut device = Client::new(&broker, identity(&target), None);
    device.connect(DEVICE, false, false, true).await;
    device.subscribe(&[("z/#", Q0), ("a/+", Q1)]).await;

    let path = ["connections", DEVICE];
    let subscriptions = ["connections", DEVICE, "subscriptions"];
    let online = json_ok(call(&broker, "GetConnection", &path, &[]).await);
    assert_eq!(online["keepAliveDuration"], 30);
    assert_eq!(online["clientId"], DEVICE);
    assert_eq!(online["connected"], true);
    assert_eq!(online["cleanSession"], false);
    assert!(online["connectedSince"].as_u64().is_some());
    assert!(online.get("disconnectedSince").is_none());
    assert!(online.get("sourceIp").is_none());
    assert_eq!(
        json_ok(
            call(
                &broker,
                "GetConnection",
                &path,
                &[("includeSocketInformation", "true")]
            )
            .await,
        ),
        online
    );
    assert_eq!(
        call(&broker, "DeleteConnection", &path, &[]).await.status,
        200
    );
    assert_eq!(device.recv().await, None);
    device.task.await.unwrap().unwrap();
    observer.publication(WILL_TOPIC, Q0, b"will payload").await;

    let offline = json_ok(call(&broker, "GetConnection", &path, &[]).await);
    assert_eq!(offline["connected"], false);
    assert_eq!(offline["disconnectReason"], "API_INITIATED_DISCONNECT");
    assert!(offline["disconnectedSince"].as_u64().is_some());
    assert!(offline.get("connectedSince").is_none());
    let first = json_ok(
        call(
            &broker,
            "ListSubscriptions",
            &subscriptions,
            &[("maxResults", "1")],
        )
        .await,
    );
    assert_eq!(
        first["subscriptions"],
        json!([{"topicFilter": "a/+", "qos": 1}])
    );
    let token = first["nextToken"].as_str().unwrap();
    let second = json_ok(
        call(
            &broker,
            "ListSubscriptions",
            &subscriptions,
            &[("nextToken", token)],
        )
        .await,
    );
    assert_eq!(
        second["subscriptions"],
        json!([{"topicFilter": "z/#", "qos": 0}])
    );
    assert!(second.get("nextToken").is_none());
    assert_eq!(
        call(
            &broker,
            "ListSubscriptions",
            &subscriptions,
            &[("maxResults", "201")]
        )
        .await
        .status,
        400
    );

    let mut device = Client::new(&broker, identity(&target), None);
    device.connect(DEVICE, false, true, true).await;
    assert_eq!(
        call(
            &broker,
            "ListSubscriptions",
            &subscriptions,
            &[("nextToken", token)]
        )
        .await
        .status,
        400
    );
    assert_eq!(
        call(
            &broker,
            "DeleteConnection",
            &path,
            &[("cleanSession", "true"), ("preventWillMessage", "true"),]
        )
        .await
        .status,
        200
    );
    assert_eq!(device.recv().await, None);
    device.task.await.unwrap().unwrap();
    observer.ping().await;
    assert_eq!(
        call(&broker, "ListSubscriptions", &subscriptions, &[])
            .await
            .status,
        404
    );
    let mut clean = Client::new(&broker, identity(&target), None);
    clean.connect(DEVICE, true, false, false).await;
    clean.send(Packet::Disconnect).await;
    assert_eq!(clean.recv().await, None);
    clean.task.await.unwrap().unwrap();
    let offline = json_ok(call(&broker, "GetConnection", &path, &[]).await);
    assert_eq!(offline["cleanSession"], true);
    assert_eq!(offline["disconnectReason"], "CLIENT_INITIATED_DISCONNECT");
    advance(HISTORY_TTL + Duration::from_secs(1)).await;
    assert_eq!(call(&broker, "GetConnection", &path, &[]).await.status, 404);
}

#[tokio::test]
async fn connection_history_does_not_depend_on_lifecycle_topic_validity() {
    let (broker, target) = setup().await;
    let id = "device+#";
    let address: std::net::SocketAddr = "192.0.2.1:12345".parse().unwrap();
    let mut device = Client::with_socket(
        &broker,
        identity(&target),
        None,
        Some(IotSocketInfo {
            source_addr: address,
            target_addr: None,
        }),
    );
    device.connect(id, true, false, false).await;
    device.ping().await;
    let path = ["connections", id];
    let query = [("includeSocketInformation", "true")];
    let online = json_ok(call(&broker, "GetConnection", &path, &query).await);
    assert_eq!(online["connected"], true);
    assert_eq!(online["keepAliveDuration"], 30);
    assert_eq!(online["sourceIp"], "192.0.2.1");
    assert_eq!(online["sourcePort"], 12345);

    device.send(Packet::Disconnect).await;
    assert_eq!(device.recv().await, None);
    device.task.await.unwrap().unwrap();
    let offline = json_ok(call(&broker, "GetConnection", &path, &query).await);
    assert_eq!(offline["connected"], false);
    assert_eq!(offline["disconnectReason"], "CLIENT_INITIATED_DISCONNECT");
    assert_eq!(offline["sourceIp"], online["sourceIp"]);
}

#[tokio::test(start_paused = true)]
async fn socket_details_are_opt_in_and_belong_to_the_last_device_epoch() {
    let (broker, target) = setup().await;
    let path = ["connections", DEVICE];
    let with_socket = [("includeSocketInformation", "true")];
    let mut first = Client::with_socket(
        &broker,
        identity(&target),
        None,
        Some(IotSocketInfo {
            source_addr: "[2001:db8::1]:54321".parse().unwrap(),
            target_addr: Some("[2001:db8::2]:8883".parse().unwrap()),
        }),
    );
    first.connect(DEVICE, true, false, false).await;
    first.ping().await;
    for include in [&[][..], &[("includeSocketInformation", "false")][..]] {
        let plain = json_ok(call(&broker, "GetConnection", &path, include).await);
        for field in [
            "sourceIp",
            "sourcePort",
            "targetIp",
            "targetPort",
            "vpcEndpointId",
        ] {
            assert!(plain.get(field).is_none());
        }
    }
    for (key, value) in [
        ("includeSocketInformation", ""),
        ("includeSocketInformation", "1"),
        ("sourceIp", "203.0.113.1"),
    ] {
        assert_eq!(
            call(&broker, "GetConnection", &path, &[(key, value)])
                .await
                .status,
            400
        );
    }
    let connected = json_ok(call(&broker, "GetConnection", &path, &with_socket).await);
    assert_eq!(connected["sourceIp"], "2001:db8::1");
    assert_eq!(connected["sourcePort"], 54321);
    assert_eq!(connected["targetIp"], "2001:db8::2");
    assert_eq!(connected["targetPort"], 8883);
    assert!(connected.get("vpcEndpointId").is_none());

    first.send(Packet::Disconnect).await;
    first.task.await.unwrap().unwrap();
    let disconnected = json_ok(call(&broker, "GetConnection", &path, &with_socket).await);
    assert_eq!(disconnected["connected"], false);
    for field in ["sourceIp", "sourcePort", "targetIp", "targetPort"] {
        assert_eq!(disconnected[field], connected[field]);
    }

    let mut second = Client::with_socket(
        &broker,
        identity(&target),
        None,
        Some(IotSocketInfo {
            source_addr: "192.0.2.1:12345".parse().unwrap(),
            target_addr: None,
        }),
    );
    second.connect(DEVICE, true, false, false).await;
    second.ping().await;
    let partial = json_ok(call(&broker, "GetConnection", &path, &with_socket).await);
    assert_eq!(partial["sourceIp"], "192.0.2.1");
    assert_eq!(partial["sourcePort"], 12345);
    assert!(partial.get("targetIp").is_none());
    assert!(partial.get("targetPort").is_none());

    let mut legacy = Client::new(&broker, identity(&target), None);
    legacy.connect(DEVICE, true, false, false).await;
    legacy.ping().await;
    assert_eq!(second.recv().await, None);
    second.task.await.unwrap().unwrap();
    let legacy_info = json_ok(call(&broker, "GetConnection", &path, &with_socket).await);
    assert_eq!(legacy_info["connected"], true);
    assert!(legacy_info.get("sourceIp").is_none());
    assert!(legacy_info.get("sourcePort").is_none());
    legacy.send(Packet::Disconnect).await;
    legacy.task.await.unwrap().unwrap();

    let mut ordinary = Client::new(&broker, ConnectionInfo::default(), None);
    ordinary.connect(DEVICE, true, false, false).await;
    assert_eq!(
        call(&broker, "GetConnection", &path, &with_socket)
            .await
            .status,
        404
    );
}

#[tokio::test]
async fn direct_message_unicasts_and_waits_for_actual_puback() {
    let (broker, target) = setup().await;
    let mut observer = Client::new(&broker, ConnectionInfo::default(), None);
    observer.connect("observer", true, false, false).await;
    observer.subscribe(&[(TOPIC, Q0)]).await;

    let path = ["connections", DEVICE, "messages"];
    for clean in [false, true] {
        let mut device = Client::new(&broker, identity(&target), None);
        device.connect(DEVICE, clean, false, false).await;
        let message = request(
            &broker,
            "SendDirectMessage",
            &path,
            &[("topic", TOPIC)],
            b"only here".to_vec(),
        );
        let queued = json_ok(broker.iot_request(message).await.unwrap());
        let trace = queued["traceId"].as_str().unwrap();
        assert_eq!(trace, "07070707-0707-4707-8707-070707070707");
        device.publication(TOPIC, Q0, b"only here").await;
        observer.ping().await;

        let message = request(
            &broker,
            "SendDirectMessage",
            &path,
            &[("topic", TOPIC), ("confirmation", "true")],
            b"ack me".to_vec(),
        );
        let handle = broker.clone();
        let confirmation = tokio::spawn(async move { handle.iot_request(message).await.unwrap() });
        let pid = device.publication(TOPIC, Q1, b"ack me").await.unwrap();
        assert!(!confirmation.is_finished());
        device.send(Packet::PubAck(pid)).await;
        let reply = timeout(WAIT, confirmation).await.unwrap().unwrap();
        assert_eq!(json_ok(reply)["traceId"], trace);

        device.send(Packet::Disconnect).await;
        assert_eq!(device.recv().await, None);
        device.task.await.unwrap().unwrap();
    }
    assert_eq!(
        call(&broker, "SendDirectMessage", &path, &[("topic", TOPIC)])
            .await
            .status,
        404
    );
}

#[tokio::test(start_paused = true)]
async fn direct_message_confirmation_times_out_without_puback() {
    let (broker, target) = setup().await;
    let mut device = Client::new(&broker, identity(&target), None);
    device.connect(DEVICE, true, false, false).await;
    let message = request(
        &broker,
        "SendDirectMessage",
        &["connections", DEVICE, "messages"],
        &[("topic", TOPIC), ("confirmation", "true"), ("timeout", "1")],
        b"no ack".to_vec(),
    );
    let handle = broker.clone();
    let confirmation = tokio::spawn(async move { handle.iot_request(message).await.unwrap() });
    let pid = device.publication(TOPIC, Q1, b"no ack").await.unwrap();
    let error = timeout(WAIT, confirmation).await.unwrap().unwrap();
    assert_eq!(error.status, 504);
    assert_eq!(error.headers["x-amzn-errortype"], "GatewayTimeoutException");
    device.send(Packet::PubAck(pid)).await; // Late acknowledgements are still valid MQTT.
    device.ping().await;
}

#[tokio::test]
async fn direct_message_denies_unmanaged_targets_reserved_topics_and_receiver_acl() {
    let (broker, target) = setup().await;
    let policy = ListenerPolicy {
        security: SecurityHandle::new(
            None,
            Some(AclFile::parse(b"topic deny thing/inbox\n").unwrap()),
        ),
        ..ListenerPolicy::default()
    };
    let info = ConnectionInfo {
        listener: Arc::new(policy),
        ..identity(&target)
    };
    let mut device = Client::new(&broker, info, None);
    device.connect(DEVICE, true, false, false).await;
    let mut ordinary = Client::new(&broker, ConnectionInfo::default(), None);
    ordinary.connect("ordinary", true, false, false).await;

    for action in ["GetConnection", "DeleteConnection"] {
        assert_eq!(
            call(&broker, action, &["connections", "ordinary"], &[])
                .await
                .status,
            404
        );
    }
    assert_eq!(
        call(
            &broker,
            "ListSubscriptions",
            &["connections", "ordinary", "subscriptions"],
            &[]
        )
        .await
        .status,
        404
    );
    assert_eq!(
        call(
            &broker,
            "SendDirectMessage",
            &["connections", "ordinary", "messages"],
            &[("topic", TOPIC)]
        )
        .await
        .status,
        404
    );
    ordinary.ping().await;

    let path = ["connections", DEVICE, "messages"];
    for forbidden in [
        "$aws/foreign",
        "$SYS/broker/uptime",
        "$CONTROL/dynamic-security/v1",
        "$share/group/topic",
        "a/+",
    ] {
        assert_eq!(
            call(&broker, "SendDirectMessage", &path, &[("topic", forbidden)])
                .await
                .status,
            400
        );
    }
    // First has the certificate's Receive permission but fails the listener
    // ACL; the second is denied by the certificate policy itself.
    for forbidden in [TOPIC, "thing/other"] {
        assert_eq!(
            call(&broker, "SendDirectMessage", &path, &[("topic", forbidden)])
                .await
                .status,
            403
        );
    }
    let get = request(
        &broker,
        "GetConnection",
        &["connections", DEVICE],
        &[],
        vec![],
    );
    assert_eq!(
        broker
            .iot_authorized_request(get, Some(target))
            .await
            .unwrap()
            .status,
        403
    );
    device.ping().await;
}

#[derive(Default)]
struct WriteGate {
    blocked: AtomicBool,
    attempted: Notify,
    waker: AtomicWaker,
}

struct GatedStream {
    io: DuplexStream,
    gate: Option<Arc<WriteGate>>,
}

impl AsyncRead for GatedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buffer)
    }
}

impl AsyncWrite for GatedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if let Some(gate) = &self.gate
            && gate.blocked.load(Ordering::Acquire)
        {
            gate.waker.register(cx.waker());
            if gate.blocked.load(Ordering::Acquire) {
                gate.attempted.notify_one();
                return Poll::Pending;
            }
        }
        Pin::new(&mut self.io).poll_write(cx, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn direct_message_rechecks_policy_at_the_first_transport_write() {
    let (broker, target) = setup().await;
    let gate = Arc::new(WriteGate::default());
    let mut device = Client::new(&broker, identity(&target), Some(gate.clone()));
    device.connect(DEVICE, true, false, false).await;
    gate.blocked.store(true, Ordering::Release);
    assert_eq!(
        call(
            &broker,
            "SendDirectMessage",
            &["connections", DEVICE, "messages"],
            &[("topic", TOPIC)]
        )
        .await
        .status,
        200
    );
    timeout(WAIT, gate.attempted.notified()).await.unwrap();
    let detach = request(
        &broker,
        "DetachPolicy",
        &["target-policies", "device"],
        &[],
        serde_json::to_vec(&json!({"target": target})).unwrap(),
    );
    assert_eq!(broker.iot_request(detach).await.unwrap().status, 200);
    gate.blocked.store(false, Ordering::Release);
    gate.waker.wake();
    // The direct packet was already encoded, but no byte may cross the final fence.
    device.ping().await;
}

#[tokio::test]
async fn subscribed_delivery_rechecks_policy_at_the_first_transport_write() {
    let (broker, target) = setup().await;
    let gate = Arc::new(WriteGate::default());
    let mut device = Client::new(&broker, identity(&target), Some(gate.clone()));
    device.connect(DEVICE, true, false, false).await;
    device.subscribe(&[(TOPIC, Q1)]).await;
    gate.blocked.store(true, Ordering::Release);

    let publish = request(
        &broker,
        "Publish",
        &["topics", "thing", "inbox"],
        &[("qos", "1")],
        b"do not send after policy detaches".to_vec(),
    );
    assert_eq!(broker.iot_request(publish).await.unwrap().status, 200);
    timeout(WAIT, gate.attempted.notified()).await.unwrap();
    let detach = request(
        &broker,
        "DetachPolicy",
        &["target-policies", "device"],
        &[],
        serde_json::to_vec(&json!({"target": target})).unwrap(),
    );
    assert_eq!(broker.iot_request(detach).await.unwrap().status, 200);
    gate.blocked.store(false, Ordering::Release);
    gate.waker.wake();
    device.ping().await;
}

#[tokio::test(start_paused = true)]
async fn a_pending_direct_message_never_follows_a_persistent_session_takeover() {
    let (broker, target) = setup().await;
    let gate = Arc::new(WriteGate::default());
    let mut old = Client::new(&broker, identity(&target), Some(gate.clone()));
    old.connect(DEVICE, false, false, false).await;
    gate.blocked.store(true, Ordering::Release);
    let message = request(
        &broker,
        "SendDirectMessage",
        &["connections", DEVICE, "messages"],
        &[("topic", TOPIC), ("confirmation", "true"), ("timeout", "1")],
        b"not for a replacement socket".to_vec(),
    );
    let api = broker.clone();
    let confirmation = tokio::spawn(async move { api.iot_request(message).await.unwrap() });
    timeout(WAIT, gate.attempted.notified()).await.unwrap();

    let mut replacement = Client::new(&broker, identity(&target), None);
    replacement.connect(DEVICE, false, true, false).await;
    assert_eq!(old.recv().await, None);
    old.task.await.unwrap().unwrap();
    replacement.ping().await;
    assert_eq!(
        timeout(WAIT, confirmation).await.unwrap().unwrap().status,
        504
    );
}
