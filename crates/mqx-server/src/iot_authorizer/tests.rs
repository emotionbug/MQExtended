use std::{fs, io::ErrorKind, net::SocketAddr};

use bytes::{Bytes, BytesMut};
use chrono::Utc;
use http_body_util::{BodyExt, Full};
use hyper::{
    Method, Request as HttpRequest, Response as HttpResponse, server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use mqx_broker::{BrokerConfig, ConnectionInfo};
use mqx_codec::v5 as mqtt;
use mqx_iot::sigv4::{self, Credential};
use openssl::{hash::MessageDigest, pkey::PKey, rsa::Rsa, sign::Signer};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, KeyUsagePurpose};
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};
use tokio_rustls::{TlsConnector, client::TlsStream};

use super::*;

const REGION: &str = "us-east-1";
const ACCOUNT: &str = "123456789012";
const ARN: &str = "arn:aws:lambda:us-east-1:123456789012:function:Authorize_1:$LATEST";
const INVOKE_PATH: &str = "/2015-03-31/functions/arn%3Aaws%3Alambda%3Aus-east-1%3A123456789012%3Afunction%3AAuthorize_1%3A%24LATEST/invocations";
const ACCESS: &str = "MOCKLAMBDAKEY123456";
const SECRET: &str = "mock-authorizer-dedicated-outbound-secret";
const SESSION: &str = "mock-role-session+/=";
const TOKEN: &str = "local-token+=/";

struct Fixture {
    _dir: tempfile::TempDir,
    broker: Broker,
    client: Arc<Client>,
    acceptor: TlsAcceptor,
    client_tls: ClientConfig,
    signed_token: String,
    events: Arc<Mutex<Vec<Value>>>,
    lambda: tokio::task::JoinHandle<()>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.broker.shutdown();
        self.lambda.abort();
    }
}

fn request(action: &str, path: &[&str], body: impl Into<Vec<u8>>) -> Request {
    Request {
        action: action.into(),
        path: path.iter().map(|s| (*s).into()).collect(),
        query: Default::default(),
        body: body.into(),
        region: REGION.into(),
        account: ACCOUNT.into(),
        now: 0,
        nonce: [3; 16],
        mqtt: false,
    }
}
#[test]
fn lambda_rejects_a_nul_in_the_ca_path() {
    let config = serde_json::from_value(json!({
        "origin": "https://localhost:9443",
        "region": REGION,
        "ca_file": "lambda\0ca.pem",
        "credentials": {"access_key_id_env":"MQX_TEST_ACCESS", "secret_access_key_env":"MQX_TEST_SECRET"},
        "bindings": [{"authorizer_name":"signed", "function_arn":ARN}],
    }))
    .unwrap();
    assert!(matches!(
        Client::load_with(config, Path::new("."), |name| match name {
            "MQX_TEST_ACCESS" => Some(ACCESS.into()),
            "MQX_TEST_SECRET" => Some(SECRET.into()),
            _ => None,
        }),
        Err("Cannot load configured Lambda CA file")
    ));
}

impl Fixture {
    async fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut issuer = CertificateParams::default();
        issuer
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Authorizer test root");
        issuer.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        issuer.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca = CertifiedIssuer::self_signed(issuer, KeyPair::generate().unwrap()).unwrap();
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .signed_by(&key, &ca)
            .unwrap();
        let ca_file = dir.path().join("ca.pem");
        let certfile = dir.path().join("leaf.pem");
        let keyfile = dir.path().join("leaf.key");
        fs::write(&ca_file, ca.pem()).unwrap();
        fs::write(&certfile, cert.pem()).unwrap();
        fs::write(&keyfile, key.serialize_pem()).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(ca.der().clone()).unwrap();
        let client_tls =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let Some(ListenerAcceptor::Rustls(acceptor)) = tls::acceptor_for(
            port,
            ListenerProtocol::Mqtt,
            &crate::TlsConfig {
                certfile: Some(certfile),
                keyfile: Some(keyfile),
                ..crate::TlsConfig::default()
            },
        )
        .unwrap() else {
            panic!("expected direct rustls")
        };
        let events = Arc::new(Mutex::new(Vec::new()));
        let recorded = events.clone();
        let outbound = acceptor.clone();
        let lambda = tokio::spawn(async move {
            let mut calls = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let (stream, _) = accepted.unwrap();
                        let acceptor = outbound.clone();
                        let recorded = recorded.clone();
                        calls.spawn(async move {
                            let tls = acceptor.accept(stream).await.unwrap();
                            http1::Builder::new().keep_alive(false).serve_connection(TokioIo::new(tls), service_fn(move |request| {
                                let recorded = recorded.clone();
                                async move { Ok::<_, std::convert::Infallible>(lambda_reply(request, &recorded).await) }
                            })).await.unwrap();
                        });
                    }
                    done = calls.join_next(), if !calls.is_empty() => { done.unwrap().unwrap(); }
                }
            }
        });
        let config: FileConfig = serde_json::from_value(json!({
            "origin": format!("https://localhost:{port}"), "region": REGION, "ca_file":ca_file,
            "credentials":{"access_key_id_env":"MQX_TEST_ACCESS","secret_access_key_env":"MQX_TEST_SECRET","session_token_env":"MQX_TEST_SESSION"},
            "bindings":[{"authorizer_name":"signed","function_arn":ARN}], "allow_http_publish":true,
        })).unwrap();
        let client = Client::load_with(config, dir.path(), |name| match name {
            "MQX_TEST_ACCESS" => Some(ACCESS.into()),
            "MQX_TEST_SECRET" => Some(SECRET.into()),
            "MQX_TEST_SESSION" => Some(SESSION.into()),
            _ => None,
        })
        .unwrap();
        let broker = Broker::new(BrokerConfig {
            iot: Some((REGION.into(), ACCOUNT.into())),
            allow_anonymous: true,
            ..BrokerConfig::default()
        });
        let token_key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let pem = String::from_utf8(token_key.public_key_to_pem().unwrap()).unwrap();
        let mut signer = Signer::new(MessageDigest::sha256(), &token_key).unwrap();
        let signed_token = STANDARD.encode(signer.sign_oneshot_to_vec(TOKEN.as_bytes()).unwrap());
        let response = broker.iot_request(request("CreateAuthorizer", &["authorizer", "signed"], json!({
            "authorizerFunctionArn":ARN, "tokenKeyName":"token", "tokenSigningPublicKeys":{"device":pem}, "enableCachingForHttp":true,
        }).to_string())).await.unwrap();
        assert_eq!(response.status, 200);
        let response = broker
            .iot_request(request(
                "SetDefaultAuthorizer",
                &["default-authorizer"],
                json!({"authorizerName":"signed"}).to_string(),
            ))
            .await
            .unwrap();
        assert_eq!(response.status, 200);
        Self {
            _dir: dir,
            broker,
            client,
            acceptor,
            client_tls,
            signed_token,
            events,
            lambda,
        }
    }

    async fn socket(
        &self,
        websocket: bool,
        alpn: Option<&[u8]>,
        advertised_authority: Option<&str>,
    ) -> TlsStream<TcpStream> {
        let incoming = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = incoming.local_addr().unwrap();
        let host = advertised_authority
            .map(str::to_owned)
            .unwrap_or_else(|| format!("localhost:{}", addr.port()));
        let acceptor = acceptor_with_alpn(self.acceptor.clone(), websocket);
        let client = self.client.clone();
        let broker = self.broker.clone();
        tokio::spawn(async move {
            let (stream, addr) = incoming.accept().await.unwrap();
            let ws = websocket.then(mqx_ws::WsOptions::default);
            let Ok((stream, identity, _)) =
                negotiate(stream, acceptor, ws.as_ref(), &host, client).await
            else {
                return;
            };
            let info = ConnectionInfo {
                peer_addr: Some(addr),
                cert_identity: identity.into_broker(&broker),
                ..ConnectionInfo::default()
            };
            broker.serve(stream, info).await.unwrap();
        });
        let mut config = self.client_tls.clone();
        config.alpn_protocols = alpn.map(|value| vec![value.to_vec()]).unwrap_or_default();
        tls_client(config, addr).await
    }

    fn auth_query(&self) -> String {
        format!(
            "token={}&x-amz-customauthorizer-signature={}",
            utf8_percent_encode(TOKEN, NON_ALPHANUMERIC),
            utf8_percent_encode(&self.signed_token, NON_ALPHANUMERIC)
        )
    }
}

async fn lambda_reply(
    req: HttpRequest<hyper::body::Incoming>,
    events: &Mutex<Vec<Value>>,
) -> HttpResponse<Full<Bytes>> {
    let (parts, body) = req.into_parts();
    let body = body.collect().await.unwrap().to_bytes();
    assert_eq!(parts.method, Method::POST);
    assert_eq!(parts.uri.path(), INVOKE_PATH);
    assert_eq!(parts.headers["x-amz-invocation-type"], "RequestResponse");
    assert_eq!(parts.headers["x-amz-security-token"], SESSION);
    let credential = Credential {
        access_key: ACCESS.into(),
        secret_key: SECRET.into(),
        session_token: Some(SESSION.into()),
    };
    sigv4::verify(
        &parts.method,
        &parts.uri,
        &parts.headers,
        &body,
        &credential,
        Utc::now(),
        REGION,
        "lambda",
    )
    .unwrap();
    let event: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(event["signatureVerified"], true);
    assert_eq!(event["token"], TOKEN);
    assert!(!event.to_string().contains(SECRET));
    assert!(!event.to_string().contains(SESSION));
    let denied = event["protocolData"]["mqtt"]["username"] == "rejected-user";
    events.lock().unwrap().push(event);
    let callback = if denied {
        json!({"isAuthenticated":false})
    } else {
        json!({
            "isAuthenticated":true, "principalId":"LocalPrincipal1", "disconnectAfterInSeconds":600, "refreshAfterInSeconds":300,
            "policyDocuments":[{"Version":"2012-10-17","Statement":[
                {"Effect":"Allow","Action":"iot:Connect","Resource":"arn:aws:iot:us-east-1:123456789012:client/allowed"},
                {"Effect":"Allow","Action":["iot:Publish","iot:Receive"],"Resource":"arn:aws:iot:us-east-1:123456789012:topic/fixture/*"},
                {"Effect":"Allow","Action":"iot:Subscribe","Resource":"arn:aws:iot:us-east-1:123456789012:topicfilter/fixture/#"},
                {"Effect":"Deny","Action":["iot:Publish","iot:Receive"],"Resource":"arn:aws:iot:us-east-1:123456789012:topic/fixture/denied"}
            ]}], "ignoredPrivateCallbackField":"not-returned-to-clients",
        })
    };
    HttpResponse::new(Full::new(Bytes::from(callback.to_string())))
}

async fn tls_client(config: ClientConfig, addr: SocketAddr) -> TlsStream<TcpStream> {
    TlsConnector::from(Arc::new(config))
        .connect(
            ServerName::try_from("localhost").unwrap(),
            TcpStream::connect(addr).await.unwrap(),
        )
        .await
        .unwrap()
}

fn connect_packet(
    username: Option<String>,
    password: Option<Bytes>,
    client_id: &str,
) -> mqtt::Packet {
    mqtt::Packet::Connect(mqtt::Connect {
        private_protocol_bit: false,
        clean_start: true,
        keep_alive: 0,
        properties: Vec::new(),
        client_id: client_id.into(),
        will: None,
        username,
        password,
    })
}

async fn write_packet(io: &mut TlsStream<TcpStream>, packet: mqtt::Packet) {
    let mut payload = BytesMut::new();
    mqtt::encode(&packet, &mut payload).unwrap();
    io.write_all(&payload).await.unwrap();
}

async fn read_packet(io: &mut TlsStream<TcpStream>) -> mqtt::Packet {
    let mut buffer = BytesMut::with_capacity(256);
    loop {
        if let Some(packet) = mqtt::decode(&mut buffer, mqtt::DecodeContext::for_client(0)).unwrap()
        {
            return packet;
        }
        assert_ne!(io.read_buf(&mut buffer).await.unwrap(), 0);
    }
}

async fn attempt(
    fixture: &Fixture,
    username: &str,
    id: &str,
    query: &str,
) -> (TlsStream<TcpStream>, mqtt::ReasonCode) {
    let mut stream = fixture.socket(false, Some(b"mqtt"), None).await;
    write_packet(
        &mut stream,
        connect_packet(
            Some(format!("{username}?{query}")),
            Some(Bytes::from_static(b"\0\xffa")),
            id,
        ),
    )
    .await;
    let mqtt::Packet::ConnAck(ack) = read_packet(&mut stream).await else {
        panic!("expected CONNACK")
    };
    (stream, ack.reason)
}

async fn publish(io: &mut TlsStream<TcpStream>, topic: &str, id: u16) -> mqtt::ReasonCode {
    write_packet(
        io,
        mqtt::Packet::Publish(mqtt::Publish {
            dup: false,
            qos: mqtt::QoS::AtLeastOnce,
            retain: false,
            topic: topic.into(),
            packet_id: mqtt::PacketId::new(id),
            properties: Vec::new(),
            payload: Bytes::from_static(b"test"),
        }),
    )
    .await;
    let mqtt::Packet::PubAck(ack) = read_packet(io).await else {
        panic!("expected PUBACK")
    };
    assert_eq!(ack.packet_id.get(), id);
    ack.reason
}

async fn closed(stream: &mut TlsStream<TcpStream>) {
    let result = timeout(Duration::from_secs(3), stream.read_u8())
        .await
        .expect("revocation must close the transport");
    assert!(result.is_err_and(|error| matches!(
        error.kind(),
        ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset
    )));
}

#[tokio::test]
async fn signed_lambda_envelope_drives_mqtt_authorization_revocation_and_expiry() {
    let fixture = Fixture::start().await;
    let query = fixture.auth_query();
    let mut no_alpn = fixture.socket(false, None, None).await;
    closed(&mut no_alpn).await;
    let tampered = format!(
        "token=replaced&x-amz-customauthorizer-signature={}",
        utf8_percent_encode(&fixture.signed_token, NON_ALPHANUMERIC)
    );
    assert_eq!(
        attempt(&fixture, "good", "allowed", &tampered).await.1,
        mqtt::ReasonCode::NOT_AUTHORIZED
    );
    assert!(fixture.events.lock().unwrap().is_empty());
    assert_eq!(
        attempt(&fixture, "rejected-user", "allowed", &query)
            .await
            .1,
        mqtt::ReasonCode::NOT_AUTHORIZED
    );
    assert_eq!(
        attempt(&fixture, "valid", "wrong-client", &query).await.1,
        mqtt::ReasonCode::NOT_AUTHORIZED
    );
    let (mut admitted, reason) = attempt(&fixture, "valid", "allowed", &query).await;
    assert_eq!(reason, mqtt::ReasonCode::SUCCESS);
    let allowed = publish(&mut admitted, "fixture/allowed", 1).await;
    assert!(
        allowed == mqtt::ReasonCode::SUCCESS
            || allowed == mqtt::ReasonCode::NO_MATCHING_SUBSCRIBERS
    );
    assert_eq!(
        publish(&mut admitted, "fixture/denied", 2).await,
        mqtt::ReasonCode::NOT_AUTHORIZED
    );
    {
        let events = fixture.events.lock().unwrap();
        let event = events.last().unwrap();
        assert_eq!(event["protocols"], json!(["tls", "mqtt"]));
        assert_eq!(event["protocolData"]["tls"]["serverName"], "localhost");
        assert_eq!(
            event["protocolData"]["mqtt"],
            json!({"username":"valid","password":"AP9h","clientId":"allowed"})
        );
        assert!(event["connectionMetadata"]["id"].as_str().unwrap().len() == 36);
    }
    assert_eq!(
        fixture
            .broker
            .iot_request(request(
                "ClearDefaultAuthorizer",
                &["default-authorizer"],
                Vec::new()
            ))
            .await
            .unwrap()
            .status,
        200
    );
    let change = |status: &str| {
        request(
            "UpdateAuthorizer",
            &["authorizer", "signed"],
            json!({"status":status}).to_string(),
        )
    };
    assert_eq!(
        fixture
            .broker
            .iot_request(change("INACTIVE"))
            .await
            .unwrap()
            .status,
        200
    );
    closed(&mut admitted).await;
    assert_eq!(
        fixture
            .broker
            .iot_request(change("ACTIVE"))
            .await
            .unwrap()
            .status,
        200
    );
    let explicitly_named = format!("{query}&x-amz-customauthorizer-name=signed");
    let (mut admitted, reason) = attempt(&fixture, "valid", "allowed", &explicitly_named).await;
    assert_eq!(reason, mqtt::ReasonCode::SUCCESS);
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(300)).await;
    closed(&mut admitted).await;
}

#[tokio::test]
async fn websocket_and_http_share_authorizer_but_not_unrelated_credentials() {
    let fixture = Fixture::start().await;
    let mut stream = fixture.socket(true, None, Some("localhost.:443")).await;
    let upgrade = format!(
        "GET /mqtt?{} HTTP/1.1\r\nHost: localhost.\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Protocol: mqtt\r\nSec-WebSocket-Version: 13\r\nCookie: secret-browser-cookie\r\n\r\n",
        fixture.auth_query()
    );
    stream.write_all(upgrade.as_bytes()).await.unwrap();
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        header.push(stream.read_u8().await.unwrap());
    }
    assert!(header.starts_with(b"HTTP/1.1 101"));
    let mut payload = BytesMut::new();
    mqtt::encode(&connect_packet(None, None, "allowed"), &mut payload).unwrap();
    let mask = [0x12, 0x34, 0x56, 0x78];
    stream
        .write_all(&[0x82, 0x80 | payload.len() as u8])
        .await
        .unwrap();
    stream.write_all(&mask).await.unwrap();
    for (i, byte) in payload.iter_mut().enumerate() {
        *byte ^= mask[i % 4];
    }
    stream.write_all(&payload).await.unwrap();
    assert_eq!(stream.read_u8().await.unwrap() & 0x0f, 2);
    let len = stream.read_u8().await.unwrap();
    let mut frame = vec![0; usize::from(len)];
    stream.read_exact(&mut frame).await.unwrap();
    let mqtt::Packet::ConnAck(ack) = mqtt::decode(
        &mut BytesMut::from(frame.as_slice()),
        mqtt::DecodeContext::for_client(0),
    )
    .unwrap()
    .unwrap() else {
        panic!("expected CONNACK")
    };
    assert_eq!(ack.reason, mqtt::ReasonCode::SUCCESS);
    {
        let events = fixture.events.lock().unwrap();
        assert_eq!(events[0]["protocols"], json!(["tls", "http", "mqtt"]));
        let headers = &events[0]["protocolData"]["http"]["headers"];
        assert!(headers.get("cookie").is_none() && headers.get("sec-websocket-key").is_none());
    }
    let connection = HttpConnection::new(Some("localhost")).unwrap();
    let query = fixture.auth_query();
    let headers = HeaderMap::new();
    for (topic, code) in [("allowed", 200), ("denied", 403), ("allowed", 200)] {
        let uri: Uri = format!("/topics/fixture/{topic}?{query}").parse().unwrap();
        let response = fixture
            .client
            .publish_http(
                &fixture.broker,
                request("Publish", &["topics", "fixture", topic], b"data"),
                http_input(&uri, &headers).unwrap(),
                &connection,
            )
            .await;
        assert_eq!(response.status, code);
    }
    // Same connection/context reuses one validated grant, but each publish
    // still checks its actual topic in the deterministic state machine.
    assert_eq!(fixture.events.lock().unwrap().len(), 2);
    let uri: Uri = format!("/topics/fixture/allowed?{query}&X-Amz-Credential=bad")
        .parse()
        .unwrap();
    assert!(http_input(&uri, &headers).is_err());
    for target in [
        "/topics/fixture/allowed?token=one&%74oken=two",
        "/topics/fixture/allowed?%78-amz-security-token=bad",
        "/topics/fixture/allowed?token=%0",
    ] {
        assert!(http_input(&Uri::from_static(target), &headers).is_err());
    }
    let test = request("TestInvokeAuthorizer", &["authorizer","signed","test"], json!({
        "token":TOKEN, "tokenSignature":fixture.signed_token, "mqttContext":{"username":"rejected-user"},
    }).to_string());
    let reply = fixture
        .client
        .test_invoke(&fixture.broker, &test, None)
        .await;
    assert_eq!(reply.status, 200);
    let reply: Value = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(reply["isAuthenticated"], false);
    assert!(reply.get("ignoredPrivateCallbackField").is_none());

    let update = request("UpdateAuthorizer", &["authorizer", "signed"], json!({
        "authorizerFunctionArn":"arn:aws:lambda:us-east-1:123456789012:function:NotOperatorBound",
    }).to_string());
    assert_eq!(
        fixture.broker.iot_request(update).await.unwrap().status,
        200
    );
    assert_eq!(
        fixture
            .client
            .test_invoke(&fixture.broker, &test, None)
            .await
            .status,
        403
    );
    assert_eq!(fixture.events.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn http_authorizer_accepts_a_url_encoded_signature_header() {
    let fixture = Fixture::start().await;
    let uri = Uri::from_static("/topics/fixture/allowed");
    let connection = HttpConnection::new(Some("localhost")).unwrap();
    let mut headers = HeaderMap::new();
    headers.insert("token", TOKEN.parse().unwrap());
    headers.insert(
        authorizers::SIGNATURE_FIELD,
        utf8_percent_encode(&fixture.signed_token, NON_ALPHANUMERIC)
            .to_string()
            .parse()
            .unwrap(),
    );
    let reply = fixture
        .client
        .publish_http(
            &fixture.broker,
            request("Publish", &["topics", "fixture", "allowed"], b"data"),
            http_input(&uri, &headers).unwrap(),
            &connection,
        )
        .await;
    assert_eq!(reply.status, 200);
    let events = fixture.events.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["token"], TOKEN);
    assert_eq!(events[0]["signatureVerified"], true);
}

#[tokio::test]
async fn explicitly_selected_mqtt_authorizer_rejects_an_upgrade_token_without_a_default() {
    let fixture = Fixture::start().await;
    let cleared = fixture
        .broker
        .iot_request(request(
            "ClearDefaultAuthorizer",
            &["default-authorizer"],
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(cleared.status, 200);
    let device = Device {
        client: fixture.client.clone(),
        id: [3; 16],
        sni: "localhost".into(),
        mqtt_alpn: true,
        http: Input::http(None, std::iter::once(("token", TOKEN.as_bytes()))),
    };
    let username = format!(
        "valid?{}&x-amz-customauthorizer-name=signed",
        fixture.auth_query()
    );
    assert!(
        device
            .authenticate(&fixture.broker, Some(&username), None, Some("allowed"))
            .await
            .is_none()
    );
    assert!(fixture.events.lock().unwrap().is_empty());
}
