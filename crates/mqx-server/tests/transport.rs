use std::{fs, io, net::SocketAddr, sync::Arc, time::Duration};

use mqx_auth::PasswordFile;
use mqx_broker::{Broker, BrokerConfig, ConnectionInfo, ListenerPolicy, SecurityHandle};
use mqx_server::{CertIdentity, Server, ServerConfig};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CertificateRevocationListParams,
    CertifiedIssuer, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyIdMethod,
    KeyPair, KeyUsagePurpose, RevokedCertParams, date_time_ymd,
};
use rustls::{ClientConfig, RootCertStore, crypto::aws_lc_rs, pki_types::ServerName};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::{mpsc, oneshot},
    time::timeout,
};
use tokio_rustls::TlsConnector;

const DEADLINE: Duration = Duration::from_secs(5);

fn local_config(listener: Value) -> ServerConfig {
    local_config_with_root(listener, json!({}))
}

fn local_config_with_root(mut listener: Value, mut root: Value) -> ServerConfig {
    listener["port"] = json!(1888);
    listener["host"] = json!("127.0.0.1");
    root["listeners"] = json!([listener]);
    let mut config = ServerConfig::parse(&root.to_string()).unwrap();
    config.listeners[0].port = 0; // Request a kernel-selected test port, not a config setting.
    config
}

#[cfg(unix)]
#[tokio::test]
async fn unix_listener_preserves_occupied_paths_and_a_replacement_on_shutdown() {
    use std::os::unix::{fs::symlink, net::UnixStream};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mqtt.sock");
    let config =
        ServerConfig::parse(&json!({"listeners":[{"port":0,"unix_socket_path":path}]}).to_string())
            .unwrap();

    fs::write(&path, b"not a socket").unwrap();
    assert!(Server::bind(&config).await.is_err());
    assert_eq!(fs::read(&path).unwrap(), b"not a socket");

    let backup = dir.path().join("backup");
    fs::rename(&path, &backup).unwrap();
    symlink(&backup, &path).unwrap();
    assert!(Server::bind(&config).await.is_err());
    assert_eq!(fs::read_link(&path).unwrap(), backup);
    fs::remove_file(&path).unwrap();

    let original = Server::bind(&config).await.unwrap();
    assert!(Server::bind(&config).await.is_err());
    UnixStream::connect(&path).unwrap();

    fs::rename(&path, dir.path().join("retired.sock")).unwrap();
    let replacement = Server::bind(&config).await.unwrap();
    drop(original);
    UnixStream::connect(&path).unwrap();
    drop(replacement);
    assert!(!path.exists());
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn rss_pressure_refuses_mqtt_but_leaves_diagnostics_reachable() {
    let mut config = local_config_with_root(
        json!({}),
        json!({"memory_high_watermark":1,"allow_anonymous":true}),
    );
    let mut http = config.listeners[0].clone();
    http.protocol = mqx_server::ListenerProtocol::HttpApi;
    config.listeners.push(http);
    let broker = Broker::new(BrokerConfig::default());
    let server = Server::bind(&config)
        .await
        .unwrap()
        .with_broker_observation(broker.clone());
    let api = mqx_server::HttpApi::new(&config, &server);
    let addrs: Vec<_> = server.local_addrs().map(Result::unwrap).collect();
    let (stop, stopped) = oneshot::channel();
    let serving = tokio::spawn(server.run_until(
        move |connection| {
            let broker = broker.clone();
            let api = api.clone();
            async move {
                assert_eq!(
                    connection.listener.protocol,
                    mqx_server::ListenerProtocol::HttpApi
                );
                api.serve(connection, &broker, &SecurityHandle::default(), &|| true)
                    .await
                    .unwrap();
            }
        },
        async {
            stopped.await.unwrap();
        },
        || {},
    ));
    let mut mqtt = TcpStream::connect(addrs[0]).await.unwrap();
    assert!(matches!(
        timeout(DEADLINE, mqtt.read_u8())
            .await
            .unwrap()
            .unwrap_err()
            .kind(),
        io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
    ));
    for (path, status) in [("ready", 503), ("live", 200)] {
        let mut http = TcpStream::connect(addrs[1]).await.unwrap();
        let request = format!(
            "GET /api/v1/mqx/{path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        );
        http.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        timeout(DEADLINE, http.read_to_string(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status} ")),
            "{response}"
        );
    }
    stop.send(()).unwrap();
    serving.await.unwrap().unwrap();
}

#[tokio::test]
async fn listener_limit_refuses_extra_tcp_connections_before_dispatch() {
    let config = local_config_with_root(
        json!({"max_connections":1}),
        json!({"set_tcp_nodelay":true}),
    );
    let server = Server::bind(&config).await.unwrap();
    let addr = server.local_addrs().next().unwrap().unwrap();
    let (stop, stopped) = oneshot::channel();
    let (accepted, mut events) = mpsc::unbounded_channel();
    let serving = tokio::spawn(server.run_until(
        move |connection| {
            let accepted = accepted.clone();
            async move {
                let mut stream = connection.stream;
                accepted
                    .send(stream.as_tcp_stream().unwrap().nodelay().unwrap())
                    .unwrap();
                assert_eq!(stream.read_u8().await.unwrap(), 7);
            }
        },
        async {
            stopped.await.unwrap();
        },
        || {},
    ));
    let mut first = TcpStream::connect(addr).await.unwrap();
    assert_eq!(timeout(DEADLINE, events.recv()).await.unwrap(), Some(true));
    let mut second = TcpStream::connect(addr).await.unwrap();
    match timeout(DEADLINE, second.read_u8()).await.unwrap() {
        Ok(_) => panic!("over-limit connection reached the handler"),
        Err(error) => assert!(matches!(
            error.kind(),
            io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
        )),
    }
    assert!(events.try_recv().is_err());
    first.write_u8(7).await.unwrap();
    assert_eq!(
        timeout(DEADLINE, first.read_u8())
            .await
            .unwrap()
            .unwrap_err()
            .kind(),
        io::ErrorKind::UnexpectedEof
    );
    stop.send(()).unwrap();
    serving.await.unwrap().unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn accepted_tcp_connections_use_kernel_keepalive_without_mqtt_traffic() {
    use socket2::SockRef;

    let server = Server::bind(&local_config(json!({}))).await.unwrap();
    let address = server.local_addrs().next().unwrap().unwrap();
    let (stop, stop_rx) = oneshot::channel();
    let (sent, mut recv) = mpsc::channel(1);
    let serving = tokio::spawn(server.run_until(
        move |connection| {
            let sent = sent.clone();
            async move {
                let socket = SockRef::from(connection.stream.as_tcp_stream().unwrap());
                assert!(socket.keepalive().unwrap());
                assert_eq!(
                    socket.tcp_keepalive_time().unwrap(),
                    Duration::from_secs(300)
                );
                assert_eq!(
                    socket.tcp_keepalive_interval().unwrap(),
                    Duration::from_secs(30)
                );
                assert_eq!(socket.tcp_keepalive_retries().unwrap(), 3);
                sent.send(()).await.unwrap();
            }
        },
        async {
            stop_rx.await.unwrap();
        },
        || {},
    ));
    let _client = TcpStream::connect(address).await.unwrap();
    assert_eq!(timeout(DEADLINE, recv.recv()).await.unwrap(), Some(()));
    stop.send(()).unwrap();
    serving.await.unwrap().unwrap();
}

#[tokio::test]
async fn local_only_http_cannot_substitute_for_an_unavailable_mqtt_listener() {
    use mqx_server::{ListenerConfig, ListenerProtocol, ServerError};

    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = occupied.local_addr().unwrap();
    let mut config = ServerConfig::default();
    config.listeners[0].port = addr.port();
    config.listeners[0].host = Some(addr.ip().to_string());
    config.listeners.push(ListenerConfig {
        protocol: ListenerProtocol::HttpApi,
        port: 0,
        host: Some(addr.ip().to_string()),
        ..ListenerConfig::default()
    });
    assert!(matches!(
        Server::bind(&config).await,
        Err(ServerError::Bind { .. })
    ));
}

#[tokio::test]
async fn unavailable_http_listener_does_not_stop_mqtt_listeners() {
    use mqx_server::{ListenerConfig, ListenerProtocol, ServerError};

    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = occupied.local_addr().unwrap();
    let http = |port| ListenerConfig {
        protocol: ListenerProtocol::HttpApi,
        port,
        host: Some(addr.ip().to_string()),
        ..ListenerConfig::default()
    };
    let mut config = ServerConfig {
        local_only: false,
        ..ServerConfig::default()
    };
    config.listeners[0].port = 0;
    config.listeners[0].host = Some(addr.ip().to_string());
    config.listeners.push(http(addr.port()));
    let server = Server::bind(&config).await.unwrap();
    assert_eq!(server.local_addrs().count(), 1);

    // listeners.c: listeners__start exits when no MQTT socket opened, even
    // though the HTTP API listener itself started.
    config.listeners.remove(0);
    config.listeners[0].port = 0;
    let error = Server::bind(&config).await.err().unwrap();
    assert!(matches!(error, ServerError::Arguments(_)), "{error}");
    assert!(
        error
            .to_string()
            .contains("Unable to start any listening sockets"),
        "{error}"
    );
}

const CONNECT: &[u8] = b"\x10\x0f\x00\x04MQTT\x04\x02\x00\x3c\x00\x03dev";
const ACCEPT: [u8; 4] = [0x20, 2, 0, 0];
const V1: &[u8] = b"PROXY TCP4 192.0.2.7 127.0.0.1 47568 1888\r\n";
const V2_LOCAL: &[u8] = b"\r\n\r\n\0\r\nQUIT\n\x20\0\0\0";
const V2_PREFIX: &[u8] = b"\r\n\r\n\0\r\nQUIT\n\x21\x11";
const UPGRADE: &[u8] = b"GET /mqtt HTTP/1.1\r\nHost: localhost\r\n\
    Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
    Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Protocol: mqtt\r\n\
    Origin: https://device.example\r\n\r\n";

fn v2(tlv: &[u8], leftover: &[u8]) -> Vec<u8> {
    let mut input = V2_PREFIX.to_vec();
    input.extend_from_slice(&(12 + tlv.len() as u16).to_be_bytes());
    input.extend_from_slice(&[192, 0, 2, 7, 127, 0, 0, 1, 0xb9, 0xd0, 0x07, 0x60]);
    input.extend_from_slice(tlv);
    input.extend_from_slice(leftover);
    input
}

struct RunningBroker {
    addr: SocketAddr,
    observed: mpsc::UnboundedReceiver<(Option<SocketAddr>, CertIdentity)>,
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<Result<(), mqx_server::ServerError>>,
}

impl RunningBroker {
    async fn start(config: &ServerConfig) -> Self {
        let server = Server::bind(config).await.unwrap();
        let addr = server.local_addrs().next().unwrap().unwrap();
        // The handler sends observations but always drives the actual MQTT broker.
        let broker = Broker::new(BrokerConfig::default());
        let password = config
            .security_for(&config.listeners[0])
            .password_file
            .as_deref()
            .map(|path| PasswordFile::load(path).unwrap());
        let listener = Arc::new(ListenerPolicy {
            allow_anonymous: Some(config.allow_anonymous_for(&config.listeners[0])),
            security: SecurityHandle::new(password, None),
            ..ListenerPolicy::default()
        });
        let shutdown = broker.clone();
        let (accepted, observed) = mpsc::unbounded_channel();
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(server.run_until(
            move |connection| {
                let broker = broker.clone();
                let listener = listener.clone();
                let accepted = accepted.clone();
                async move {
                    accepted
                        .send((connection.peer_addr, connection.cert_identity.clone()))
                        .unwrap();
                    broker
                        .serve_accepted(
                            connection.stream,
                            ConnectionInfo {
                                peer_addr: connection.peer_addr,
                                listener,
                                cert_identity: connection.cert_identity.into_broker(&broker),
                            },
                            connection.accepted_at,
                        )
                        .await
                        .unwrap();
                }
            },
            async {
                stopped.await.unwrap();
            },
            move || shutdown.shutdown(),
        ));
        Self {
            addr,
            observed,
            stop,
            task,
        }
    }

    async fn stop(self) {
        self.stop.send(()).unwrap();
        self.task.await.unwrap().unwrap();
    }

    async fn observed(&mut self) -> (Option<SocketAddr>, CertIdentity) {
        timeout(DEADLINE, self.observed.recv())
            .await
            .unwrap()
            .unwrap()
    }
}

async fn read_ack(io: &mut (impl AsyncReadExt + Unpin)) -> [u8; 4] {
    let mut ack = [0; 4];
    timeout(DEADLINE, io.read_exact(&mut ack))
        .await
        .unwrap()
        .unwrap();
    ack
}

async fn read_upgrade(io: &mut (impl AsyncReadExt + Unpin)) {
    let mut reply = Vec::new();
    timeout(DEADLINE, async {
        while !reply.ends_with(b"\r\n\r\n") {
            reply.push(io.read_u8().await.unwrap());
        }
    })
    .await
    .unwrap();
    assert!(
        reply.starts_with(b"HTTP/1.1 101 Switching Protocols\r\n"),
        "{reply:?}"
    );
    assert!(
        String::from_utf8(reply)
            .unwrap()
            .contains("Sec-WebSocket-Protocol: mqtt\r\n")
    );
}

async fn websocket_connect(io: &mut (impl AsyncReadExt + AsyncWriteExt + Unpin)) {
    // RFC6455 masked binary client frame carrying exactly one MQTT CONNECT.
    let mask = [1, 2, 3, 4];
    let mut frame = vec![0x82, 0x80 | CONNECT.len() as u8];
    frame.extend_from_slice(&mask);
    frame.extend(
        CONNECT
            .iter()
            .enumerate()
            .map(|(i, byte)| byte ^ mask[i % 4]),
    );
    io.write_all(&frame).await.unwrap();
    io.flush().await.unwrap();
    let mut actual = [0; 6];
    timeout(DEADLINE, io.read_exact(&mut actual))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&actual[..2], &[0x82, 4]);
    assert_eq!(actual[2..], ACCEPT);
}

#[tokio::test]
async fn tcp_proxy_overread_is_forwarded_to_mqtt_and_reports_the_source() {
    // Mosquitto test/broker/21-proxy-v1-success.py and 21-proxy-v2-ipv4.py.
    for (version, input) in [(1, [V1, CONNECT].concat()), (2, v2(&[], CONNECT))] {
        let config =
            local_config(json!({"listener_allow_anonymous":true,"enable_proxy_protocol":version}));
        let mut broker = RunningBroker::start(&config).await;
        let mut stream = TcpStream::connect(broker.addr).await.unwrap();
        // The header reader can read the MQTT packet in the same syscall.
        stream.write_all(&input).await.unwrap();
        assert_eq!(read_ack(&mut stream).await, ACCEPT);
        assert_eq!(
            broker.observed().await,
            (Some("192.0.2.7:47568".parse().unwrap()), CertIdentity::None)
        );
        broker.stop().await;
    }
}

#[tokio::test]
async fn proxy_v2_local_and_unverified_certificate_never_reach_mqtt() {
    let config = local_config(json!({
        "listener_allow_anonymous":true,"enable_proxy_protocol":2,"proxy_protocol_v2_require_tls":true,"require_certificate":true,
    }));
    let mut broker = RunningBroker::start(&config).await;
    for input in [
        [V2_LOCAL, CONNECT].concat(),
        v2(&[], CONNECT),
        v2(b"\x20\x00\x05\x05\x00\x00\x00\x01", CONNECT),
    ] {
        let mut stream = TcpStream::connect(broker.addr).await.unwrap();
        stream.write_all(&input).await.unwrap();
        let error = timeout(DEADLINE, stream.read_u8())
            .await
            .unwrap()
            .unwrap_err();
        assert!(matches!(
            error.kind(),
            io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
        ));
    }
    assert!(broker.observed.try_recv().is_err());
    broker.stop().await;
}

#[tokio::test]
async fn proxy_v2_verified_common_name_is_used_instead_of_mqtt_credentials() {
    // Mosquitto test/broker/21-proxy-v2-ssl-common-name-{success,failure}.py.
    let config = local_config(json!({
        "enable_proxy_protocol":2,"proxy_protocol_v2_require_tls":true,"require_certificate":true,
        "use_identity_as_username":true,"listener_allow_anonymous":true,
    }));
    let mut broker = RunningBroker::start(&config).await;
    let mut stream = TcpStream::connect(broker.addr).await.unwrap();
    // SSL flag 0x01 | certificate from session flag 0x04; verify result 0.
    let ssl_with_cn = b"\x20\x00\x0e\x05\x00\x00\x00\x00\x22\x00\x06device";
    stream.write_all(&v2(ssl_with_cn, CONNECT)).await.unwrap();
    assert_eq!(read_ack(&mut stream).await, ACCEPT);
    assert_eq!(
        broker.observed().await.1,
        CertIdentity::ForwardedUsername("device".into())
    );
    let mut stream = TcpStream::connect(broker.addr).await.unwrap();
    let ssl_without_cn = b"\x20\x00\x05\x05\x00\x00\x00\x00";
    stream
        .write_all(&v2(ssl_without_cn, CONNECT))
        .await
        .unwrap();
    assert_eq!(read_ack(&mut stream).await, [0x20, 2, 0, 4]);
    assert_eq!(broker.observed().await.1, CertIdentity::MissingOrInvalid);
    broker.stop().await;
}

#[tokio::test]
async fn forwarded_common_name_cannot_bypass_password_file_but_local_mtls_can() {
    let pki = TestPki::with_common_name("test");
    let path = pki.dir.path().join("passwords");
    // Mosquitto test/broker/09-pwfile-parse-invalid.py: user and password "test".
    fs::write(&path, "test:$6$njERlZMi/7DzNB9E$iiavfuXvUm8iyDZArTy7smTxh07GXXOrOsqxfW6gkOYVXHGk+W+i/8d3xDxrMwEPygEBhoA8A/gjQC0N2M4Lkw==\n").unwrap();
    let basic_auth = json!({"allow_anonymous":false,"password_file":path});
    let correct_password =
        b"\x10\x1b\x00\x04MQTT\x04\xc2\x00\x3c\x00\x03dev\x00\x04test\x00\x04test";
    let plain = RunningBroker::start(&local_config_with_root(json!({}), basic_auth.clone())).await;
    let mut stream = TcpStream::connect(plain.addr).await.unwrap();
    stream.write_all(correct_password).await.unwrap();
    assert_eq!(read_ack(&mut stream).await, ACCEPT);
    plain.stop().await;

    let auth = json!({"require_certificate":true,"use_identity_as_username":true});
    let mut proxy_options = auth.clone();
    proxy_options["enable_proxy_protocol"] = json!(2);
    let proxy = local_config_with_root(proxy_options, basic_auth.clone());
    let mut broker = RunningBroker::start(&proxy).await;
    let cn = b"\x20\x00\x0c\x05\x00\x00\x00\x00\x22\x00\x04test";
    for connect in [CONNECT, correct_password.as_slice()] {
        let mut stream = TcpStream::connect(broker.addr).await.unwrap();
        stream.write_all(&v2(cn, connect)).await.unwrap();
        // Even correctly supplied MQTT credentials are discarded with a forwarded CN.
        assert_eq!(read_ack(&mut stream).await, [0x20, 2, 0, 5]);
        assert_eq!(
            broker.observed().await.1,
            CertIdentity::ForwardedUsername("test".into())
        );
    }
    broker.stop().await;

    let mut broker =
        RunningBroker::start(&local_config_with_root(pki.listener_tls(auth), basic_auth)).await;
    let tcp = TcpStream::connect(broker.addr).await.unwrap();
    let tls = TlsConnector::from(Arc::new(pki.client_config(true)));
    let mut stream = timeout(
        DEADLINE,
        tls.connect(ServerName::try_from("localhost").unwrap(), tcp),
    )
    .await
    .unwrap()
    .unwrap();
    stream.write_all(CONNECT).await.unwrap();
    stream.flush().await.unwrap();
    assert_eq!(read_ack(&mut stream).await, ACCEPT);
    assert_eq!(
        broker.observed().await.1,
        CertIdentity::Username("test".into())
    );
    broker.stop().await;
}

#[tokio::test]
async fn tls_websocket_dispatches_mqtt_with_and_without_a_proxy_v1_prefix() {
    let pki = TestPki::new();
    let expired = pki.dated_client(1990, 2000, ExtendedKeyUsagePurpose::ClientAuth);
    for (proxy, mtls) in [(false, false), (true, false), (true, true)] {
        let mut listener = json!({
            "listener_allow_anonymous":true,"protocol":"websockets","websockets_origin":["https://device.example"],
            "require_certificate":mtls,"disable_client_cert_date_checks":mtls,
        });
        if proxy {
            listener["enable_proxy_protocol"] = json!(1);
        }
        let config = pki.server_config(listener);
        let mut broker = RunningBroker::start(&config).await;
        let mut tcp = TcpStream::connect(broker.addr).await.unwrap();
        let source = if !proxy {
            tcp.local_addr().unwrap()
        } else {
            tcp.write_all(V1).await.unwrap();
            "192.0.2.7:47568".parse().unwrap()
        };
        let client = pki.client_config_with(mtls.then_some((&expired.0, &expired.1)));
        let tls = TlsConnector::from(Arc::new(client));
        let mut stream = timeout(
            DEADLINE,
            tls.connect(ServerName::try_from("localhost").unwrap(), tcp),
        )
        .await
        .unwrap()
        .unwrap();
        stream.write_all(UPGRADE).await.unwrap();
        stream.flush().await.unwrap();
        read_upgrade(&mut stream).await;
        websocket_connect(&mut stream).await;
        // A presented certificate without identity mapping is still visible to
        // v4 plugins (mosquitto_client_certificate).
        let identity = if mtls {
            CertIdentity::Presented
        } else {
            CertIdentity::None
        };
        assert_eq!(broker.observed().await, (Some(source), identity));
        broker.stop().await;
    }
}

#[tokio::test]
async fn proxy_v2_can_pass_a_pipelined_http_upgrade_to_websocket() {
    // Mosquitto test/broker/21-proxy-v2-websockets.py.
    let config = local_config_with_root(
        json!({"listener_allow_anonymous":true,"enable_proxy_protocol":2,"protocol":"websockets"}),
        json!({"packet_buffer_size":512}),
    );
    let mut broker = RunningBroker::start(&config).await;
    let mut stream = TcpStream::connect(broker.addr).await.unwrap();
    stream.write_all(&v2(&[], UPGRADE)).await.unwrap();
    read_upgrade(&mut stream).await;
    websocket_connect(&mut stream).await;
    assert_eq!(
        broker.observed().await.0,
        Some("192.0.2.7:47568".parse().unwrap())
    );
    broker.stop().await;
}

#[tokio::test]
async fn websocket_listener_applies_origin_and_http_buffer_limits_before_mqtt() {
    for (origins, root) in [
        (json!(["https://other.example"]), json!({})),
        (json!([]), json!({"websockets_headers_size":32})),
    ] {
        let config = local_config_with_root(
            json!({"listener_allow_anonymous":true,"protocol":"websockets","websockets_origin":origins}),
            root,
        );
        let mut broker = RunningBroker::start(&config).await;
        let mut stream = TcpStream::connect(broker.addr).await.unwrap();
        stream.write_all(UPGRADE).await.unwrap();
        // Built-in Mosquitto waits for EOF when the HTTP buffer fills.
        stream.shutdown().await.unwrap();
        let error = timeout(DEADLINE, stream.read_u8())
            .await
            .unwrap()
            .unwrap_err();
        assert!(matches!(
            error.kind(),
            io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
        ));
        assert!(broker.observed.try_recv().is_err());
        broker.stop().await;
    }
}

struct TestPki {
    dir: tempfile::TempDir,
    ca: CertifiedIssuer<'static, KeyPair>,
    client: Certificate,
    client_key: KeyPair,
}

impl TestPki {
    fn new() -> Self {
        Self::with_common_name(" Néw+device ")
    }

    fn with_common_name(common_name: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca = CertifiedIssuer::self_signed(ca_params, KeyPair::generate().unwrap()).unwrap();
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec!["localhost".into()]).unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let certificate = params.signed_by(&key, &ca).unwrap();
        fs::write(dir.path().join("ca.pem"), ca.pem()).unwrap();
        fs::write(dir.path().join("server.pem"), certificate.pem()).unwrap();
        fs::write(dir.path().join("server.key"), key.serialize_pem()).unwrap();

        let mut params = CertificateParams::default();
        params.serial_number = Some(25.into());
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CountryName, "GB");
        params
            .distinguished_name
            .push(DnType::OrganizationName, "Mosquitto, Test");
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let client_key = KeyPair::generate().unwrap();
        let client = params.signed_by(&client_key, &ca).unwrap();
        Self {
            dir,
            ca,
            client,
            client_key,
        }
    }

    fn server_config(&self, options: Value) -> ServerConfig {
        local_config(self.listener_tls(options))
    }

    fn listener_tls(&self, mut options: Value) -> Value {
        let dir = self.dir.path();
        let options_map = options.as_object_mut().unwrap();
        for (key, file) in [
            ("certfile", "server.pem"),
            ("keyfile", "server.key"),
            ("cafile", "ca.pem"),
        ] {
            options_map
                .entry(key)
                .or_insert_with(|| json!(dir.join(file)));
        }
        options
    }

    #[cfg(unix)]
    fn unix_config(&self, socket: &std::path::Path, options: Value) -> Value {
        let mut listener = self.listener_tls(options);
        listener["port"] = json!(0);
        listener["unix_socket_path"] = json!(socket);
        json!({"standalone":true,"user":"root","allow_anonymous":true,"listeners":[listener]})
    }

    fn dated_client(
        &self,
        not_before_year: i32,
        not_after_year: i32,
        usage: ExtendedKeyUsagePurpose,
    ) -> (Certificate, KeyPair) {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "dated client");
        params.not_before = date_time_ymd(not_before_year, 1, 1);
        params.not_after = date_time_ymd(not_after_year, 1, 1);
        params.serial_number = Some(25.into());
        params.extended_key_usages = vec![usage];
        let cert = params.signed_by(&key, &self.ca).unwrap();
        (cert, key)
    }

    fn client_config(&self, client_cert: bool) -> ClientConfig {
        self.client_config_with(client_cert.then_some((&self.client, &self.client_key)))
    }

    fn client_config_with(&self, client: Option<(&Certificate, &KeyPair)>) -> ClientConfig {
        let mut roots = RootCertStore::empty();
        roots.add(self.ca.der().clone()).unwrap();
        let builder = ClientConfig::builder_with_provider(aws_lc_rs::default_provider().into())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots);
        if let Some((cert, key)) = client {
            builder
                .with_client_auth_cert(
                    vec![cert.der().clone()],
                    key.serialize_der().try_into().unwrap(),
                )
                .unwrap()
        } else {
            builder.with_no_client_auth()
        }
    }
}

async fn dial(addr: SocketAddr, config: ClientConfig) -> io::Result<u8> {
    let stream = TcpStream::connect(addr).await?;
    let connector = TlsConnector::from(Arc::new(config));
    let mut stream = connector
        .connect(ServerName::try_from("localhost").unwrap(), stream)
        .await?;
    // A TLS 1.3 client can locally finish before it receives a fatal server alert.
    stream.read_u8().await
}

async fn serve_tls(
    config: &ServerConfig,
) -> (
    SocketAddr,
    mpsc::UnboundedReceiver<CertIdentity>,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let server = Server::bind(config).await.unwrap();
    let addr = server.local_addrs().next().unwrap().unwrap();
    let (stop, stopped) = oneshot::channel();
    let (events, identities) = mpsc::unbounded_channel();
    let serving = tokio::spawn(async move {
        server
            .run_until(
                move |mut connection| {
                    let events = events.clone();
                    async move {
                        events.send(connection.cert_identity).unwrap();
                        connection.stream.write_u8(42).await.unwrap();
                        connection.stream.shutdown().await.unwrap();
                    }
                },
                async {
                    stopped.await.unwrap();
                },
                || {},
            )
            .await
            .unwrap();
    });
    (addr, identities, stop, serving)
}

#[tokio::test]
async fn authenticated_tls_dispatches_common_name_or_openssl_rfc2253_subject() {
    let pki = TestPki::new();
    for (use_identity_as_username, expected) in [
        (true, " Néw+device "),
        (false, r"CN=\ N\C3\A9w\+device\ ,O=Mosquitto\, Test,C=GB"),
    ] {
        let config = pki.server_config(json!({
            "require_certificate":true,"use_identity_as_username":use_identity_as_username,"use_subject_as_username":true,
        }));
        let (addr, mut identities, stop, serving) = serve_tls(&config).await;
        assert!(
            timeout(DEADLINE, dial(addr, pki.client_config(false)))
                .await
                .unwrap()
                .is_err()
        );
        assert!(identities.try_recv().is_err());
        assert_eq!(
            timeout(DEADLINE, dial(addr, pki.client_config(true)))
                .await
                .unwrap()
                .unwrap(),
            42
        );
        assert_eq!(
            identities.try_recv().unwrap(),
            CertIdentity::Username(expected.into())
        );
        stop.send(()).unwrap();
        serving.await.unwrap();
    }
}

#[tokio::test]
async fn tls_without_client_auth_does_not_request_a_certificate() {
    let pki = TestPki::new();
    let config = pki.server_config(json!({
        "require_certificate":false,"use_identity_as_username":true,"disable_client_cert_date_checks":true,
    }));
    let (addr, mut identities, stop, serving) = serve_tls(&config).await;
    assert_eq!(
        timeout(DEADLINE, dial(addr, pki.client_config(true)))
            .await
            .unwrap()
            .unwrap(),
        42
    );
    assert_eq!(
        identities.try_recv().unwrap(),
        CertIdentity::MissingOrInvalid
    );
    stop.send(()).unwrap();
    serving.await.unwrap();
}

#[tokio::test]
async fn capath_requires_the_issuing_certificate_under_its_openssl_subject_hash() {
    let pki = TestPki::new();
    let directory = pki.dir.path();
    let mut config = pki.server_config(json!({"require_certificate":true}));
    config.listeners[0].tls.cafile = None;
    config.listeners[0].tls.capath = Some(directory.into());
    // `openssl x509 -subject_hash` for rcgen's default issuer DN is 3b291c1d.
    let indexed = directory.join("3b291c1d.0");
    fs::write(directory.join("deadbeef.0"), pki.ca.pem()).unwrap();
    assert!(Server::bind(&config).await.is_err());
    fs::write(indexed, pki.ca.pem()).unwrap();
    let (addr, _identities, stop, serving) = serve_tls(&config).await;
    assert_eq!(
        timeout(DEADLINE, dial(addr, pki.client_config(true)))
            .await
            .unwrap()
            .unwrap(),
        42
    );
    stop.send(()).unwrap();
    serving.await.unwrap();
}

#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn capath_symlink_target_replacement_updates_client_trust() {
    use rustls::{pki_types::UnixTime, time_provider::TimeProvider};
    use std::os::unix::fs::symlink;

    #[derive(Debug)]
    struct TestClock;
    impl TimeProvider for TestClock {
        fn current_time(&self) -> Option<UnixTime> {
            Some(UnixTime::since_unix_epoch(Duration::from_secs(
                1_800_000_000,
            )))
        }
    }

    let original = TestPki::new();
    let rotated = TestPki::new();
    let ca_file = original.dir.path().join("ca.pem");
    let capath = original.dir.path().join("hashed");
    fs::create_dir(&capath).unwrap();
    symlink(&ca_file, capath.join("3b291c1d.0")).unwrap();
    let mut config = original
        .server_config(json!({"require_certificate":true,"disable_client_cert_date_checks":true}));
    config.listeners[0].tls.cafile = None;
    config.listeners[0].tls.capath = Some(capath);
    let client = |pki: &TestPki| {
        let mut roots = RootCertStore::empty();
        roots.add(original.ca.der().clone()).unwrap();
        ClientConfig::builder_with_details(
            aws_lc_rs::default_provider().into(),
            Arc::new(TestClock),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![pki.client.der().clone()],
            pki.client_key.serialize_der().try_into().unwrap(),
        )
        .unwrap()
    };
    let (addr, _identities, stop, serving) = serve_tls(&config).await;
    assert_eq!(dial(addr, client(&original)).await.unwrap(), 42);
    assert!(dial(addr, client(&rotated)).await.is_err());

    let new_ca = original.dir.path().join("new.pem");
    fs::write(&new_ca, rotated.ca.pem()).unwrap();
    fs::rename(new_ca, ca_file).unwrap();
    tokio::time::advance(Duration::from_secs(11)).await;
    tokio::task::yield_now().await;
    assert_eq!(dial(addr, client(&rotated)).await.unwrap(), 42);
    assert!(dial(addr, client(&original)).await.is_err());
    stop.send(()).unwrap();
    serving.await.unwrap();
}

#[tokio::test]
async fn certificate_revocation_file_refuses_a_revoked_client() {
    let pki = TestPki::new();
    let params = CertificateRevocationListParams {
        this_update: date_time_ymd(2020, 1, 1),
        next_update: date_time_ymd(2099, 1, 1),
        crl_number: 1.into(),
        issuing_distribution_point: None,
        revoked_certs: vec![RevokedCertParams {
            serial_number: 25.into(),
            revocation_time: date_time_ymd(2020, 1, 1),
            reason_code: None,
            invalidity_date: None,
        }],
        key_identifier_method: KeyIdMethod::Sha256,
    };
    let path = pki.dir.path().join("revoked.pem");
    fs::write(&path, params.signed_by(&pki.ca).unwrap().pem().unwrap()).unwrap();
    let config = pki.server_config(json!({"require_certificate":true,"crlfile":path}));
    let (addr, mut identities, stop, serving) = serve_tls(&config).await;
    assert!(
        timeout(DEADLINE, dial(addr, pki.client_config(true)))
            .await
            .unwrap()
            .is_err()
    );
    assert!(identities.try_recv().is_err());
    stop.send(()).unwrap();
    serving.await.unwrap();
}

#[test]
fn client_certificate_date_policy_requires_an_explicit_listener() {
    assert!(ServerConfig::parse(r#"{"disable_client_cert_date_checks":true}"#).is_err());
    let config = ServerConfig::parse(
        r#"{"listeners":[
        {"port":1883,"host":"127.0.0.1","disable_client_cert_date_checks":true},
        {"port":8883,"host":"127.0.0.1"}
    ]}"#,
    )
    .unwrap();
    assert!(config.listeners[0].tls.disable_client_cert_date_checks);
    assert!(!config.listeners[1].tls.disable_client_cert_date_checks);
}

#[tokio::test]
async fn client_certificate_date_opt_in_accepts_only_date_errors() {
    use ExtendedKeyUsagePurpose::{ClientAuth, ServerAuth};

    // Mosquitto test/broker/08-ssl-connect-cert-auth-expired-allowed.py.
    let pki = TestPki::new();
    let expired = pki.dated_client(1990, 2000, ClientAuth);
    let future = pki.dated_client(2099, 2199, ClientAuth);
    let wrong_usage = pki.dated_client(1990, 2000, ServerAuth);
    // The issuing DN is identical to the trusted CA's but the signing key is not.
    let foreign_issuer = TestPki::new();
    let untrusted = foreign_issuer.dated_client(1990, 2000, ClientAuth);
    for allow_dates in [false, true] {
        let config = pki.server_config(json!({
            "require_certificate":true,"use_identity_as_username":true,"disable_client_cert_date_checks":allow_dates,
        }));
        let (addr, mut identities, stop, serving) = serve_tls(&config).await;
        for (label, client, expected) in [
            (
                "valid",
                Some((&pki.client, &pki.client_key)),
                Some(" Néw+device "),
            ),
            (
                "expired",
                Some((&expired.0, &expired.1)),
                allow_dates.then_some("dated client"),
            ),
            (
                "future",
                Some((&future.0, &future.1)),
                allow_dates.then_some("dated client"),
            ),
            ("wrong EKU", Some((&wrong_usage.0, &wrong_usage.1)), None),
            ("untrusted issuer", Some((&untrusted.0, &untrusted.1)), None),
            ("no certificate", None, None),
        ] {
            let result = timeout(DEADLINE, dial(addr, pki.client_config_with(client)))
                .await
                .unwrap();
            if let Some(username) = expected {
                assert_eq!(result.unwrap_or_else(|e| panic!("{label}: {e}")), 42);
                assert_eq!(
                    identities.try_recv().unwrap(),
                    CertIdentity::Username(username.into())
                );
            } else {
                assert!(result.is_err(), "{label}: TLS reached application data");
                assert!(identities.try_recv().is_err());
            }
        }
        stop.send(()).unwrap();
        serving.await.unwrap();
    }
}

#[tokio::test]
async fn client_certificate_date_opt_in_still_checks_crl_dates_and_revocation() {
    let pki = TestPki::new();
    let (expired, key) = pki.dated_client(1990, 2000, ExtendedKeyUsagePurpose::ClientAuth);
    let path = pki.dir.path().join("client.crl");
    let config = pki.server_config(
        json!({"require_certificate":true,"disable_client_cert_date_checks":true,"crlfile":path}),
    );

    for (label, from, until, revoked, accepted) in [
        ("current", 2020, 2099, false, true),
        ("expired", 1990, 2000, false, false),
        ("future", 2099, 2199, false, false),
        ("revoked", 2020, 2099, true, false),
    ] {
        let params = CertificateRevocationListParams {
            this_update: date_time_ymd(from, 1, 1),
            next_update: date_time_ymd(until, 1, 1),
            crl_number: 1.into(),
            issuing_distribution_point: None,
            revoked_certs: if revoked {
                vec![RevokedCertParams {
                    serial_number: 25.into(),
                    revocation_time: date_time_ymd(2020, 1, 1),
                    reason_code: None,
                    invalidity_date: None,
                }]
            } else {
                Vec::new()
            },
            key_identifier_method: KeyIdMethod::Sha256,
        };
        fs::write(&path, params.signed_by(&pki.ca).unwrap().pem().unwrap()).unwrap();
        let (addr, mut identities, stop, serving) = serve_tls(&config).await;
        let client = pki.client_config_with(Some((&expired, &key)));
        let result = timeout(DEADLINE, dial(addr, client)).await.unwrap();
        if accepted {
            assert_eq!(result.unwrap(), 42);
            assert_eq!(identities.try_recv().unwrap(), CertIdentity::Presented);
        } else {
            assert!(result.is_err(), "{label} CRL did not stop the handshake");
            assert!(identities.try_recv().is_err());
        }
        stop.send(()).unwrap();
        serving.await.unwrap();
    }
}

#[cfg(unix)]
#[tokio::test]
async fn client_certificate_date_opt_in_keeps_working_after_failed_ca_reload() {
    use std::process::Stdio;

    use nix::{
        sys::signal::{Signal, kill},
        unistd::Pid,
    };
    use tokio::{
        io::{AsyncBufReadExt, BufReader},
        net::UnixStream,
        process::Command,
    };

    let pki = TestPki::new();
    let dir = pki.dir.path();
    let socket = dir.join("mqtt.sock");
    let conf = dir.join("broker.json");
    let mut config = pki.unix_config(
        &socket,
        json!({"require_certificate":true,"disable_client_cert_date_checks":true}),
    );
    config["log_dest"] = json!(["stdout"]);
    fs::write(&conf, config.to_string()).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_mqextended"))
        .arg("-c")
        .arg(conf)
        .env_remove("NOTIFY_SOCKET")
        .env("TOKIO_WORKER_THREADS", "2")
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let pid = Pid::from_raw(child.id().unwrap().try_into().unwrap());
    let mut logs = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut wait_for_log = async |needle: &str| {
        timeout(DEADLINE, async {
            loop {
                let line = logs.next_line().await.unwrap().expect("broker exited");
                if line.contains(needle) {
                    break;
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("missing log line: {needle}"));
    };
    wait_for_log("mosquitto version 2.1.4 running").await;

    let (expired, key) = pki.dated_client(1990, 2000, ExtendedKeyUsagePurpose::ClientAuth);
    let connector = TlsConnector::from(Arc::new(pki.client_config_with(Some((&expired, &key)))));
    for reload in [false, true] {
        if reload {
            fs::write(dir.join("ca.pem"), "broken CA certificate").unwrap();
            kill(pid, Signal::SIGHUP).unwrap();
            wait_for_log("Certificate reload failed").await;
        }
        timeout(DEADLINE, async {
            let unix = UnixStream::connect(&socket).await.unwrap();
            let mut stream = connector
                .connect(ServerName::try_from("localhost").unwrap(), unix)
                .await
                .unwrap();
            stream.write_all(CONNECT).await.unwrap();
            assert_eq!(read_ack(&mut stream).await, ACCEPT);
        })
        .await
        .expect("the last usable TLS context did not accept the client");
    }

    kill(pid, Signal::SIGTERM).unwrap();
    assert!(
        timeout(DEADLINE, child.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
}

#[tokio::test]
async fn invalid_tls_options_prevent_listener_startup() {
    let pki = TestPki::new();
    for (option, invalid) in [
        ("certfile", "./16-config-parse-errors.py"),
        ("keyfile", "./16-config-parse-errors.py"),
        ("crlfile", "invalid"),
        ("ciphers", "invalid"),
        ("ciphers_tls1.3", "invalid"),
    ] {
        let mut listener = json!({});
        listener[option] = json!(invalid);
        assert!(
            Server::bind(&pki.server_config(listener)).await.is_err(),
            "{option}"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn sighup_rotates_to_the_configured_certificate_and_key_paths() {
    use nix::{
        sys::signal::{Signal, kill},
        unistd::Pid,
    };
    use tokio::{net::UnixDatagram, net::UnixStream, process::Command};

    let original = TestPki::new();
    let rotated = TestPki::new();
    let dir = original.dir.path();
    let conf = dir.join("broker.json");
    let socket = dir.join("mqtt.sock");
    let notify_path = dir.join("notify");
    let notify = UnixDatagram::bind(&notify_path).unwrap();
    let startup = original.unix_config(&socket, json!({}));
    fs::write(&conf, startup.to_string()).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_mqextended"))
        .arg("-c")
        .arg(&conf)
        .current_dir(dir)
        .env("NOTIFY_SOCKET", &notify_path)
        .env("TOKIO_WORKER_THREADS", "2")
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let pid = Pid::from_raw(child.id().unwrap().try_into().unwrap());
    let mut bytes = [0; 32];
    let size = timeout(DEADLINE, notify.recv(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&bytes[..size], b"READY=1");
    let connect = async |pki: &TestPki| {
        timeout(DEADLINE, async {
            let unix = UnixStream::connect(&socket).await.unwrap();
            let connector = TlsConnector::from(Arc::new(pki.client_config(false)));
            let mut stream = connector
                .connect(ServerName::try_from("localhost").unwrap(), unix)
                .await
                .unwrap();
            stream.write_all(CONNECT).await.unwrap();
            assert_eq!(read_ack(&mut stream).await, ACCEPT);
        })
        .await
        .unwrap();
    };
    connect(&original).await;

    let mut reloaded = rotated.unix_config(&socket, json!({"cafile":dir.join("ca.pem")}));
    reloaded["log_dest"] = json!([{"file":"reloaded.log"}]);
    fs::write(&conf, reloaded.to_string()).unwrap();
    kill(pid, Signal::SIGHUP).unwrap();
    timeout(DEADLINE, async {
        while !dir.join("reloaded.log").exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    connect(&rotated).await;

    kill(pid, Signal::SIGTERM).unwrap();
    assert!(
        timeout(DEADLINE, child.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
}

#[cfg(unix)]
#[tokio::test]
async fn listener_certificate_and_key_reload_when_files_are_replaced() {
    let original = TestPki::new();
    let rotated = TestPki::new();
    let broker = ReloadingBroker::start(&original, json!({})).await;
    assert_eq!(
        broker.connect(original.client_config(false)).await.unwrap(),
        ACCEPT
    );

    let dir = original.dir.path();
    for name in ["server.pem", "server.key"] {
        let staged = dir.join(format!("{name}.new"));
        fs::copy(rotated.dir.path().join(name), &staged).unwrap();
        fs::rename(staged, dir.join(name)).unwrap();
    }

    // The renewed certificate is signed by an independent CA, so a
    // handshake trusted only by that CA cannot succeed with the old leaf.
    timeout(Duration::from_secs(20), async {
        loop {
            if let Ok(ack) = broker.connect(rotated.client_config(false)).await {
                assert_eq!(ack, ACCEPT);
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    })
    .await
    .expect("the listener did not reload the renewed certificate");
    broker.stop().await;
}

/// A broker process on a TLS Unix listener that the test reconfigures.
#[cfg(unix)]
struct ReloadingBroker {
    child: tokio::process::Child,
    conf: std::path::PathBuf,
    socket: std::path::PathBuf,
    startup: Value,
}

#[cfg(unix)]
impl ReloadingBroker {
    async fn start(pki: &TestPki, tls: Value) -> Self {
        use tokio::{net::UnixDatagram, process::Command};

        let dir = pki.dir.path();
        let conf = dir.join("broker.json");
        let socket = dir.join("mqtt.sock");
        let notify_path = dir.join("notify");
        let notify = UnixDatagram::bind(&notify_path).unwrap();
        let startup = pki.unix_config(&socket, tls);
        fs::write(&conf, startup.to_string()).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_mqextended"))
            .arg("-c")
            .arg(&conf)
            .current_dir(dir)
            .env("NOTIFY_SOCKET", &notify_path)
            .env("TOKIO_WORKER_THREADS", "2")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut bytes = [0; 32];
        let size = timeout(DEADLINE, notify.recv(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&bytes[..size], b"READY=1");
        Self {
            child,
            conf,
            socket,
            startup,
        }
    }

    fn pid(&self) -> nix::unistd::Pid {
        nix::unistd::Pid::from_raw(self.child.id().unwrap().try_into().unwrap())
    }

    async fn connect(&self, client: ClientConfig) -> io::Result<[u8; 4]> {
        timeout(DEADLINE, async {
            let unix = tokio::net::UnixStream::connect(&self.socket).await?;
            let mut stream = TlsConnector::from(Arc::new(client))
                .connect(ServerName::try_from("localhost").unwrap(), unix)
                .await?;
            stream.write_all(CONNECT).await?;
            let mut ack = [0; 4];
            stream.read_exact(&mut ack).await?;
            Ok(ack)
        })
        .await
        .unwrap()
    }

    async fn reload(&self, options: Value) {
        let marker = self.conf.with_file_name("reloaded.log");
        let mut config = self.startup.clone();
        config["listeners"][0]
            .as_object_mut()
            .unwrap()
            .extend(options.as_object().unwrap().clone());
        config["log_dest"] = json!([{"file":marker}]);
        fs::write(&self.conf, config.to_string()).unwrap();
        nix::sys::signal::kill(self.pid(), nix::sys::signal::Signal::SIGHUP).unwrap();
        timeout(DEADLINE, async {
            while !marker.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        fs::remove_file(marker).unwrap();
    }

    async fn stop(mut self) {
        nix::sys::signal::kill(self.pid(), nix::sys::signal::Signal::SIGTERM).unwrap();
        let status = timeout(DEADLINE, self.child.wait()).await.unwrap().unwrap();
        assert!(status.success());
    }
}

fn revocation_list(pki: &TestPki) -> std::path::PathBuf {
    let crl = CertificateRevocationListParams {
        this_update: date_time_ymd(2020, 1, 1),
        next_update: date_time_ymd(2099, 1, 1),
        crl_number: 1.into(),
        issuing_distribution_point: None,
        revoked_certs: vec![RevokedCertParams {
            serial_number: 25.into(),
            revocation_time: date_time_ymd(2020, 1, 1),
            reason_code: None,
            invalidity_date: None,
        }],
        key_identifier_method: KeyIdMethod::Sha256,
    };
    let path = pki.dir.path().join("revoked.pem");
    fs::write(&path, crl.signed_by(&pki.ca).unwrap().pem().unwrap()).unwrap();
    path
}

#[cfg(unix)]
#[tokio::test]
async fn sighup_loads_a_newly_configured_crlfile() {
    let pki = TestPki::new();
    let broker = ReloadingBroker::start(&pki, json!({"require_certificate":true})).await;
    assert_eq!(
        broker.connect(pki.client_config(true)).await.unwrap(),
        ACCEPT
    );
    let crl = revocation_list(&pki);
    broker
        .reload(json!({"require_certificate":true,"crlfile":crl}))
        .await;
    assert!(broker.connect(pki.client_config(true)).await.is_err());
    broker.stop().await;
}

#[cfg(unix)]
#[tokio::test]
async fn sighup_rereads_client_certificate_options() {
    let pki = TestPki::new();
    let broker = ReloadingBroker::start(&pki, json!({})).await;
    assert_eq!(
        broker.connect(pki.client_config(false)).await.unwrap(),
        ACCEPT
    );

    // net.c: net__load_certificates reapplies require_certificate.
    broker.reload(json!({"require_certificate":true})).await;
    assert!(broker.connect(pki.client_config(false)).await.is_err());
    assert_eq!(
        broker.connect(pki.client_config(true)).await.unwrap(),
        ACCEPT
    );

    // listeners.c: listener__set_defaults clears options the file omits.
    broker.reload(json!({})).await;
    assert_eq!(
        broker.connect(pki.client_config(false)).await.unwrap(),
        ACCEPT
    );
    broker.stop().await;
}
