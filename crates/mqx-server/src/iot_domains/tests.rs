use std::{fmt::Write, fs, sync::Arc};

use bytes::Bytes;
use chrono::Utc;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, client::conn::http1, header};
use hyper_util::rt::TokioIo;
use mqx_broker::{BrokerConfig, ConnectionInfo};
use mqx_iot::sigv4::{self, Credential};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose,
    IsCa, KeyPair, KeyUsagePurpose,
};
use rustls::{ClientConfig, RootCertStore, pki_types::PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::oneshot,
    time::timeout,
};
use tokio_rustls::{TlsConnector, client};

use super::*;
use crate::{
    IotEndpoint, Server, ServerConfig,
    iot_websocket::tests::{WsClient, presign, upgrade},
};

const REGION: &str = "us-east-1";
const ACCOUNT: &str = "123456789012";
const CERT_ARN: &str = "arn:aws:acm:us-east-1:123456789012:certificate/local-fixture";
const HTTP_HOST: &str = "api.fixture.test";
const WSS_HOST: &str = "wss.fixture.test";
const MQTT_HOST: &str = "mqtt.fixture.test";

fn connector(
    roots: &RootCertStore,
    identity: Option<(&Certificate, &KeyPair)>,
    sni: bool,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> TlsConnector {
    let config =
        ClientConfig::builder_with_provider(rustls::crypto::aws_lc_rs::default_provider().into())
            .with_protocol_versions(versions)
            .unwrap()
            .with_root_certificates(roots.clone());
    let mut config = match identity {
        Some((certificate, key)) => config
            .with_client_auth_cert(
                vec![certificate.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap(),
        None => config.with_no_client_auth(),
    };
    config.enable_sni = sni;
    TlsConnector::from(Arc::new(config))
}

async fn connect(
    tls: &TlsConnector,
    addr: SocketAddr,
    name: &'static str,
) -> io::Result<client::TlsStream<TcpStream>> {
    tls.connect(
        ServerName::try_from(name).unwrap(),
        TcpStream::connect(addr).await?,
    )
    .await
}

struct Api<'a> {
    tls: &'a TlsConnector,
    addr: SocketAddr,
    sni: &'static str,
    authority: String,
    principal: &'a Credential,
}

impl Api<'_> {
    async fn request(
        &self,
        method: Method,
        path: &str,
        service: &str,
        body: Bytes,
    ) -> (u16, Bytes) {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, self.authority.as_str())
            .body(())
            .unwrap();
        let (mut parts, ()) = request.into_parts();
        sigv4::sign(
            &parts.method,
            &parts.uri,
            &mut parts.headers,
            &body,
            self.principal,
            Utc::now(),
            REGION,
            service,
        )
        .unwrap();
        let tls = connect(self.tls, self.addr, self.sni).await.unwrap();
        let (mut client, driver) = http1::handshake(TokioIo::new(tls)).await.unwrap();
        let driver = tokio::spawn(driver);
        let response = client
            .send_request(Request::from_parts(parts, Full::new(body)))
            .await
            .unwrap();
        let code = response.status().as_u16();
        let data = response.into_body().collect().await.unwrap().to_bytes();
        drop(client);
        let _ = driver.await;
        (code, data)
    }

    async fn iot(
        &self,
        method: Method,
        path: &str,
        payload: Option<Value>,
        expected: u16,
    ) -> Bytes {
        let body = payload.map_or_else(Bytes::new, |payload| Bytes::from(payload.to_string()));
        let (status, data) = self.request(method, path, "iot", body).await;
        assert_eq!(
            status,
            expected,
            "{}: {}",
            path,
            String::from_utf8_lossy(&data)
        );
        data
    }
}

fn domain_body(host: &str, protocol: &str, auth: &str) -> Value {
    json!({
        "domainName": host, "serverCertificateArns": [CERT_ARN], "serviceType": "DATA",
        "applicationProtocol": protocol, "authenticationType": auth,
        "tlsConfig": {"securityPolicy": TLS_POLICY},
    })
}

async fn mqtt_connect(mut io: client::TlsStream<TcpStream>) {
    // MQTT 5 clean start, id 'device'; cert-bound CONNECT does not consult a username.
    io.write_all(b"\x10\x13\0\x04MQTT\x05\x02\0\x14\0\0\x06device")
        .await
        .unwrap();
    assert_eq!(io.read_u8().await.unwrap(), 0x20);
    let len = io.read_u8().await.unwrap();
    assert!((3..=127).contains(&len));
    assert_eq!(io.read_u8().await.unwrap(), 0);
    assert_eq!(io.read_u8().await.unwrap(), 0);
}

#[tokio::test]
async fn managed_domains_gate_actual_https_wss_and_mqtt_tls_endpoints() {
    timeout(Duration::from_secs(20), exercise())
        .await
        .expect("local domain fixture timed out");
}

#[test]
fn installed_certificate_must_cover_dns_and_authorize_server_tls() {
    let mut params = CertificateParams::new(vec![HTTP_HOST.into()]).unwrap();
    let key = KeyPair::generate().unwrap();
    let without_server_usage = params.self_signed(&key).unwrap();
    assert!(validate_certificate(without_server_usage.der(), HTTP_HOST).is_err());
    params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);
    let cert = params.self_signed(&key).unwrap();
    validate_certificate(cert.der(), HTTP_HOST).unwrap();
    assert!(validate_certificate(cert.der(), WSS_HOST).is_err());
}

#[test]
fn default_or_unbound_authority_cannot_alias_a_managed_hostname() {
    let binding = Binding {
        configuration_name: "data".into(),
        domain_name: HTTP_HOST.into(),
        server_certificate_arn: CERT_ARN.into(),
        protocol: Protocol::Https,
        authentication: Authentication::AwsSigv4,
        security_policy: TLS_POLICY.into(),
    };
    let mut catalog = [
        Binding {
            configuration_name: "wss".into(),
            domain_name: WSS_HOST.into(),
            ..binding.clone()
        },
        binding.clone(),
        Binding {
            configuration_name: "mqtt".into(),
            domain_name: MQTT_HOST.into(),
            ..binding
        },
    ];
    for authority in ["api.fixture.test:443", "API.FIXTURE.TEST.:8443"] {
        assert!(validate_catalog(&mut catalog, [authority]).is_err());
    }
    assert!(validate_catalog(&mut catalog, ["other.fixture.test:443", WSS_HOST]).is_err());
    validate_catalog(&mut catalog, ["other.fixture.test:443"]).unwrap();
    for sni in [
        None,
        Some("API.FIXTURE.TEST."),
        Some(WSS_HOST),
        Some(MQTT_HOST),
        Some("other.fixture.test."),
    ] {
        assert_eq!(
            reserved(sni, &catalog),
            catalog
                .iter()
                .any(|entry| sni.is_some_and(|name| dns_matches(name, &entry.domain_name)))
        );
    }
}

async fn exercise() {
    let sockets: [_; 5] =
        std::array::from_fn(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
    let [admin_addr, https_addr, wss_addr, mqtt_addr, default_addr] =
        sockets.each_ref().map(|s| s.local_addr().unwrap());
    let https_authority = format!("{HTTP_HOST}:{}", https_addr.port());
    let wss_authority = format!("{WSS_HOST}:{}", wss_addr.port());
    let dir = tempfile::tempdir().unwrap();
    let mut ca = CertificateParams::new(Vec::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages.push(KeyUsagePurpose::KeyCertSign);
    let ca = CertifiedIssuer::self_signed(ca, KeyPair::generate().unwrap()).unwrap();
    let server_key = KeyPair::generate().unwrap();
    let mut server_cert =
        CertificateParams::new([HTTP_HOST, WSS_HOST, MQTT_HOST, "localhost"].map(str::to_owned))
            .unwrap();
    server_cert
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);
    let server_cert = server_cert.signed_by(&server_key, &ca).unwrap();
    let device_key = KeyPair::generate().unwrap();
    let mut device_cert = CertificateParams::new(Vec::new()).unwrap();
    device_cert
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ClientAuth);
    let device_cert = device_cert.signed_by(&device_key, &ca).unwrap();
    fs::write(dir.path().join("server.pem"), server_cert.pem()).unwrap();
    fs::write(dir.path().join("server.key"), server_key.serialize_pem()).unwrap();
    fs::write(dir.path().join("ca.pem"), ca.pem()).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();
    let no_certificate = connector(&roots, None, true, &[&rustls::version::TLS13]);
    let without_sni = connector(&roots, None, false, &[&rustls::version::TLS13]);
    let tls12 = connector(&roots, None, true, &[&rustls::version::TLS12]);
    let mtls = connector(
        &roots,
        Some((&device_cert, &device_key)),
        true,
        &[&rustls::version::TLS13],
    );

    let id = openssl::sha::sha256(device_cert.der().as_ref())
        .iter()
        .fold(String::new(), |mut id, byte| {
            write!(id, "{byte:02x}").unwrap();
            id
        });
    let target = format!("arn:aws:iot:{REGION}:{ACCOUNT}:cert/{id}");
    let operator = Credential {
        access_key: "DOMAINOPERATOR".into(),
        secret_key: "local-domain-api-key".into(),
        session_token: None,
    };
    let device = Credential {
        access_key: "DOMAINDEVICE".into(),
        secret_key: "local-domain-device-key".into(),
        session_token: None,
    };
    let endpoint_path = dir.path().join("iot.json");
    let config_path = dir.path().join("broker.json");
    fs::write(&endpoint_path, json!({
        "bind": admin_addr, "endpoint_address": admin_addr.to_string(), "region": REGION, "account": ACCOUNT,
        "certfile": "server.pem", "keyfile": "server.key",
        "credentials": [
            { "access_key": operator.access_key, "secret_key": operator.secret_key, "allow": ([
                "CreateDomainConfiguration", "DescribeDomainConfiguration", "UpdateDomainConfiguration", "DeleteDomainConfiguration",
                "ListDomainConfigurations", "RegisterCertificateWithoutCA", "CreatePolicy", "AttachPolicy", "Publish",
            ].map(|operation| json!({"action":format!("iot:{operation}"), "resource":"*"}))) },
            { "access_key": device.access_key, "secret_key": device.secret_key, "allow_wss": true, "policy_target": target },
        ],
        "https_domains": [{"configuration_name":"https", "bind":https_addr, "authority":https_authority,
            "server_certificate_arn": CERT_ARN, "certfile":"server.pem", "keyfile":"server.key"}],
    }).to_string()).unwrap();
    let certificate_listener = |addr: SocketAddr| {
        json!({
            "port": addr.port(), "host": "127.0.0.1", "require_certificate": true, "aws_iot_certificate": true,
            "certfile": dir.path().join("server.pem"), "keyfile": dir.path().join("server.key"),
            "cafile": dir.path().join("ca.pem"), "tls_version": "tlsv1.3",
        })
    };
    let mut secured = certificate_listener(mqtt_addr);
    secured["aws_iot_domain"] = json!({"configuration_name":"mqtt", "domain_name":MQTT_HOST, "server_certificate_arn":CERT_ARN});
    fs::write(&config_path, json!({
        "aws_iot_config": endpoint_path,
        "listeners": [
            secured,
            certificate_listener(default_addr),
            {"port":wss_addr.port(), "host":"127.0.0.1", "protocol":"websockets", "tls_version":"tlsv1.3",
             "certfile":dir.path().join("server.pem"), "keyfile":dir.path().join("server.key"),
             "aws_iot_websocket":wss_authority, "aws_iot_domain": {
                "configuration_name":"wss", "domain_name":WSS_HOST, "server_certificate_arn":CERT_ARN
             }},
        ],
    }).to_string()).unwrap();
    let config = ServerConfig::load(&config_path).unwrap();
    drop(sockets);
    let endpoint = IotEndpoint::bind_with_listeners(&endpoint_path, &config.listeners)
        .await
        .unwrap();
    let broker = Broker::new(BrokerConfig {
        iot: Some(endpoint.namespace()),
        ..BrokerConfig::default()
    });
    let server = Server::bind_with_iot(&config, Some(&endpoint))
        .await
        .unwrap()
        .with_broker_observation(broker.clone());
    let http = tokio::spawn(endpoint.run(broker.clone(), Arc::new(|| true)));
    let (stop, stopped) = oneshot::channel();
    let shutdown = broker.clone();
    let serving = tokio::spawn(server.run_until(
        move |connection| {
            let broker = broker.clone();
            async move {
                let info = ConnectionInfo {
                    peer_addr: connection.peer_addr,
                    cert_identity: connection.cert_identity.into_broker(&broker),
                    ..ConnectionInfo::default()
                };
                let _ = broker
                    .serve_accepted(connection.stream, info, connection.accepted_at)
                    .await;
            }
        },
        async {
            let _ = stopped.await;
        },
        move || shutdown.shutdown(),
    ));
    let admin = Api {
        tls: &no_certificate,
        addr: admin_addr,
        sni: "localhost",
        authority: admin_addr.to_string(),
        principal: &operator,
    };
    assert!(
        connect(&no_certificate, https_addr, HTTP_HOST)
            .await
            .is_err()
    );
    assert!(connect(&no_certificate, wss_addr, WSS_HOST).await.is_err());
    assert!(connect(&mtls, mqtt_addr, MQTT_HOST).await.is_err());
    let (alias_path, wss_path, mqtt_path) = (
        "/domainConfigurations/https",
        "/domainConfigurations/wss",
        "/domainConfigurations/mqtt",
    );
    admin
        .iot(
            Method::POST,
            "/domainConfigurations/unbound",
            Some(domain_body("absent.fixture.test", "HTTPS", "AWS_SIGV4")),
            400,
        )
        .await;
    admin
        .iot(
            Method::POST,
            wss_path,
            Some(domain_body(WSS_HOST, "HTTPS", "AWS_SIGV4")),
            400,
        )
        .await;
    let mut wrong_cert = domain_body(HTTP_HOST, "HTTPS", "AWS_SIGV4");
    wrong_cert["serverCertificateArns"][0] = json!(format!("{CERT_ARN}-different"));
    admin
        .iot(Method::POST, alias_path, Some(wrong_cert), 400)
        .await;
    for (path, host, protocol, auth) in [
        (alias_path, HTTP_HOST, "HTTPS", "AWS_SIGV4"),
        (wss_path, WSS_HOST, "MQTT_WSS", "AWS_SIGV4"),
        (mqtt_path, MQTT_HOST, "SECURE_MQTT", "AWS_X509"),
    ] {
        admin
            .iot(
                Method::POST,
                path,
                Some(domain_body(host, protocol, auth)),
                200,
            )
            .await;
    }
    let enrolled = admin
        .iot(
            Method::POST,
            "/certificate/register-no-ca",
            Some(json!({"certificatePem":device_cert.pem(), "status":"ACTIVE"})),
            200,
        )
        .await;
    assert_eq!(
        serde_json::from_slice::<Value>(&enrolled).unwrap()["certificateArn"],
        target
    );
    let policy = json!({"Version":"2012-10-17", "Statement":[
        {"Effect":"Allow", "Action":"iot:Connect", "Resource":format!("arn:aws:iot:{REGION}:{ACCOUNT}:client/device")}
    ]});
    admin
        .iot(
            Method::POST,
            "/policies/domain",
            Some(json!({"policyDocument":policy.to_string()})),
            200,
        )
        .await;
    admin
        .iot(
            Method::PUT,
            "/target-policies/domain",
            Some(json!({"target":target})),
            200,
        )
        .await;

    assert!(
        connect(&no_certificate, https_addr, WSS_HOST)
            .await
            .is_err()
    );
    assert!(connect(&without_sni, https_addr, HTTP_HOST).await.is_err());
    assert!(connect(&tls12, https_addr, HTTP_HOST).await.is_err());
    assert!(
        connect(&no_certificate, admin_addr, HTTP_HOST)
            .await
            .is_err()
    );
    assert!(connect(&mtls, default_addr, MQTT_HOST).await.is_err());
    assert!(connect(&mtls, mqtt_addr, "localhost").await.is_err());
    mqtt_connect(connect(&mtls, mqtt_addr, MQTT_HOST).await.unwrap()).await;
    mqtt_connect(connect(&mtls, default_addr, "localhost").await.unwrap()).await;

    let signature = presign(&wss_authority, "/mqtt", REGION, Utc::now(), &device);
    assert!(connect(&no_certificate, wss_addr, MQTT_HOST).await.is_err());
    let mut wss = connect(&no_certificate, wss_addr, WSS_HOST).await.unwrap();
    assert_eq!(upgrade(&mut wss, &signature, &wss_authority).await, 101);
    assert_eq!(
        WsClient::new(wss).connect("device").await,
        mqx_codec::v5::ReasonCode::SUCCESS
    );
    let alias = Api {
        tls: &no_certificate,
        addr: https_addr,
        sni: HTTP_HOST,
        authority: https_authority.clone(),
        principal: &operator,
    };
    assert_eq!(
        alias
            .request(
                Method::POST,
                "/topics/demo",
                "iotdata",
                Bytes::from_static(b"local")
            )
            .await
            .0,
        200
    );
    alias.iot(Method::GET, alias_path, None, 403).await;
    let wrong_authority = Api {
        authority: admin_addr.to_string(),
        ..alias
    };
    assert_eq!(
        wrong_authority
            .request(Method::POST, "/topics/demo", "iotdata", Bytes::new())
            .await
            .0,
        403
    );
    for (path, addr, name, tls) in [
        (alias_path, https_addr, HTTP_HOST, &no_certificate),
        (wss_path, wss_addr, WSS_HOST, &no_certificate),
        (mqtt_path, mqtt_addr, MQTT_HOST, &mtls),
    ] {
        admin
            .iot(
                Method::PUT,
                path,
                Some(json!({"domainConfigurationStatus":"DISABLED"})),
                200,
            )
            .await;
        assert!(connect(tls, addr, name).await.is_err());
        admin.iot(Method::DELETE, path, None, 200).await;
        assert!(connect(tls, addr, name).await.is_err());
    }
    assert!(connect(&mtls, default_addr, MQTT_HOST).await.is_err());
    mqtt_connect(connect(&mtls, default_addr, "localhost").await.unwrap()).await;
    stop.send(()).unwrap();
    serving.await.unwrap().unwrap();
    http.abort();
    assert!(http.await.unwrap_err().is_cancelled());
}
