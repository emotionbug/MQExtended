use std::{convert::Infallible, fs, net::SocketAddr, sync::Arc};

use bytes::Bytes;
use chrono::Utc;
use http_body_util::{BodyExt as _, Full};
use hyper::{
    Method, Request as HttpRequest, Response as HttpResponse, Uri, body::Incoming,
    client::conn::http1 as client, http::header, server::conn::http1 as server,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use mqx_broker::BrokerConfig;
use mqx_iot::sigv4::{self, Credential};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    crypto::aws_lc_rs,
    pki_types::{PrivateKeyDer, ServerName},
};
use serde_json::{Value, json};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::oneshot,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use super::*;
use crate::IotEndpoint;

const REGION: &str = "us-east-1";
const ACCOUNT: &str = "123456789012";
const URL: &str = "https://hooks.example.test/owned";
const DATA: &str = "https://hooks.example.test/owned/data";
const BROKER_HOST: &str = "broker.example.test";

fn test_ca() -> CertifiedIssuer<'static, KeyPair> {
    let mut ca = CertificateParams::default();
    ca.distinguished_name
        .push(rcgen::DnType::CommonName, "Destination test root");
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    CertifiedIssuer::self_signed(ca, KeyPair::generate().unwrap()).unwrap()
}

fn identity(name: &str, ca: &CertifiedIssuer<'_, KeyPair>) -> (rcgen::Certificate, KeyPair) {
    let key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec![name.into()])
        .unwrap()
        .signed_by(&key, ca)
        .unwrap();
    (leaf, key)
}

fn acceptor(leaf: &rcgen::Certificate, key: &KeyPair) -> TlsAcceptor {
    let config = ServerConfig::builder_with_provider(aws_lc_rs::default_provider().into())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
        )
        .unwrap();
    TlsAcceptor::from(Arc::new(config))
}

fn connector(ca: &CertifiedIssuer<'_, KeyPair>) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();
    let config = ClientConfig::builder_with_provider(aws_lc_rs::default_provider().into())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(config))
}

fn certificate_sha256(leaf: &rcgen::Certificate) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(64);
    for byte in ::ring::digest::digest(&::ring::digest::SHA256, leaf.der().as_ref()).as_ref() {
        write!(out, "{byte:02x}").unwrap();
    }
    out
}

struct Client {
    address: SocketAddr,
    authority: String,
    connector: TlsConnector,
}

impl Client {
    async fn request(
        &self,
        access_key: &str,
        service: &str,
        method: Method,
        target: &str,
        body: Bytes,
    ) -> (u16, Bytes) {
        let credential = Credential {
            access_key: access_key.into(),
            secret_key: "test-secret-only".into(),
            session_token: None,
        };
        timeout(Duration::from_secs(15), async {
            let uri: Uri = target.parse().unwrap();
            let mut request = HttpRequest::builder()
                .method(&method)
                .uri(&uri)
                .header(header::HOST, self.authority.as_str())
                .body(Full::new(body.clone()))
                .unwrap();
            sigv4::sign(
                &method,
                &uri,
                request.headers_mut(),
                &body,
                &credential,
                Utc::now(),
                REGION,
                service,
            )
            .unwrap();
            let stream = TcpStream::connect(self.address).await.unwrap();
            let tls = self
                .connector
                .connect(ServerName::try_from(BROKER_HOST).unwrap(), stream)
                .await
                .unwrap();
            let (mut sender, connection) = client::handshake(TokioIo::new(tls)).await.unwrap();
            let work = tokio::spawn(connection);
            let response = sender.send_request(request).await.unwrap();
            let status = response.status().as_u16();
            let body = response.into_body().collect().await.unwrap().to_bytes();
            work.abort();
            (status, body)
        })
        .await
        .unwrap()
    }

    async fn control(&self, method: Method, target: &str, body: Bytes) -> (u16, Bytes) {
        self.request("DESTADMIN", "iot", method, target, body).await
    }
}

fn update(arn: &str, status: &str) -> Bytes {
    Bytes::from(json!({"arn": arn, "status": status}).to_string())
}

fn create_body(url: &str) -> Bytes {
    Bytes::from(
        json!({"destinationConfiguration":{"httpUrlConfiguration":{"confirmationUrl":url}}})
            .to_string(),
    )
}

#[test]
fn managed_scope_index_matches_segment_boundaries_and_origin_aliases() {
    let load = |urls: &[&str]| {
        let bindings: Vec<_> = urls
            .iter()
            .map(|url| json!({"confirmation_url":url, "certificate_sha256":"00".repeat(32)}))
            .collect();
        Destinations::from_config(
            Some(serde_json::from_value(json!({"bindings": bindings})).unwrap()),
            Path::new("."),
            &BROKER_HOST.parse().unwrap(),
        )
    };
    let config = load(&[
        "https://hooks.example.test/owned-z",
        "https://hooks.example.test:8443/",
        "https://hooks.example.test:443/owned/",
        "https://other.example.test/owned/",
    ])
    .unwrap();
    assert_eq!(config.scopes.len(), config.bindings.len());
    for url in [
        "https://hooks.example.test/owned?reading=1",
        DATA,
        "https://hooks.example.test/owned-z",
        "https://hooks.example.test/owned-zz/data",
        "https://hooks.example.test/owned%2Fdata",
        "https://hooks.example.test/other",
        "https://hooks.example.test:8443/other",
        "https://other.example.test/owned",
        "https://more.example.test/owned",
    ] {
        let expected = config
            .bindings
            .values()
            .any(|binding| destinations::within_scope(url, &binding.uri));
        let action = Dispatch {
            rule: "test".into(),
            action: json!({"http":{"url":url}}),
            payload: Vec::new(),
            processed_at_ms: 0,
            destination_generation: None,
        };
        assert_eq!(
            matches!(config.delivery(&action), Delivery::Denied),
            expected,
            "{url}"
        );
    }
    assert!(
        load(&[
            "https://hooks.example.test/owned-z",
            "https://hooks.example.test/owned/data",
            "https://hooks.example.test/owned",
        ])
        .is_err()
    );
    assert!(load(&[URL, "https://hooks.example.test:443/owned/"]).is_err());
}

#[tokio::test]
async fn signed_sdk_lifecycle_uses_real_pinned_tls_and_fences_stale_dispatches() {
    let dir = tempfile::tempdir().unwrap();
    let ca = test_ca();
    let (api_cert, api_key) = identity(BROKER_HOST, &ca);
    let (hook_cert, hook_key) = identity("hooks.example.test", &ca);
    fs::write(dir.path().join("api.pem"), api_cert.pem()).unwrap();
    fs::write(dir.path().join("api.key"), api_key.serialize_pem()).unwrap();
    fs::write(dir.path().join("ca.pem"), ca.pem()).unwrap();
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hook = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_address = socket.local_addr().unwrap();
    let hook_address = hook.local_addr().unwrap();
    let authority = format!("{BROKER_HOST}:{}", api_address.port());
    let auth_for_hook = authority.clone();
    let fixture_tls = acceptor(&hook_cert, &hook_key);
    let (receipt, challenge) = oneshot::channel();
    let fixture = tokio::spawn(async move {
        let (stream, _) = hook.accept().await.unwrap();
        let tls = fixture_tls.accept(stream).await.unwrap();
        let receipt = Arc::new(std::sync::Mutex::new(Some(receipt)));
        server::Builder::new()
            .keep_alive(false)
            .serve_connection(
                TokioIo::new(tls),
                service_fn(move |request: HttpRequest<Incoming>| {
                    let receipt = receipt.clone();
                    let authority = auth_for_hook.clone();
                    async move {
                        let (parts, body) = request.into_parts();
                        assert_eq!(parts.method, Method::POST);
                        assert_eq!(parts.uri.path(), "/owned/");
                        assert_eq!(parts.headers[header::HOST], "hooks.example.test");
                        assert_eq!(parts.headers[header::CONTENT_TYPE], "application/json");
                        assert_eq!(
                            parts.headers["x-amz-rules-engine-message-type"],
                            "DestinationConfirmation"
                        );
                        assert!(!parts.headers.contains_key(header::AUTHORIZATION));
                        let value: Value =
                            serde_json::from_slice(&body.collect().await.unwrap().to_bytes())
                                .unwrap();
                        assert_eq!(value["messageType"], "DestinationConfirmation");
                        let arn = value["arn"].as_str().unwrap();
                        let token = value["confirmationToken"].as_str().unwrap();
                        assert_eq!(parts.headers["x-amz-rules-engine-destination-arn"], arn);
                        assert!(
                            parts
                                .uri
                                .query()
                                .and_then(|query| query.strip_prefix("confirmationToken="))
                                == Some(token)
                        );
                        assert!(
                            value["enableUrl"].as_str().unwrap()
                                == format!("https://{authority}/confirmdestination/{token}")
                        );
                        assert!(destinations::token_digest(token).is_some());
                        assert!(
                            receipt
                                .lock()
                                .unwrap()
                                .take()
                                .unwrap()
                                .send(token.to_owned())
                                .is_ok()
                        );
                        Ok::<_, Infallible>(HttpResponse::new(Full::new(Bytes::new())))
                    }
                }),
            )
            .await
            .unwrap();
    });
    let path = dir.path().join("iot.json");
    let grants: Vec<_> = [
        "CreateTopicRuleDestination",
        "GetTopicRuleDestination",
        "ListTopicRuleDestinations",
        "UpdateTopicRuleDestination",
        "DeleteTopicRuleDestination",
        "ConfirmTopicRuleDestination",
        "CreateTopicRule",
        "Publish",
    ]
    .into_iter()
    .map(|operation| json!({"action": format!("iot:{operation}"), "resource": "*"}))
    .collect();
    fs::write(&path, json!({
        "bind": api_address, "endpoint_address": authority,
        "certfile": "api.pem", "keyfile": "api.key",
        "region": REGION, "account": ACCOUNT,
        "destinations": {"bindings": [{
            "confirmation_url": URL, "certificate_sha256": certificate_sha256(&hook_cert),
            "ca_file": "ca.pem", "connect_loopback": hook_address
        }]},
        "credentials": [{
            "access_key":"DESTADMIN", "secret_key":"test-secret-only",
            "allow": grants
        }, {
            "access_key":"DENIEDCONFIRM", "secret_key":"test-secret-only",
            "allow": [{"action":"iot:ConfirmTopicRuleDestination", "resource":"arn:aws:iot:us-east-1:123456789012:ruledestination/http/f0000000-0000-4000-8000-000000000000"}]
        }]
    }).to_string()).unwrap();
    drop(socket);
    let endpoint = IotEndpoint::bind(&path).await.unwrap();
    let destinations = endpoint.destinations();
    let broker = Broker::new(BrokerConfig {
        iot: Some(endpoint.namespace()),
        ..BrokerConfig::default()
    });
    let serving = tokio::spawn(endpoint.run(broker.clone(), Arc::new(|| true)));
    let client = Client {
        address: api_address,
        authority,
        connector: connector(&ca),
    };

    assert_eq!(
        client
            .control(
                Method::POST,
                "/destinations",
                create_body("https://hooks.example.test/unapproved")
            )
            .await
            .0,
        403
    );
    let (status, created) = client
        .control(Method::POST, "/destinations", create_body(URL))
        .await;
    assert_eq!(status, 200);
    let created: Value = serde_json::from_slice(&created).unwrap();
    let arn = created["topicRuleDestination"]["arn"].as_str().unwrap();
    let token = timeout(Duration::from_secs(5), challenge)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(created["topicRuleDestination"]["status"], "IN_PROGRESS");
    assert!(!created.to_string().contains(&token));
    assert_eq!(
        client
            .control(Method::PATCH, "/destinations", update(arn, "ENABLED"))
            .await
            .0,
        409
    );
    let confirm_target = format!("/confirmdestination/{token}");
    assert_eq!(
        client
            .request(
                "DENIEDCONFIRM",
                "iot",
                Method::GET,
                &confirm_target,
                Bytes::new()
            )
            .await
            .0,
        403
    );
    assert_eq!(
        client
            .control(Method::GET, &confirm_target, Bytes::new())
            .await
            .0,
        200
    );
    assert_eq!(
        client
            .control(Method::GET, &confirm_target, Bytes::new())
            .await
            .0,
        400
    );
    let sdk_arn_path = format!("/destinations/{}", arn.replace(':', "%3A"));
    let (status, got) = client
        .control(Method::GET, &sdk_arn_path, Bytes::new())
        .await;
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&got).unwrap()["topicRuleDestination"]["status"],
        "DISABLED"
    );
    assert_eq!(
        client
            .control(Method::PATCH, "/destinations", update(arn, "ENABLED"))
            .await
            .0,
        200
    );
    let (status, listed) = client
        .control(Method::GET, "/destinations?maxResults=1", Bytes::new())
        .await;
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&listed).unwrap()["destinationSummaries"][0]["httpUrlSummary"]
            ["confirmationUrl"],
        URL
    );

    for (name, action) in [
        (
            "confirmed",
            json!({"http":{"url":DATA,"confirmationUrl":URL}}),
        ),
        ("bypass", json!({"http":{"url":DATA}})),
    ] {
        let body =
            Bytes::from(json!({"sql":"SELECT * FROM 'edge/input'","actions":[action]}).to_string());
        assert_eq!(
            client
                .control(Method::POST, &format!("/rules/{name}"), body)
                .await
                .0,
            200
        );
    }
    assert_eq!(
        client
            .request(
                "DESTADMIN",
                "iotdata",
                Method::POST,
                "/topics/edge%2Finput",
                Bytes::from_static(b"{}")
            )
            .await
            .0,
        200
    );
    let (id, action) = broker.iot_pending().unwrap();
    assert_eq!(action.rule, "confirmed");
    let Delivery::Managed { binding, .. } = destinations.delivery(&action) else {
        panic!("expected managed action")
    };
    assert_eq!(broker.iot_dispatch_allowed(id, Some(binding)), Some(true));
    assert_eq!(
        client
            .control(Method::PATCH, "/destinations", update(arn, "DISABLED"))
            .await
            .0,
        200
    );
    assert_eq!(broker.iot_dispatch_allowed(id, Some(binding)), Some(false));
    assert_eq!(
        client
            .control(Method::PATCH, "/destinations", update(arn, "ENABLED"))
            .await
            .0,
        200
    );
    assert_eq!(broker.iot_dispatch_allowed(id, Some(binding)), Some(false));
    broker.iot_complete(id).await.unwrap();
    assert!(broker.iot_pending().is_none());
    assert_eq!(
        client
            .control(Method::DELETE, &sdk_arn_path, Bytes::new())
            .await
            .0,
        200
    );
    assert_eq!(
        client
            .control(Method::GET, &sdk_arn_path, Bytes::new())
            .await
            .0,
        404
    );
    let formerly_managed = Dispatch {
        action: json!({"http":{"url":DATA}}),
        destination_generation: None,
        ..action
    };
    assert!(matches!(
        destinations.delivery(&formerly_managed),
        Delivery::Denied
    ));
    timeout(Duration::from_secs(5), fixture)
        .await
        .unwrap()
        .unwrap();
    serving.abort();
}

#[tokio::test]
async fn a_trusted_but_unpinned_certificate_receives_no_challenge() {
    let dir = tempfile::tempdir().unwrap();
    let ca = test_ca();
    let (leaf, key) = identity("hooks.example.test", &ca);
    fs::write(dir.path().join("ca.pem"), ca.pem()).unwrap();
    let hook = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = hook.local_addr().unwrap();
    let fixture_tls = acceptor(&leaf, &key);
    let peer = tokio::spawn(async move {
        use tokio::io::AsyncReadExt as _;
        let (stream, _) = hook.accept().await.unwrap();
        let mut tls = fixture_tls.accept(stream).await.unwrap();
        let mut buf = [0; 1];
        assert!(
            !matches!(tls.read(&mut buf).await, Ok(1)),
            "TLS pin mismatch must stop HTTP writes"
        );
    });
    let binding = Destinations::from_config(
        Some(
            serde_json::from_value(json!({"bindings":[{
                "confirmation_url": URL, "certificate_sha256": "00".repeat(32),
                "ca_file":"ca.pem", "connect_loopback":address
            }]}))
            .unwrap(),
        ),
        dir.path(),
        &BROKER_HOST.parse().unwrap(),
    )
    .unwrap();
    let token = URL_SAFE_NO_PAD.encode([7; 32]);
    let approved = binding.approved(URL).unwrap();
    let arn = "arn:aws:iot:us-east-1:123456789012:ruledestination/http/10000000-0000-4000-8000-000000000000";
    assert!(
        approved
            .send(&binding.endpoint, arn, &token, || true)
            .await
            .is_err()
    );
    timeout(Duration::from_secs(5), peer)
        .await
        .unwrap()
        .unwrap();
}
