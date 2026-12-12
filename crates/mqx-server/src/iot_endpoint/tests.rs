mod logging;

use std::fs;

use hyper::{Method, client::conn::http1 as client};
use mqx_broker::BrokerConfig;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use rustls::{ClientConfig, RootCertStore, crypto::aws_lc_rs, pki_types::ServerName};
use tokio_rustls::TlsConnector;

use super::*;

#[test]
fn strictly_decode_paths_and_queries() {
    let (path, query) =
        decode_target(&"/topics/demo%2Fevents?qos=1&retain=true".parse().unwrap()).unwrap();
    assert_eq!(path, ["topics", "demo/events"]);
    assert_eq!(query["qos"], "1");
    let (path, _) = decode_target(&"/connections/plant%2Fpump/messages".parse().unwrap()).unwrap();
    assert_eq!(path, ["connections", "plant/pump", "messages"]);
    let path = decode_path(
        &"/destinations/arn%3Aaws%3Aiot%3Aus-east-1%3A123456789012%3Aruledestination/http/id"
            .parse()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        path,
        [
            "destinations",
            "arn:aws:iot:us-east-1:123456789012:ruledestination/http/id"
        ]
    );
    let path = decode_path(&"/confirmdestination/test%2Ftoken/segment".parse().unwrap()).unwrap();
    assert_eq!(path, ["confirmdestination", "test/token/segment"]);
    let (path, query) = decode_target(&"/authorizers/?pageSize=5".parse().unwrap()).unwrap();
    assert_eq!(
        mqx_iot::route_for_service("GET", &path, "iot"),
        Some("ListAuthorizers")
    );
    assert_eq!(query["pageSize"], "5");
    let (path, query) = decode_target(
        &"/certificate-providers/?isAscendingOrder=false"
            .parse()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        mqx_iot::route_for_service("GET", &path, "iot"),
        Some("ListCertificateProviders")
    );
    assert_eq!(query["isAscendingOrder"], "false");
    for target in [
        "https://localhost/topics/demo",
        "/topics//demo",
        "/authorizers//",
        "/certificate-providers//",
        "/topics/%2e%2E/demo",
        "/things/demo%2Fshadow/",
        "/things/demo%5Cother",
        "/connections/plant/subscriptions%2Fmessages",
        "/things/demo%FF",
        "/topics/demo%1",
        "/topics/demo?qos=0&%71os=1",
        "/topics/demo?qos=0&",
        "/topics/demo?qos=+1",
    ] {
        assert!(
            target
                .parse()
                .ok()
                .as_ref()
                .and_then(decode_target)
                .is_none(),
            "{target}"
        );
    }
}

#[test]
fn websocket_only_key_requires_explicit_opt_in_and_local_certificate() {
    let accepts = |allow_wss, target: Option<&str>| {
        let config = serde_json::from_value(json!({
            "bind": "127.0.0.1:8843",
            "endpoint_address": "127.0.0.1:8843",
            "certfile": "server.pem",
            "keyfile": "server.key",
            "region": "us-east-1",
            "account": "123456789012",
            "credentials": [{
                "access_key": "MQXLOCALACCESS01",
                "secret_key": "local-test-only-secret-key",
                "policy_target": target,
                "allow_wss": allow_wss
            }]
        }))
        .unwrap();
        Config::from_file(Path::new("iot.json"), config).is_ok()
    };
    let id = "a".repeat(64);
    let local = format!("arn:aws:iot:us-east-1:123456789012:cert/{id}");
    let foreign = format!("arn:aws:iot:us-east-1:000000000000:cert/{id}");
    assert!(accepts(true, Some(&local)));
    assert!(!accepts(false, Some(&local)));
    assert!(!accepts(true, Some(&foreign)));
    assert!(!accepts(
        true,
        Some("arn:aws:iot:us-east-1:123456789012:thinggroup/demo")
    ));
    assert!(!accepts(true, None));
}

#[test]
fn credential_provider_discovery_uses_only_its_configured_authority() {
    let api = parse_authority("api.example.test:8843").unwrap();
    let credentials = parse_authority("credentials.example.test:9443").unwrap();
    let query = BTreeMap::from([("endpointType".into(), "iot:CredentialProvider".into())]);
    let enabled = describe_endpoint(&api, Some(&credentials), &query, b"").unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&enabled.body).unwrap(),
        json!({"endpointAddress": "credentials.example.test:9443"})
    );
    assert_eq!(
        describe_endpoint(&api, None, &query, b"")
            .unwrap_err()
            .status,
        400
    );
}

struct Client {
    addr: SocketAddr,
    authority: String,
    tls: TlsConnector,
    credential: sigv4::Credential,
}

impl Client {
    fn signed(
        &self,
        method: Method,
        path: &'static str,
        service: &str,
        payload: &'static [u8],
    ) -> Request<Full<Bytes>> {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, &self.authority)
            .body(Full::new(Bytes::from_static(payload)))
            .unwrap();
        let (mut parts, body) = request.into_parts();
        sigv4::sign(
            &parts.method,
            &parts.uri,
            &mut parts.headers,
            payload,
            &self.credential,
            Utc::now(),
            "us-east-1",
            service,
        )
        .unwrap();
        Request::from_parts(parts, body)
    }

    async fn send(&self, request: Request<Full<Bytes>>) -> (u16, Bytes) {
        let stream = TcpStream::connect(self.addr).await.unwrap();
        let stream = self
            .tls
            .connect(ServerName::try_from("localhost").unwrap(), stream)
            .await
            .unwrap();
        let (mut client, driver) = client::handshake(TokioIo::new(stream)).await.unwrap();
        let driver = tokio::spawn(driver);
        let response = client.send_request(request).await.unwrap();
        let status = response.status().as_u16();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        drop(client);
        let _ = driver.await;
        (status, body)
    }
}

#[tokio::test]
async fn signed_https_checks_scope_before_committing_to_broker() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = CertifiedIssuer::self_signed(ca_params, KeyPair::generate().unwrap()).unwrap();
    let server_key = KeyPair::generate().unwrap();
    let mut server_params = CertificateParams::new(vec!["localhost".into()]).unwrap();
    server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let server_cert = server_params.signed_by(&server_key, &ca).unwrap();
    fs::write(dir.path().join("server.pem"), server_cert.pem()).unwrap();
    fs::write(dir.path().join("server.key"), server_key.serialize_pem()).unwrap();

    let credential = sigv4::Credential {
        access_key: "MQXLOCALACCESS01".into(),
        secret_key: "local-test-only-secret-key".into(),
        session_token: Some("local-test-only-token".into()),
    };
    let config = dir.path().join("iot.json");
    fs::write(&config, json!({
        "endpoint_address": "localhost:443", "bind": addr,
        "certfile": "server.pem", "keyfile": "server.key",
        "region": "us-east-1", "account": "123456789012",
        "credentials": [{
            "access_key": credential.access_key, "secret_key": credential.secret_key,
            "session_token": credential.session_token,
            "allow": [
                { "action": "iot:DescribeEndpoint", "resource": "*" },
                { "action": "iot:GetRegistrationCode", "resource": "*" },
                { "action": "iot:CreateThing", "resource": "arn:aws:iot:us-east-1:123456789012:thing/demo" },
                { "action": "iot:CreateThing", "resource": "arn:aws:iot:us-east-1:123456789012:thing/billed" },
                { "action": "iot:CreateThing", "resource": "arn:aws:iot:us-east-1:123456789012:billinggroup/open" },
                { "action": "iot:CreateBillingGroup", "resource": "arn:aws:iot:us-east-1:123456789012:billinggroup/open" },
                { "action": "iot:CreateBillingGroup", "resource": "arn:aws:iot:us-east-1:123456789012:billinggroup/locked" },
                { "action": "iot:TagResource", "resource": "arn:aws:iot:us-east-1:123456789012:billinggroup/open" },
                { "action": "iot:AddThingToBillingGroup", "resource": "arn:aws:iot:us-east-1:123456789012:thing/demo" },
                { "action": "iot:AddThingToBillingGroup", "resource": "arn:aws:iot:us-east-1:123456789012:billinggroup/open" },
                { "action": "iot:RemoveThingFromBillingGroup", "resource": "arn:aws:iot:us-east-1:123456789012:thing/demo" },
                { "action": "iot:RemoveThingFromBillingGroup", "resource": "arn:aws:iot:us-east-1:123456789012:billinggroup/open" },
                { "action": "iot:ListThingsInBillingGroup", "resource": "arn:aws:iot:us-east-1:123456789012:billinggroup/open" },
                { "action": "iot:DescribeThing", "resource": "arn:aws:iot:us-east-1:123456789012:thing/demo" },
                { "action": "iot:Publish", "resource": "arn:aws:iot:us-east-1:123456789012:topic/demo/events" }
            ]
        }]
    }).to_string()).unwrap();
    let config = Config::load(&config, &[]).unwrap();
    let Some(ListenerAcceptor::Rustls(acceptor)) =
        acceptor_for(addr.port(), ListenerProtocol::HttpApi, &config.tls).unwrap()
    else {
        panic!("expected a TLS listener");
    };
    let endpoint = IotEndpoint {
        listener,
        acceptor,
        namespace: Arc::new(config.namespace),
        connectors: None,
        credentials_provider: None,
        https_domains: Vec::new(),
    };
    let certificate_work = endpoint.namespace.certificate_work.clone();
    let certificate_workers_busy = certificate_work
        .try_acquire_many(MAX_CERTIFICATE_WORK as u32)
        .unwrap();
    let broker = Broker::new(BrokerConfig {
        iot: Some(endpoint.namespace()),
        ..BrokerConfig::default()
    });
    let server = tokio::spawn(endpoint.run(broker, Arc::new(|| true)));
    let mut roots = RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();
    let tls = ClientConfig::builder_with_provider(aws_lc_rs::default_provider().into())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut client = Client {
        addr,
        authority: "localhost:8443".into(),
        tls: TlsConnector::from(Arc::new(tls)),
        credential,
    };

    let endpoint = "/endpoint?endpointType=iot%3AData-ATS";
    assert_eq!(
        client
            .send(client.signed(Method::GET, endpoint, "iot", b""))
            .await
            .0,
        403
    );
    client.authority = "localhost".into();
    let (status, body) = client
        .send(client.signed(Method::GET, endpoint, "iot", b""))
        .await;
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
        json!({"endpointAddress": "localhost:443"})
    );
    let registration = || client.signed(Method::GET, "/registrationcode", "iot", b"");
    assert_eq!(client.send(registration()).await.0, 429);
    drop(certificate_workers_busy);
    assert_eq!(client.send(registration()).await.0, 200);
    let jobs_endpoint = client.signed(Method::GET, "/endpoint?endpointType=iot%3AJobs", "iot", b"");
    assert_eq!(client.send(jobs_endpoint).await.0, 200);
    let credentials_endpoint = client.signed(
        Method::GET,
        "/endpoint?endpointType=iot%3ACredentialProvider",
        "iot",
        b"",
    );
    assert_eq!(client.send(credentials_endpoint).await.0, 400);
    let (status, _) = client
        .send(client.signed(Method::GET, endpoint, "iotdata", b""))
        .await;
    assert_eq!(status, 403);

    let describe = || client.signed(Method::GET, "/things/demo", "iot", b"");
    let mut edited_body = client.signed(Method::POST, "/things/demo", "iot", b"{}");
    *edited_body.body_mut() = Full::new(Bytes::from_static(b"{ }"));
    assert_eq!(client.send(edited_body).await.0, 403);
    assert_eq!(client.send(describe()).await.0, 404);
    let create = client.signed(Method::POST, "/things/demo", "iot", b"{}");
    assert_eq!(client.send(create).await.0, 200);
    let (status, body) = client.send(describe()).await;
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap()["thingName"],
        "demo"
    );
    let wrong_thing = client.signed(Method::GET, "/things/other", "iot", b"");
    assert_eq!(client.send(wrong_thing).await.0, 403);
    let publish = client.signed(
        Method::POST,
        "/topics/demo%2Fevents?qos=0",
        "iotdata",
        b"message",
    );
    assert_eq!(client.send(publish).await.0, 200);

    const ADD: &str = "/billing-groups/addThingToBillingGroup";
    const REMOVE: &str = "/billing-groups/removeThingFromBillingGroup";
    let tags = &br#"{"tags":[{"Key":"site","Value":"east"}]}"#[..];
    for (method, path, payload, status) in [
        (Method::POST, "/billing-groups/locked", tags, 403),
        (Method::POST, "/billing-groups/locked", b"{}", 200),
        (Method::POST, "/billing-groups/open", tags, 200),
        (Method::POST, "/things/billed", br#"{"billingGroupName":"locked"}"#, 403),
        (Method::POST, "/things/billed", br#"{"billingGroupName":"open"}"#, 200),
        (Method::POST, "/things/other", br#"{"billingGroupName":"open"}"#, 403),
        (Method::PUT, ADD, br#"{"thingName":"demo","billingGroupName":"locked"}"#, 403),
        (Method::PUT, ADD, br#"{"thingName":"billed","billingGroupName":"open"}"#, 403),
        (
            Method::PUT,
            ADD,
            br#"{"thingArn":"arn:aws:iot:us-east-1:123456789012:thing/demo","billingGroupName":"open"}"#,
            200,
        ),
        (Method::PUT, REMOVE, br#"{"thingName":"demo","billingGroupName":"locked"}"#, 403),
        (Method::PUT, REMOVE, br#"{"thingName":"billed","billingGroupName":"open"}"#, 403),
        (Method::PUT, REMOVE, br#"{"thingName":"demo","billingGroupName":"open"}"#, 200),
    ] {
        let (actual, body) = client.send(client.signed(method, path, "iot", payload)).await;
        assert_eq!(actual, status, "{path}: {body:?}");
    }
    let list = client.signed(Method::GET, "/billing-groups/open/things", "iot", b"");
    let (status, body) = client.send(list).await;
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
        json!({"things": ["billed"]})
    );

    server.abort();
}
