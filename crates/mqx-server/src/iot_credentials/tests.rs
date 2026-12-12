use std::{
    fs,
    sync::atomic::{AtomicUsize, Ordering},
};

use chrono::{TimeDelta, Utc};
use http_body_util::BodyExt;
use hyper::client::conn::http1 as client;
use mqx_broker::BrokerConfig;
use mqx_iot::{route_for_service, sigv4};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CertifiedIssuer, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use rustls::{
    ClientConfig, RootCertStore,
    crypto::aws_lc_rs,
    pki_types::{PrivatePkcs8KeyDer, ServerName},
};
use serde_json::{Value, json};
use tokio_rustls::TlsConnector;

use super::*;

const REGION: &str = "us-east-1";
const ACCOUNT: &str = "123456789012";
const ROLE: &str = "arn:aws:iam::111111111111:role/test/path/LocalOnly";
const ALIAS: &str = "fixture_@";
const TARGET: &str = "/role-aliases/fixture_%40/credentials";
const ACCESS: &str = "MQXFIXTUREONLY01";
const SECRET: &str = "loopback-sts-source-test-secret";
const SOURCE_TOKEN: &str = "sts-signer-in-memory-test-token";
const RETURNED_KEY: &str = "ASIAEXAMPLELOCAL0001";
const RETURNED_SECRET: &str = "fixture-returned-secret";
const RETURNED_TOKEN: &str = "fixture-returned&token";

fn authority(name: &str) -> CertifiedIssuer<'static, KeyPair> {
    let mut ca = CertificateParams::default();
    // A leaf is not self-issued; rcgen's default common name is the same for both.
    ca.distinguished_name.push(DnType::CommonName, name);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    CertifiedIssuer::self_signed(ca, KeyPair::generate().unwrap()).unwrap()
}

fn leaf(
    ca: &CertifiedIssuer<'_, KeyPair>,
    use_for: ExtendedKeyUsagePurpose,
) -> (Certificate, KeyPair) {
    let key = KeyPair::generate().unwrap();
    let mut parameters = CertificateParams::new(vec![
        "127.0.0.1".into(),
        "localhost".into(),
        "reserved.example.test".into(),
    ])
    .unwrap();
    parameters.extended_key_usages = vec![use_for];
    parameters.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    (parameters.signed_by(&key, ca).unwrap(), key)
}

fn tls_files(dir: &Path, stem: &str, ca: &CertifiedIssuer<'_, KeyPair>) -> TlsConfig {
    let (cert, key) = leaf(ca, ExtendedKeyUsagePurpose::ServerAuth);
    let certfile = dir.join(format!("{stem}.pem"));
    let keyfile = dir.join(format!("{stem}.key"));
    fs::write(&certfile, cert.pem()).unwrap();
    fs::write(&keyfile, key.serialize_pem()).unwrap();
    TlsConfig {
        certfile: Some(certfile),
        keyfile: Some(keyfile),
        ..TlsConfig::default()
    }
}

fn device_tls(
    ca: &CertifiedIssuer<'_, KeyPair>,
    device: Option<(&Certificate, &KeyPair)>,
    sni: bool,
) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();
    let config = ClientConfig::builder_with_provider(aws_lc_rs::default_provider().into())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots);
    let mut config = if let Some((cert, key)) = device {
        config
            .with_client_auth_cert(
                vec![cert.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap()
    } else {
        config.with_no_client_auth()
    };
    config.enable_sni = sni;
    TlsConnector::from(Arc::new(config))
}

async fn request(
    addr: SocketAddr,
    tls: &TlsConnector,
    uri: &str,
    headers: &[(&str, &str)],
) -> Result<(StatusCode, Bytes), ()> {
    request_with_server_name(addr, tls, "localhost", uri, headers).await
}

async fn request_with_server_name(
    addr: SocketAddr,
    tls: &TlsConnector,
    server_name: &'static str,
    uri: &str,
    headers: &[(&str, &str)],
) -> Result<(StatusCode, Bytes), ()> {
    let exchange = async {
        let connection = TcpStream::connect(addr).await.map_err(|_| ())?;
        let tls = tls
            .connect(ServerName::try_from(server_name).unwrap(), connection)
            .await
            .map_err(|_| ())?;
        let (mut client, connection) =
            client::handshake(TokioIo::new(tls)).await.map_err(|_| ())?;
        let host = format!("localhost:{}", addr.port());
        let request = headers
            .iter()
            .fold(Request::builder().uri(uri), |request, &(name, value)| {
                request.header(name, value)
            });
        let request = if headers.iter().any(|(name, _)| *name == "host") {
            request
        } else {
            request.header(header::HOST, host)
        };
        let send = async {
            let reply = client
                .send_request(request.body(Full::new(Bytes::new())).unwrap())
                .await
                .map_err(|_| ())?;
            assert_eq!(reply.headers()[header::CACHE_CONTROL], "no-store");
            let status = reply.status();
            Ok((
                status,
                reply
                    .into_body()
                    .collect()
                    .await
                    .map_err(|_| ())?
                    .to_bytes(),
            ))
        };
        tokio::pin!(send);
        tokio::select! {
            biased;
            result = &mut send => result,
            _ = connection => send.await,
        }
    };
    timeout(Duration::from_secs(3), exchange)
        .await
        .expect("loopback request timed out")
}

async fn control(
    broker: &Broker,
    method: &str,
    segments: &[&str],
    query: &[(&str, &str)],
    body: Value,
) -> Value {
    let path = segments
        .iter()
        .map(|s| (*s).into())
        .collect::<Vec<String>>();
    let action = route_for_service(method, &path, "iot").unwrap().into();
    let mut request = mqx_iot::Request {
        action,
        path,
        query: query
            .iter()
            .map(|&(key, value)| (key.into(), value.into()))
            .collect(),
        body: if body.is_null() {
            Vec::new()
        } else {
            serde_json::to_vec(&body).unwrap()
        },
        now: Utc::now().timestamp() as u64,
        nonce: [8; 16],
        region: REGION.into(),
        account: ACCOUNT.into(),
        mqtt: false,
    };
    mqx_iot::certificates::prepare(&mut request, None).unwrap();
    let response = broker.iot_request(request).await.unwrap();
    assert_eq!(response.status, 200, "{response:?}");
    if response.body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&response.body).unwrap()
    }
}

fn sts_config(origin: String) -> Value {
    json!({
        "origin": origin,
        "region": REGION,
        "ca_file": "sts-ca.pem",
        "credentials": {
            "access_key_id_env": "FIXTURE_ACCESS", "secret_access_key_env": "FIXTURE_SECRET",
            "session_token_env": "FIXTURE_TOKEN"
        },
        "roles": [{"role_alias": ALIAS, "role_arn": ROLE, "durations_seconds": [900]}],
    })
}

fn fixture_env(name: &str) -> Option<String> {
    match name {
        "FIXTURE_ACCESS" => Some(ACCESS.into()),
        "FIXTURE_SECRET" => Some(SECRET.into()),
        "FIXTURE_TOKEN" => Some(SOURCE_TOKEN.into()),
        _ => None,
    }
}

struct StsFixture {
    endpoint: SocketAddr,
    requests: AtomicUsize,
    mode: AtomicUsize,
}

impl StsFixture {
    async fn reply(&self, request: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
        let (parts, body) = request.into_parts();
        let body = body.collect().await.unwrap().to_bytes();
        assert_eq!(parts.method, Method::POST);
        assert_eq!(parts.uri.path(), "/");
        assert!(parts.uri.query().is_none());
        assert_eq!(parts.headers[header::HOST], self.endpoint.to_string());
        assert!(!parts.headers.contains_key(THING_HEADER));
        let source = sigv4::Credential {
            access_key: ACCESS.into(),
            secret_key: SECRET.into(),
            session_token: Some(SOURCE_TOKEN.into()),
        };
        assert!(
            sigv4::verify(
                &parts.method,
                &parts.uri,
                &parts.headers,
                &body,
                &source,
                Utc::now(),
                REGION,
                "sts"
            )
            .is_ok()
        );
        let mut fields = std::str::from_utf8(&body)
            .unwrap()
            .split('&')
            .map(|field| {
                let (key, value) = field.split_once('=').unwrap();
                (key, percent_decode_str(value).decode_utf8().unwrap())
            })
            .collect::<std::collections::BTreeMap<_, _>>();
        assert_eq!(fields.remove("Action").unwrap(), "AssumeRole");
        assert_eq!(fields.remove("Version").unwrap(), "2011-06-15");
        assert_eq!(fields.remove("RoleArn").unwrap(), ROLE);
        assert_eq!(fields.remove("DurationSeconds").unwrap(), "900");
        let session = fields.remove("RoleSessionName").unwrap();
        assert_eq!(session.len(), 41);
        assert!(
            session
                .strip_prefix("mqx-cert-")
                .unwrap()
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
        );
        assert!(fields.is_empty());
        let expiration = (Utc::now() + TimeDelta::seconds(899)).to_rfc3339();
        let mut response = Response::builder().header(header::CONTENT_TYPE, "text/xml");
        let success = format!(
            r#"<?xml version="1.0"?>
<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult>
<Credentials><AccessKeyId>{RETURNED_KEY}</AccessKeyId><SecretAccessKey>{RETURNED_SECRET}</SecretAccessKey>
<SessionToken>fixture-returned&amp;token</SessionToken><Expiration>{expiration}</Expiration></Credentials>
<AssumedRoleUser><Arn>arn:aws:sts::111111111111:assumed-role/LocalOnly/{session}</Arn></AssumedRoleUser>
</AssumeRoleResult><ResponseMetadata><RequestId>internal-id</RequestId></ResponseMetadata></AssumeRoleResponse>"#
        );
        let body = match self.mode.load(Ordering::SeqCst) {
            0 => success,
            1 => {
                response = response.status(302).header(
                    header::LOCATION,
                    format!("https://{}/private", self.endpoint),
                );
                success
            }
            2 => success.replace(
                "<?xml version=\"1.0\"?>",
                "<!DOCTYPE AssumeRoleResponse [<!ENTITY x SYSTEM 'file:///forbidden'>]>",
            ),
            3 => success.replace("assumed-role/LocalOnly/", "assumed-role/WrongRole/"),
            4 => success.replace(
                &expiration,
                &(Utc::now() + TimeDelta::seconds(3600)).to_rfc3339(),
            ),
            5 => success + &" ".repeat(64 * 1024),
            _ => unreachable!(),
        };
        Ok(response.body(Full::new(Bytes::from(body))).unwrap())
    }
}

async fn sts_loopback(dir: &Path) -> (Arc<StsFixture>, tokio::task::JoinHandle<()>) {
    let ca = authority("MQX STS fixture CA");
    fs::write(dir.join("sts-ca.pem"), ca.pem()).unwrap();
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = socket.local_addr().unwrap();
    let Some(ListenerAcceptor::Rustls(tls)) = acceptor_for(
        endpoint.port(),
        ListenerProtocol::HttpApi,
        &tls_files(dir, "sts", &ca),
    )
    .unwrap() else {
        panic!("expected STS fixture TLS");
    };
    let fixture = Arc::new(StsFixture {
        endpoint,
        requests: AtomicUsize::new(0),
        mode: AtomicUsize::new(0),
    });
    let service = fixture.clone();
    let task = tokio::spawn(async move {
        loop {
            let (stream, _) = socket.accept().await.unwrap();
            service.requests.fetch_add(1, Ordering::SeqCst);
            let Ok(tls) = tls.accept(stream).await else {
                continue;
            };
            let _ = http1::Builder::new()
                .keep_alive(false)
                .serve_connection(
                    TokioIo::new(tls),
                    service_fn(|request| service.reply(request)),
                )
                .await;
        }
    });
    (fixture, task)
}

#[tokio::test]
async fn credentials_exchange_requires_mtls_and_live_local_authorization_before_sts() {
    let folder = tempfile::tempdir().unwrap();
    let dir = folder.path();
    let ingress_ca = authority("MQX ingress fixture CA");
    let devices_ca = authority("MQX device fixture CA");
    let cert_ca_file = dir.join("devices.pem");
    fs::write(&cert_ca_file, devices_ca.pem()).unwrap();
    let (cert, key) = leaf(&devices_ca, ExtendedKeyUsagePurpose::ClientAuth);
    let device = device_tls(&ingress_ca, Some((&cert, &key)), true);
    let device_without_sni = device_tls(&ingress_ca, Some((&cert, &key)), false);
    let absent = device_tls(&ingress_ca, None, true);
    let (wrong_cert, wrong_key) = leaf(
        &authority("MQX untrusted fixture CA"),
        ExtendedKeyUsagePurpose::ClientAuth,
    );
    let untrusted = device_tls(&ingress_ca, Some((&wrong_cert, &wrong_key)), true);
    let (sts_fixture, sts_task) = sts_loopback(dir).await;
    let sts = sts::Client::load_with(
        serde_json::from_value(sts_config(format!("https://{}", sts_fixture.endpoint))).unwrap(),
        dir,
        fixture_env,
    )
    .unwrap();
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let mut tls = tls_files(dir, "ingress", &ingress_ca);
    tls.cafile = Some(cert_ca_file);
    tls.require_certificate = true;
    let config =
        Config::with_listener(addr, &format!("localhost:{}", addr.port()), &tls, sts).unwrap();
    let server = Listener {
        listener: socket,
        acceptor: config.acceptor,
        state: Arc::new(State {
            address: config.address,
            sts: config.sts,
        }),
    };
    let broker = Broker::new(BrokerConfig {
        iot: Some((REGION.into(), ACCOUNT.into())),
        ..BrokerConfig::default()
    });
    let credentials_task = tokio::spawn(server.run(broker.clone(), Arc::new(|| true)));
    let named = [(THING_HEADER, "meter")];
    let response = |status| assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        request(
            addr,
            &absent,
            TARGET,
            &[("x-forwarded-client-cert", "forwarded-cert")]
        )
        .await
        .is_err()
    );
    assert!(request(addr, &untrusted, TARGET, &[]).await.is_err());
    response(request(addr, &device, TARGET, &named).await.unwrap().0);
    let registered = control(
        &broker,
        "POST",
        &["certificate", "register-no-ca"],
        &[],
        json!({"certificatePem":cert.pem(), "status":"ACTIVE"}),
    )
    .await;
    let cert_arn = registered["certificateArn"].as_str().unwrap();
    let cert_id = registered["certificateId"].as_str().unwrap();
    control(
        &broker,
        "POST",
        &["role-aliases", ALIAS],
        &[],
        json!({"roleArn":ROLE, "credentialDurationSeconds":900}),
    )
    .await;
    control(
        &broker,
        "POST",
        &["role-aliases", "not-bound"],
        &[],
        json!({"roleArn":ROLE, "credentialDurationSeconds":900}),
    )
    .await;
    control(&broker, "POST", &["things", "meter"], &[], json!({})).await;
    control(&broker, "POST", &["things", "other"], &[], json!({})).await;
    control(
        &broker,
        "PUT",
        &["things", "meter", "principals"],
        &[("x-amzn-principal", cert_arn)],
        Value::Null,
    )
    .await;
    response(request(addr, &device, TARGET, &named).await.unwrap().0);
    let alias_arn = format!("arn:aws:iot:{REGION}:{ACCOUNT}:rolealias/{ALIAS}");
    let other_alias_arn = format!("arn:aws:iot:{REGION}:{ACCOUNT}:rolealias/not-bound");
    let policy = |effect| {
        json!({"Statement":{"Effect":effect,"Action":"iot:AssumeRoleWithCertificate","Resource":[alias_arn, other_alias_arn]}}).to_string()
    };
    control(
        &broker,
        "POST",
        &["policies", "allow"],
        &[],
        json!({"policyDocument":policy("Allow")}),
    )
    .await;
    control(
        &broker,
        "PUT",
        &["target-policies", "allow"],
        &[],
        json!({"target":cert_arn}),
    )
    .await;
    response(
        request(addr, &device_without_sni, TARGET, &named)
            .await
            .unwrap()
            .0,
    );
    assert!(
        request_with_server_name(addr, &device, "reserved.example.test", TARGET, &named)
            .await
            .is_err()
    );
    response(
        request(addr, &device, TARGET, &[(THING_HEADER, "other")])
            .await
            .unwrap()
            .0,
    );
    response(
        request(addr, &device, "/role-aliases/not-bound/credentials", &named)
            .await
            .unwrap()
            .0,
    );
    for (uri, headers) in [
        ("/role-aliases/fixture_%40%2F/credentials", &[][..]),
        (
            "/role-aliases/fixture_%40/credentials?sts=https://bad.example",
            &[][..],
        ),
        (TARGET, &[("host", "bad.example")][..]),
        (TARGET, &[("x-forwarded-host", "bad.example")][..]),
        (
            TARGET,
            &[(THING_HEADER, "meter"), (THING_HEADER, "other")][..],
        ),
    ] {
        assert_eq!(
            request(addr, &device, uri, headers).await.unwrap().0,
            StatusCode::BAD_REQUEST
        );
    }
    control(
        &broker,
        "PUT",
        &["role-aliases", ALIAS],
        &[],
        json!({"credentialDurationSeconds":1200}),
    )
    .await;
    response(request(addr, &device, TARGET, &named).await.unwrap().0);
    control(&broker, "PUT", &["role-aliases", ALIAS], &[], json!({"credentialDurationSeconds":900,"roleArn":"arn:aws:iam::111111111111:role/NotAllowed"})).await;
    response(request(addr, &device, TARGET, &named).await.unwrap().0);
    assert_eq!(sts_fixture.requests.load(Ordering::SeqCst), 0);
    control(
        &broker,
        "PUT",
        &["role-aliases", ALIAS],
        &[],
        json!({"roleArn":ROLE}),
    )
    .await;
    let (status, body) = request(addr, &device, TARGET, &named).await.unwrap();
    assert_eq!(status, StatusCode::OK);
    let reply: Value = serde_json::from_slice(&body).unwrap();
    let expiration = reply["credentials"]["expiration"].as_str().unwrap();
    assert!(chrono::DateTime::parse_from_rfc3339(expiration).unwrap() > Utc::now());
    assert_eq!(
        reply,
        json!({"credentials":{"accessKeyId":RETURNED_KEY,"secretAccessKey":RETURNED_SECRET,"sessionToken":RETURNED_TOKEN,"expiration":expiration}})
    );
    assert_eq!(
        request(addr, &device, TARGET, &[]).await.unwrap().0,
        StatusCode::OK
    );
    for mode in [1, 2, 3, 4, 5] {
        sts_fixture.mode.store(mode, Ordering::SeqCst);
        let (status, body) = request(addr, &device, TARGET, &named).await.unwrap();
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({"message":"STS credential exchange failed"})
        );
    }
    assert_eq!(
        sts_fixture.requests.load(Ordering::SeqCst),
        7,
        "redirect must not be followed"
    );
    control(&broker, "POST", &["thing-groups", "parent"], &[], json!({})).await;
    control(
        &broker,
        "POST",
        &["thing-groups", "child"],
        &[],
        json!({"parentGroupName":"parent"}),
    )
    .await;
    control(
        &broker,
        "PUT",
        &["thing-groups", "addThingToThingGroup"],
        &[],
        json!({"thingName":"meter", "thingGroupName":"child"}),
    )
    .await;
    control(
        &broker,
        "POST",
        &["policies", "deny"],
        &[],
        json!({"policyDocument":policy("Deny")}),
    )
    .await;
    control(
        &broker,
        "PUT",
        &["target-policies", "deny"],
        &[],
        json!({"target":format!("arn:aws:iot:{REGION}:{ACCOUNT}:thinggroup/parent")}),
    )
    .await;
    response(request(addr, &device, TARGET, &named).await.unwrap().0);
    response(request(addr, &device, TARGET, &[]).await.unwrap().0);
    control(
        &broker,
        "PUT",
        &["certificates", cert_id],
        &[("newStatus", "INACTIVE")],
        Value::Null,
    )
    .await;
    control(
        &broker,
        "PUT",
        &["thing-groups", "removeThingFromThingGroup"],
        &[],
        json!({"thingName":"meter", "thingGroupName":"child"}),
    )
    .await;
    response(request(addr, &device, TARGET, &named).await.unwrap().0);
    assert_eq!(sts_fixture.requests.load(Ordering::SeqCst), 7);
    credentials_task.abort();
    sts_task.abort();
}

#[test]
fn sts_rejects_caller_shaped_origins_before_loading_explicit_environment() {
    for origin in [
        "http://127.0.0.1:443",
        "https://user@127.0.0.1",
        "https://127.0.0.1/role-aliases/a/credentials",
        "https://127.0.0.1?role=abc",
        "https://127.0.0.1#fragment",
        "https://127.0.0.1:0",
    ] {
        let cfg = serde_json::from_value(sts_config(origin.into())).unwrap();
        assert!(
            sts::Client::load_with(cfg, Path::new("."), |_| panic!(
                "should reject before reading credentials"
            ))
            .is_err()
        );
    }
}

#[test]
fn sts_rejects_a_nul_in_the_ca_path() {
    let mut cfg = sts_config("https://127.0.0.1:9443".into());
    cfg["ca_file"] = json!("sts\0ca.pem");
    let cfg = serde_json::from_value(cfg).unwrap();
    assert!(matches!(
        sts::Client::load_with(cfg, Path::new("."), fixture_env),
        Err("Unable to load configured STS TLS CA file")
    ));
}

#[test]
fn credentials_host_accepts_the_default_https_port_spelling() {
    let implicit = "credentials.example.test";
    let explicit = "credentials.example.test:443";
    let dedicated = "credentials.example.test:9444";
    assert!(https_authority_matches(
        "CREDENTIALS.example.test:443",
        implicit
    ));
    assert!(https_authority_matches(
        "credentials.example.test",
        explicit
    ));
    assert!(https_authority_matches(
        "credentials.example.test:9444",
        dedicated
    ));
    assert!(!https_authority_matches(
        "credentials.example.test",
        dedicated
    ));
    assert!(!https_authority_matches(
        "credentials.example.test:9444:443",
        dedicated
    ));
    assert!(!https_authority_matches("other.example.test:443", implicit));
}
