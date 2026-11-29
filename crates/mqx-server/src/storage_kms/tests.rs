use std::{
    convert::Infallible,
    fs::{self, Permissions},
    future::Future,
    io,
    os::unix::fs::{PermissionsExt as _, symlink},
    path::Path,
    sync::Arc,
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use chrono::Utc;
use http_body_util::{BodyExt as _, Full};
use hyper::{Method, Response, StatusCode, header, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use mqx_atrest::DataKey;
use mqx_iot::sigv4::{self, Credential};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use rustls::{ServerConfig, pki_types::PrivateKeyDer};
use serde_json::{Value, json};
use tokio::{net::TcpListener, sync::Barrier, time::timeout};
use tokio_rustls::TlsAcceptor;

use super::{Config, transport::SigningCredentials};

const ARN: &str = "arn:aws:kms:us-east-1:123456789012:key/01234567-89ab-cdef-0123-456789abcdef";
const OTHER_KEY: &str =
    "arn:aws:kms:us-east-1:123456789013:key/01234567-89ab-cdef-0123-456789abcdef";
const REGION: &str = "us-east-1";
const PURPOSE: &str = "mqextended-storage-at-rest-v1";
const ALGORITHM: &str = "SYMMETRIC_DEFAULT";
const WRAPPED: &str = "b3BhcXVlIHdyYXBwZWQga2V5";

fn config_json(origin: &str, envelope_file: &Path) -> Value {
    json!({
        "key_arn": ARN,
        "region": REGION,
        "origin": origin,
        "envelope_file": envelope_file,
        "credentials": {
            "access_key_id_env": "KMS_TEST_ACCESS_KEY_ID",
            "secret_access_key_env": "KMS_TEST_SECRET_ACCESS_KEY",
            "session_token_env": "KMS_TEST_SESSION_TOKEN",
        },
    })
}

fn creds() -> io::Result<SigningCredentials> {
    Ok(SigningCredentials(Credential {
        access_key: "TESTACCESSKEY".into(),
        secret_key: "TESTSIGNINGSECRET".into(),
        session_token: Some("test-session-token+/=".into()),
    }))
}

fn unexpected_credentials() -> io::Result<SigningCredentials> {
    panic!("unsafe or missing envelope must be rejected before credentials or KMS")
}

#[test]
fn strict_offline_config() {
    let valid = config_json(
        "https://127.0.0.1:444/",
        Path::new("/missing/private/kms.json"),
    );
    let config: Config = serde_json::from_value(valid.clone()).unwrap();
    assert_eq!(config, config.clone());
    config.validate().unwrap();
    assert!(
        serde_json::from_value::<Config>(json!([
            ARN,
            REGION,
            "https://example.com",
            null,
            "/key.json",
            valid["credentials"]
        ]))
        .is_err()
    );
    for (field, replacement) in [
        ("origin", json!("http://example.com")),
        ("origin", json!("https://example.com/alternate")),
        ("origin", json!("https://example.com?redirect")),
        ("origin", json!("https://user@example.com")),
        ("origin", json!("https://example.com:0")),
        (
            "key_arn",
            json!("arn:aws:kms:us-east-1:123456789012:alias/broker"),
        ),
        ("key_arn", json!("not-an-arn")),
        ("region", json!("us-west-2")),
        ("envelope_file", json!("state/key.json")),
        ("envelope_file", json!("/state/../key.json")),
        ("envelope_file", json!("/state//key.json")),
        ("envelope_file", json!("/state/./key.json")),
        ("ca_file", json!("ca.pem")),
        (
            "credentials",
            json!({"access_key_id_env":"FOO", "secret_access_key_env":"FOO"}),
        ),
    ] {
        let mut invalid = valid.clone();
        invalid[field] = replacement;
        assert!(
            serde_json::from_value::<Config>(invalid)
                .unwrap()
                .validate()
                .is_err(),
            "{field}"
        );
    }
    for (field, replacement) in [
        ("unknown", json!(true)),
        ("credentials", json!(["FOO", "BAR", null])),
        (
            "credentials",
            json!({"access_key_id_env":"FOO", "secret_access_key_env":"BAR", "secret":"literal"}),
        ),
    ] {
        let mut invalid = valid.clone();
        invalid[field] = replacement;
        assert!(
            serde_json::from_value::<Config>(invalid).is_err(),
            "{field}"
        );
    }
}

fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

fn write_private(path: &Path, bytes: impl AsRef<[u8]>) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o600)).unwrap();
}

fn envelope(config: &Config, blob: &str) -> Value {
    json!({"version":1,"key_arn":ARN,"store":config.envelope_file,"ciphertext_blob":blob})
}

fn generation(key: u8, blob: &str) -> Value {
    json!({"KeyId": ARN, "Plaintext": STANDARD.encode([key;32]), "CiphertextBlob": blob})
}

fn decryption(key: u8) -> Value {
    json!({"KeyId": ARN, "Plaintext": STANDARD.encode([key;32]), "EncryptionAlgorithm": ALGORITHM})
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Operation {
    Generate,
    Decrypt,
}

struct Peer {
    listener: TcpListener,
    tls: TlsAcceptor,
    store: String,
}

impl Peer {
    async fn new(root: &Path, certificate_name: &str) -> (Self, Config) {
        let ca_file = root.join("root.pem");
        let mut ca = CertificateParams::default();
        ca.distinguished_name
            .push(rcgen::DnType::CommonName, "Storage KMS test root");
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = CertifiedIssuer::self_signed(ca, KeyPair::generate().unwrap()).unwrap();
        write_private(&ca_file, ca.pem());
        let key = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(vec![certificate_name.into()])
            .unwrap()
            .signed_by(&key, &ca)
            .unwrap();
        let server =
            ServerConfig::builder_with_provider(rustls::crypto::ring::default_provider().into())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![leaf.der().clone()],
                    PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
                )
                .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("https://{}", listener.local_addr().unwrap());
        let envelope_file = root.join("envelope.json");
        let mut cfg = config_json(&origin, &envelope_file);
        cfg["ca_file"] = json!(ca_file);
        let config = serde_json::from_value(cfg).unwrap();
        (
            Self {
                listener,
                tls: TlsAcceptor::from(Arc::new(server)),
                store: envelope_file.to_str().unwrap().into(),
            },
            config,
        )
    }

    async fn serve<F, Fut>(&self, reply: F)
    where
        F: Fn(Operation, Value) -> Fut,
        Fut: Future<Output = (StatusCode, Value)>,
    {
        let (stream, _) = self.listener.accept().await.unwrap();
        let stream = self.tls.accept(stream).await.unwrap();
        let authority = self.listener.local_addr().unwrap().to_string();
        let authority = &authority;
        let reply = &reply;
        // Some negative cases deliberately close after the HTTP headers.
        let _ = http1::Builder::new().keep_alive(false).serve_connection(
            TokioIo::new(stream),
            service_fn(move |request: hyper::Request<hyper::body::Incoming>| async move {
            let (parts, body) = request.into_parts();
            let body = body.collect().await.unwrap().to_bytes();
            assert_eq!(parts.method, Method::POST);
            assert_eq!(parts.uri.path_and_query().unwrap().as_str(), "/");
            assert_eq!(parts.headers[header::HOST], authority.as_str());
            assert_eq!(parts.headers[header::CONTENT_TYPE], "application/x-amz-json-1.1");
            let operation = match parts.headers["x-amz-target"].to_str().unwrap() {
                "TrentService.GenerateDataKey" => Operation::Generate,
                "TrentService.Decrypt" => Operation::Decrypt,
                other => panic!("unknown operation {other}"),
            };
            let auth = parts.headers[header::AUTHORIZATION].to_str().unwrap();
            assert!(auth.contains("SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-amz-target"));
            sigv4::verify(&parts.method, &parts.uri, &parts.headers, &body, &creds().unwrap().0,
                Utc::now(), REGION, "kms").unwrap();
            let request: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(request["KeyId"], ARN);
            assert_eq!(request["EncryptionContext"], json!({"purpose":PURPOSE,"store":self.store}));
            match operation {
                Operation::Generate => {
                    assert_eq!(request["KeySpec"], "AES_256");
                    assert_eq!(request.as_object().unwrap().len(), 3);
                }
                Operation::Decrypt => {
                    assert_eq!(request["EncryptionAlgorithm"], ALGORITHM);
                    assert!(!request["CiphertextBlob"].as_str().unwrap().is_empty());
                    assert_eq!(request.as_object().unwrap().len(), 4);
                }
            }
            let (status, response) = reply(operation, request).await;
            Ok::<_, Infallible>(Response::builder().status(status)
                .header(header::CONTENT_TYPE, "application/x-amz-json-1.1")
                .body(Full::new(Bytes::from(response.to_string()))).unwrap())
            }),
        ).await;
    }

    async fn exchange(
        &self,
        config: &Config,
        create: bool,
        expected: Operation,
        status: StatusCode,
        body: Value,
    ) -> io::Result<DataKey> {
        let (_, result) = timeout(Duration::from_secs(5), async {
            tokio::join!(
                self.serve(|operation, request| {
                    assert_eq!(operation, expected);
                    if operation == Operation::Decrypt {
                        assert_eq!(request["CiphertextBlob"], WRAPPED);
                    }
                    std::future::ready((status, body.clone()))
                }),
                config.unlock_using(create, creds)
            )
        })
        .await
        .unwrap();
        result
    }
}

#[tokio::test]
async fn generate_and_decrypt_through_signed_pinned_tls() {
    let root = private_dir();
    let (peer, config) = Peer::new(&root.path().canonicalize().unwrap(), "127.0.0.1").await;
    let missing = config
        .unlock_using(false, unexpected_credentials)
        .await
        .unwrap_err();
    assert_eq!(missing.kind(), io::ErrorKind::NotFound);
    let key = peer
        .exchange(
            &config,
            true,
            Operation::Generate,
            StatusCode::OK,
            generation(7, WRAPPED),
        )
        .await
        .unwrap();
    let sealed = key.seal(b"store", b"body").unwrap();
    drop(key);
    let bytes = fs::read(&config.envelope_file).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap(),
        envelope(&config, WRAPPED)
    );
    assert_eq!(
        fs::metadata(&config.envelope_file)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    for create in [true, false] {
        let key = peer
            .exchange(
                &config,
                create,
                Operation::Decrypt,
                StatusCode::OK,
                decryption(7),
            )
            .await
            .unwrap();
        assert_eq!(key.open(b"store", &sealed).unwrap(), b"body");
    }
    assert_eq!(fs::read(&config.envelope_file).unwrap(), bytes);
}

#[tokio::test]
async fn verification_and_kms_failures_deny_without_publishing() {
    let root = private_dir();
    let root = root.path().canonicalize().unwrap();
    let (peer, config) = Peer::new(&root, "wrong-name.example").await;
    let (_, denied) = timeout(Duration::from_secs(5), async {
        tokio::join!(
            async {
                let (stream, _) = peer.listener.accept().await.unwrap();
                assert!(peer.tls.accept(stream).await.is_err());
            },
            config.unlock_using(true, creds)
        )
    })
    .await
    .unwrap();
    assert_eq!(denied.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    assert!(!config.envelope_file.exists());
    drop(peer);

    let (peer, config) = Peer::new(&root, "127.0.0.1").await;
    let mut wrong_key = generation(7, WRAPPED);
    wrong_key["KeyId"] = json!(OTHER_KEY);
    let mut short_key = generation(7, WRAPPED);
    short_key["Plaintext"] = json!(STANDARD.encode([7; 31]));
    for (status, body) in [
        (StatusCode::OK, wrong_key),
        (StatusCode::OK, short_key),
        (StatusCode::OK, generation(7, &"A".repeat(20_000))),
        (StatusCode::TEMPORARY_REDIRECT, json!({})),
        (StatusCode::SERVICE_UNAVAILABLE, json!({})),
    ] {
        let error = peer
            .exchange(&config, true, Operation::Generate, status, body)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(!config.envelope_file.exists());
    }

    let bytes = envelope(&config, WRAPPED).to_string();
    write_private(&config.envelope_file, &bytes);
    let mut wrong_algorithm = decryption(7);
    wrong_algorithm["EncryptionAlgorithm"] = json!("RSAES_OAEP_SHA_256");
    assert_eq!(
        peer.exchange(
            &config,
            false,
            Operation::Decrypt,
            StatusCode::OK,
            wrong_algorithm
        )
        .await
        .unwrap_err()
        .kind(),
        io::ErrorKind::PermissionDenied
    );
    drop(peer);
    assert_eq!(
        config.unlock_using(false, creds).await.unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(fs::read_to_string(&config.envelope_file).unwrap(), bytes);
}

#[tokio::test]
async fn private_path_and_envelope_binding_are_checked_before_kms() {
    let root = private_dir();
    let root = root.path().canonicalize().unwrap();
    let config: Config = serde_json::from_value(config_json(
        "https://localhost:444",
        &root.join("envelope.json"),
    ))
    .unwrap();
    let path = &config.envelope_file;
    let mut mismatch = envelope(&config, WRAPPED);
    mismatch["store"] = json!("/other/key.json");
    write_private(path, mismatch.to_string());
    assert_eq!(
        config
            .unlock_using(true, unexpected_credentials)
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(fs::read_to_string(path).unwrap(), mismatch.to_string());
    fs::remove_file(path).unwrap();
    let other = root.join("other.json");
    write_private(&other, envelope(&config, WRAPPED).to_string());
    symlink(&other, path).unwrap();
    assert_eq!(
        config
            .unlock_using(true, unexpected_credentials)
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    fs::remove_file(path).unwrap();
    fs::hard_link(other, path).unwrap();
    assert_eq!(
        config
            .unlock_using(true, unexpected_credentials)
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    fs::remove_file(path).unwrap();
    write_private(path, envelope(&config, WRAPPED).to_string());
    fs::set_permissions(path, Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        config
            .unlock_using(true, unexpected_credentials)
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    let alias = root.join("symlink");
    symlink(&root, &alias).unwrap();
    let mut config = config;
    config.envelope_file = alias.join("other.json");
    assert_eq!(
        config
            .unlock_using(true, unexpected_credentials)
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
}

#[tokio::test]
async fn replacement_during_decrypt_is_not_accepted() {
    let root = private_dir();
    let (peer, config) = Peer::new(&root.path().canonicalize().unwrap(), "127.0.0.1").await;
    let original = envelope(&config, WRAPPED).to_string();
    write_private(&config.envelope_file, &original);
    let replacement = config.envelope_file.with_extension("replacement");
    write_private(&replacement, &original);

    let (_, result) = timeout(Duration::from_secs(5), async {
        tokio::join!(
            peer.serve(|operation, _| {
                assert_eq!(operation, Operation::Decrypt);
                fs::rename(&replacement, &config.envelope_file).unwrap();
                std::future::ready((StatusCode::OK, decryption(7)))
            }),
            config.unlock_using(false, creds),
        )
    })
    .await
    .unwrap();
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(fs::read_to_string(&config.envelope_file).unwrap(), original);
}

#[tokio::test]
async fn simultaneous_bootstrap_loads_only_the_published_key() {
    let root = private_dir();
    let (peer, config) = Peer::new(&root.path().canonicalize().unwrap(), "127.0.0.1").await;
    let barrier = Barrier::new(2);
    let replies = async {
        let generate = |expected: u8, blob: &'static str| {
            let peer = &peer;
            let barrier = &barrier;
            async move {
                peer.serve(move |operation, _| async move {
                    assert_eq!(operation, Operation::Generate);
                    barrier.wait().await;
                    (StatusCode::OK, generation(expected, blob))
                })
                .await;
            }
        };
        tokio::join!(generate(11, "AA=="), generate(22, "AQ=="));
        peer.serve(|operation, request| async move {
            assert_eq!(operation, Operation::Decrypt);
            let key = match request["CiphertextBlob"].as_str().unwrap() {
                "AA==" => 11,
                "AQ==" => 22,
                blob => panic!("unknown ciphertext {blob}"),
            };
            (StatusCode::OK, decryption(key))
        })
        .await;
    };
    let (_, a, b) = timeout(Duration::from_secs(5), async {
        tokio::join!(
            replies,
            config.unlock_using(true, creds),
            config.unlock_using(true, creds)
        )
    })
    .await
    .unwrap();
    let sealed = a.unwrap().seal(b"race", b"winner").unwrap();
    assert_eq!(b.unwrap().open(b"race", &sealed).unwrap(), b"winner");
    assert_eq!(
        fs::read_dir(config.envelope_file.parent().unwrap())
            .unwrap()
            .count(),
        2
    );
}
