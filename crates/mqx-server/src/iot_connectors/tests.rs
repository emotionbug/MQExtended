mod extended;

use std::{convert::Infallible, net::Ipv4Addr, path::PathBuf, pin::Pin, time::Duration};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{
    Method, Response, StatusCode, body::Incoming, header, http::request::Parts,
    server::conn::http1, service::service_fn,
};
use hyper_util::rt::TokioIo;
use mqx_iot::sigv4::{Credential, verify};
use openssl::{
    pkey::PKey,
    ssl::{NameType, Ssl, SslAcceptor, SslMethod},
    x509::X509,
};
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio_openssl::SslStream;

use super::{ConnectorConfig, Connectors, DeliveryError, Dispatch};

const REGION: &str = "us-east-1";
const ROLE: &str = "arn:aws:iam::123456789012:role/IoTDelivery";
const QUEUE: &str = "https://sqs.us-east-1.amazonaws.com/123456789012/queue_1";
const TOPIC: &str = "arn:aws:sns:us-east-1:123456789012:events";
const FUNCTION: &str = "arn:aws:lambda:us-east-1:123456789012:function:HandleEvent:current";
const ACCESS: &str = "TESTACCESS";
const SECRET: &str = "test-secret-key";
const TOKEN: &str = "test-session-token";

pub(crate) struct Capture {
    _directory: tempfile::TempDir,
    ca_file: PathBuf,
    listener: TcpListener,
    acceptor: SslAcceptor,
}

pub(crate) struct Captured {
    pub(crate) parts: Parts,
    pub(crate) body: Bytes,
    sni: Option<String>,
}

impl Capture {
    pub(crate) async fn new(names: &[&str]) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let ca_file = directory.path().join("ca.pem");
        let names = names.iter().map(ToString::to_string).collect::<Vec<_>>();
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(names).unwrap();
        std::fs::write(&ca_file, cert.pem()).unwrap();
        let cert = X509::from_der(cert.der().as_ref()).unwrap();
        let key = PKey::private_key_from_pem(signing_key.serialize_pem().as_bytes()).unwrap();
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
        acceptor.set_certificate(&cert).unwrap();
        acceptor.set_private_key(&key).unwrap();
        acceptor.check_private_key().unwrap();
        Self {
            _directory: directory,
            ca_file,
            listener: TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap(),
            acceptor: acceptor.build(),
        }
    }

    async fn stream(&self) -> SslStream<TcpStream> {
        let (stream, _) = self.listener.accept().await.unwrap();
        let ssl = Ssl::new(self.acceptor.context()).unwrap();
        SslStream::new(ssl, stream).unwrap()
    }

    async fn take(&self, status: StatusCode, location: Option<&str>) -> Captured {
        self.reply(status, location, b"").await
    }

    pub(crate) async fn reply(
        &self,
        status: StatusCode,
        location: Option<&str>,
        reply: &'static [u8],
    ) -> Captured {
        let mut stream = self.stream().await;
        Pin::new(&mut stream).accept().await.unwrap();
        let sni = stream
            .ssl()
            .servername(NameType::HOST_NAME)
            .map(str::to_owned);
        let saved = std::cell::RefCell::new(None);
        let handler = service_fn(|request: hyper::Request<Incoming>| {
            let saved = &saved;
            async move {
                let (parts, body) = request.into_parts();
                let body = body.collect().await.unwrap().to_bytes();
                saved.replace(Some((parts, body)));
                let mut response = Response::builder().status(status);
                if let Some(location) = location {
                    response = response.header(header::LOCATION, location);
                }
                Ok::<_, Infallible>(response.body(Full::new(Bytes::from_static(reply))).unwrap())
            }
        });
        let _ = http1::Builder::new()
            .serve_connection(TokioIo::new(stream), handler)
            .await;
        let (parts, body) = saved.into_inner().unwrap();
        Captured { parts, body, sni }
    }

    pub(crate) fn aws_binding(&self, mut scope: Value) -> Value {
        scope["region"] = json!(REGION);
        scope["credentials"] = credentials();
        scope["ca_file"] = json!(self.ca_file);
        scope["connect_loopback"] = json!(self.listener.local_addr().unwrap().to_string());
        scope
    }

    fn url(&self) -> String {
        format!(
            "https://{}/webhook?source=test%20event",
            self.listener.local_addr().unwrap()
        )
    }

    async fn exchange(
        &self,
        connectors: &Connectors,
        action: Value,
        payload: &[u8],
        status: StatusCode,
        location: Option<&str>,
    ) -> (Result<(), DeliveryError>, Captured) {
        tokio::time::timeout(Duration::from_secs(8), async {
            tokio::join!(
                connectors.deliver(dispatch(action, payload)),
                self.take(status, location)
            )
        })
        .await
        .unwrap()
    }
}

fn credentials() -> Value {
    json!({"access_key_id": ACCESS, "secret_access_key": SECRET, "session_token": TOKEN})
}

fn config(bindings: Value) -> ConnectorConfig {
    serde_json::from_value(json!({"bindings": bindings})).unwrap()
}

fn dispatch(action: Value, payload: &[u8]) -> Dispatch {
    Dispatch {
        rule: "capture".into(),
        action,
        payload: payload.to_vec(),
        processed_at_ms: 1700000000123,
        destination_generation: None,
    }
}

fn s3(key: &str) -> Value {
    json!({"s3":{"bucketName":"test-bucket","roleArn": ROLE,"key":key}})
}

fn signed(capture: &Captured, service: &str) {
    let host = format!("{service}.{REGION}.amazonaws.com");
    signed_at(capture, service, &host);
}

pub(crate) fn signed_at(capture: &Captured, service: &str, host: &str) {
    assert_eq!(capture.parts.headers[header::HOST], host);
    assert_eq!(capture.sni.as_deref(), Some(host));
    assert_eq!(capture.parts.headers["x-amz-security-token"], TOKEN);
    verify(
        &capture.parts.method,
        &capture.parts.uri,
        &capture.parts.headers,
        &capture.body,
        &Credential {
            access_key: ACCESS.into(),
            secret_key: SECRET.into(),
            session_token: Some(TOKEN.into()),
        },
        chrono::Utc::now(),
        REGION,
        service,
    )
    .unwrap();
}

#[tokio::test]
async fn aws_operations_deliver_real_wire_requests_only_to_the_loopback_capture() {
    let capture = Capture::new(&[
        "s3.us-east-1.amazonaws.com",
        "sqs.us-east-1.amazonaws.com",
        "sns.us-east-1.amazonaws.com",
        "lambda.us-east-1.amazonaws.com",
    ])
    .await;
    let connectors = Connectors::new(config(json!([
        capture.aws_binding(json!({
            "service":"s3", "role_arn":ROLE, "bucket":"test-bucket", "account":"123456789012",
            "key_prefix":"events/", "allowed_canned_acls":["bucket-owner-full-control"]
        })),
        capture.aws_binding(json!({"service":"sqs","role_arn":ROLE,"queue_url":QUEUE})),
        capture.aws_binding(json!({"service":"sns","role_arn":ROLE,"topic_arn":TOPIC})),
        capture.aws_binding(json!({"service":"lambda","function_arn":FUNCTION})),
    ])))
    .unwrap();

    let mut action = s3("events/file +🚀.json");
    action["s3"]["cannedAcl"] = json!("bucket-owner-full-control");
    let (result, request) = capture
        .exchange(&connectors, action, b"\0object", StatusCode::OK, None)
        .await;
    result.unwrap();
    assert_eq!(request.parts.method, Method::PUT);
    assert_eq!(
        request.parts.uri.path(),
        "/test-bucket/events/file%20%2B%F0%9F%9A%80.json"
    );
    assert_eq!(
        request.parts.headers["x-amz-expected-bucket-owner"],
        "123456789012"
    );
    assert_eq!(
        request.parts.headers["x-amz-acl"],
        "bucket-owner-full-control"
    );
    assert_eq!(&request.body[..], b"\0object");
    signed(&request, "s3");

    let action = json!({"sqs":{"queueUrl":QUEUE,"roleArn":ROLE,"useBase64":true}});
    let (result, request) = capture
        .exchange(&connectors, action, b"\xff\0", StatusCode::OK, None)
        .await;
    result.unwrap();
    assert_eq!(request.parts.method, Method::POST);
    assert_eq!(request.parts.uri.path(), "/");
    assert_eq!(
        request.parts.headers[header::CONTENT_TYPE],
        "application/x-amz-json-1.0"
    );
    assert_eq!(
        request.parts.headers["x-amz-target"],
        "AmazonSQS.SendMessage"
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&request.body).unwrap(),
        json!({
            "QueueUrl":QUEUE,"MessageBody":"/wA="
        })
    );
    signed(&request, "sqs");

    let action = json!({"sns":{"targetArn":TOPIC,"roleArn":ROLE,"messageFormat":"JSON"}});
    let (result, request) = capture
        .exchange(
            &connectors,
            action,
            br#"{"default":"A + B"}"#,
            StatusCode::OK,
            None,
        )
        .await;
    result.unwrap();
    assert_eq!(request.parts.method, Method::POST);
    assert_eq!(request.parts.uri.path(), "/");
    assert_eq!(&request.body[..], b"Action=Publish&Version=2010-03-31&MessageStructure=json&TopicArn=arn%3Aaws%3Asns%3Aus-east-1%3A123456789012%3Aevents&Message=%7B%22default%22%3A%22A%20%2B%20B%22%7D");
    signed(&request, "sns");

    let action = json!({"lambda":{"functionArn":FUNCTION}});
    let (result, request) = capture
        .exchange(&connectors, action, b"{}", StatusCode::ACCEPTED, None)
        .await;
    result.unwrap();
    assert_eq!(request.parts.method, Method::POST);
    assert_eq!(
        request.parts.uri.path(),
        "/2015-03-31/functions/arn%3Aaws%3Alambda%3Aus-east-1%3A123456789012%3Afunction%3AHandleEvent%3Acurrent/invocations"
    );
    assert_eq!(request.parts.headers["x-amz-invocation-type"], "Event");
    assert_eq!(&request.body[..], b"{}");
    signed(&request, "lambda");
}

#[tokio::test]
async fn sns_query_throttling_is_retryable_but_validation_errors_are_permanent() {
    let capture = Capture::new(&["sns.us-east-1.amazonaws.com"]).await;
    let connectors =
        Connectors::new(config(json!([capture.aws_binding(
            json!({"service":"sns","role_arn":ROLE,"topic_arn":TOPIC})
        ),])))
        .unwrap();
    let action = json!({"sns":{"targetArn":TOPIC,"roleArn":ROLE}});
    for (body, retryable) in [
        (
            br#"<ErrorResponse xmlns="https://sns.amazonaws.com/doc/2010-03-31/"><Error><Code>KMSThrottling</Code><Message>Retry later</Message></Error></ErrorResponse>"#.as_slice(),
            true,
        ),
        (
            br#"<ErrorResponse xmlns="https://sns.amazonaws.com/doc/2010-03-31/"><Error><Code>InvalidParameter</Code><Message>Invalid message</Message></Error></ErrorResponse>"#.as_slice(),
            false,
        ),
    ] {
        let (result, request) = tokio::time::timeout(Duration::from_secs(8), async {
            tokio::join!(
                connectors.deliver(dispatch(action.clone(), b"sample")),
                capture.reply(StatusCode::BAD_REQUEST, None, body),
            )
        })
        .await
        .unwrap();
        signed(&request, "sns");
        assert!(matches!(
            result,
            Err(DeliveryError::Status { status: 400, retryable: actual }) if actual == retryable
        ));
    }
}

#[tokio::test]
async fn approved_webhook_keeps_exact_target_and_does_not_follow_redirects() {
    let capture = Capture::new(&["127.0.0.1"]).await;
    let redirect_target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let redirect_url = format!("http://{}/no", redirect_target.local_addr().unwrap());
    let url = capture.url();
    let connectors = Connectors::new(config(json!([
        {"service":"http", "url":url, "ca_file":capture.ca_file}
    ])))
    .unwrap();
    let (result, request) = capture
        .exchange(
            &connectors,
            json!({"http":{"url":url}}),
            b"{}",
            StatusCode::TEMPORARY_REDIRECT,
            Some(&redirect_url),
        )
        .await;
    assert!(result.unwrap_err().is_permanent());
    assert_eq!(request.parts.method, Method::POST);
    assert_eq!(
        request.parts.uri.path_and_query().unwrap().as_str(),
        "/webhook?source=test%20event"
    );
    assert_eq!(
        request.parts.headers[header::CONTENT_TYPE],
        "application/json"
    );
    assert_eq!(&request.body[..], b"{}");
    assert!(!request.parts.headers.contains_key(header::AUTHORIZATION));
    assert!(
        tokio::time::timeout(Duration::from_millis(50), redirect_target.accept())
            .await
            .is_err()
    );
    assert!(matches!(
        connectors
            .deliver(dispatch(
                json!({"http":{"url":format!("{url}&extra=1")}}),
                b"{}",
            ))
            .await,
        Err(DeliveryError::NotApproved)
    ));
    let (result, request) = capture
        .exchange(
            &connectors,
            json!({"http":{"url":url}}),
            b"\xff",
            StatusCode::SERVICE_UNAVAILABLE,
            None,
        )
        .await;
    assert!(!result.unwrap_err().is_permanent());
    assert_eq!(
        request.parts.headers[header::CONTENT_TYPE],
        "application/octet-stream"
    );
    assert_eq!(&request.body[..], b"\xff");
}

#[tokio::test]
async fn trusted_certificate_for_another_name_cannot_receive_aws_requests() {
    let capture = Capture::new(&["localhost"]).await;
    let connectors =
        Connectors::new(config(json!([capture.aws_binding(
            json!({"service":"sqs","role_arn":ROLE,"queue_url":QUEUE})
        ),])))
        .unwrap();
    let result = tokio::time::timeout(Duration::from_secs(8), async {
        tokio::join!(
            connectors.deliver(dispatch(
                json!({"sqs":{"queueUrl":QUEUE,"roleArn":ROLE}}),
                b"event"
            )),
            async { Pin::new(&mut capture.stream().await).accept().await },
        )
    })
    .await
    .unwrap();
    assert!(matches!(result.0, Err(DeliveryError::Verify)));
    assert!(result.1.is_err());
}

#[tokio::test]
async fn payload_cap_is_permanent_and_stalled_tls_respects_the_deadline() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let url = format!("https://{}/", listener.local_addr().unwrap());
    let connectors = Connectors::new(
        serde_json::from_value(json!({
            "timeout_ms": 200,
            "max_payload_bytes": 4,
            "bindings": [{"service": "http", "url": url}]
        }))
        .unwrap(),
    )
    .unwrap();
    let action = json!({"http":{"url":url}});
    assert!(matches!(
        connectors.deliver(dispatch(action.clone(), b"12345")).await,
        Err(DeliveryError::Payload)
    ));
    // The listener never speaks TLS.
    let error = connectors
        .deliver(dispatch(action, b"1234"))
        .await
        .unwrap_err();
    assert!(matches!(error, DeliveryError::Timeout));
    assert!(!error.is_permanent());
}

#[tokio::test]
async fn http_gate_and_leaf_pin_are_checked_before_sending_http_bytes() {
    use openssl::hash::MessageDigest;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::AsyncReadExt;

    let capture = Capture::new(&["127.0.0.1"]).await;
    let url = capture.url();
    let connectors = Connectors::new(config(json!([
        {"service":"http","url":url,"ca_file":capture.ca_file}
    ])))
    .unwrap();
    let pem = std::fs::read(&capture.ca_file).unwrap();
    let digest = X509::from_pem(&pem)
        .unwrap()
        .digest(MessageDigest::sha256())
        .unwrap();
    let pin: [u8; 32] = digest.as_ref().try_into().unwrap();
    let confirmation = format!(
        "https://{}/webhook/",
        capture.listener.local_addr().unwrap()
    );
    let action = json!({"http":{"url":url,"confirmationUrl":confirmation}});
    for (candidate, pin_matches) in [([0_u8; 32], false), (pin, true)] {
        let ran = AtomicBool::new(false);
        let gate = || {
            ran.store(true, Ordering::Relaxed);
            false
        };
        let (result, read) = tokio::time::timeout(Duration::from_secs(8), async {
            tokio::join!(
                connectors.deliver_guarded(dispatch(action.clone(), b"{}"), gate, Some(candidate)),
                async {
                    let mut remote = capture.stream().await;
                    Pin::new(&mut remote).accept().await.unwrap();
                    remote.read(&mut [0_u8; 1]).await
                },
            )
        })
        .await
        .unwrap();
        assert!(!read.is_ok_and(|count| count != 0));
        assert_eq!(ran.load(Ordering::Relaxed), pin_matches);
        if pin_matches {
            assert!(matches!(result, Err(DeliveryError::NotApproved)));
        } else {
            assert!(matches!(result, Err(DeliveryError::Verify)));
        }
    }
    let (result, request) = tokio::time::timeout(Duration::from_secs(8), async {
        tokio::join!(
            connectors.deliver_guarded(dispatch(action, b"{}"), || true, Some(pin)),
            capture.take(StatusCode::OK, None),
        )
    })
    .await
    .unwrap();
    result.unwrap();
    assert_eq!(request.parts.uri.path(), "/webhook");
}

#[tokio::test]
async fn denial_happens_before_connecting_and_errors_do_not_contain_secrets() {
    let connectors = Connectors::new(ConnectorConfig::default()).unwrap();
    assert!(matches!(
        connectors.deliver(dispatch(s3("events/ok"), b"a")).await,
        Err(DeliveryError::NotApproved)
    ));
    let config = config(json!([{
        "service":"s3", "role_arn":ROLE, "region":REGION, "bucket":"test-bucket", "account":"123456789012",
        "key_prefix":"events/", "credentials":credentials(), "connect_loopback":"127.0.0.1:1"
    }]));
    let debug = format!("{config:?}");
    for value in [ACCESS, SECRET, TOKEN, ROLE, "test-bucket"] {
        assert!(!debug.contains(value));
    }
    let connectors = Connectors::new(config).unwrap();
    for key in [
        "events/../elsewhere",
        "events/%2E%2E/file",
        "events2/file",
        "events//file",
    ] {
        assert!(matches!(
            connectors.deliver(dispatch(s3(key), b"a")).await,
            Err(DeliveryError::NotApproved)
        ));
    }
    let mut action = s3("events/ok");
    action["s3"]["cannedAcl"] = json!("public-read");
    assert!(matches!(
        connectors.deliver(dispatch(action, b"a")).await,
        Err(DeliveryError::NotApproved)
    ));
    let mut action = s3("events/ok");
    action["s3"]["roleArn"] = json!("arn:aws:iam::999999999999:role/IoTDelivery");
    assert!(matches!(
        connectors.deliver(dispatch(action, b"a")).await,
        Err(DeliveryError::NotApproved)
    ));
}

#[test]
fn connector_binding_index_preserves_exact_selector_matching() {
    use super::{Service, find_binding};

    let urls = [
        "https://localhost/webhook/z",
        "https://localhost/webhook/a",
        "https://localhost/webhook",
    ];
    let bindings: Vec<_> = urls
        .into_iter()
        .map(|url| json!({"service":"http", "url":url}))
        .collect();
    let connectors = Connectors::new(config(json!(bindings))).unwrap();
    assert_eq!(connectors.bindings.len(), urls.len());
    for url in urls.into_iter().chain(["https://localhost/webhook/b"]) {
        let selector = (Service::Http, None, url, None);
        assert_eq!(
            find_binding(&connectors.bindings, selector).map(|binding| binding.selector().2),
            urls.into_iter().find(|&approved| approved == url),
        );
    }
    assert!(matches!(
        Connectors::new(config(json!([bindings[0], bindings[1], bindings[0]]))),
        Err(DeliveryError::Configuration("duplicate binding selector"))
    ));
}

#[test]
fn connector_rejects_a_nul_in_the_ca_path() {
    assert!(matches!(
        Connectors::new(config(json!([{
            "service":"http", "url":"https://localhost/webhook", "ca_file":"bad\0ca.pem"
        }]))),
        Err(DeliveryError::Configuration(
            "unable to configure connector TLS trust"
        ))
    ));
}

#[test]
fn configuration_rejects_unapproved_authority_other_accounts_and_path_aliases() {
    for url in [
        "http://localhost/ok",
        "https://root@localhost/ok",
        "https://localhost:0/ok",
        "https://localhost//ok",
        "https://localhost/../ok",
        "https://localhost/%2e%2e/ok",
        "https://localhost/ok#fragment",
    ] {
        assert!(matches!(
            Connectors::new(config(json!([{"service":"http","url":url}]))),
            Err(DeliveryError::Configuration(_))
        ));
    }
    for queue in [
        "https://sqs.us-west-2.amazonaws.com/123456789012/queue",
        "https://sqs.us-east-1.amazonaws.com/999999999999/queue",
        "https://sqs.us-east-1.amazonaws.com.evil.test/123456789012/queue",
        "https://sqs.us-east-1.amazonaws.com/123456789012/queue.fifo",
    ] {
        assert!(matches!(
            Connectors::new(config(json!([{
                "service":"sqs","queue_url":queue,"role_arn":ROLE,"region":REGION,"credentials":credentials()
            }]))),
            Err(DeliveryError::Configuration(_))
        ));
    }
    assert!(matches!(
        Connectors::new(config(json!([{
            "service":"sqs", "queue_url":QUEUE, "role_arn":ROLE, "region":REGION,
            "credentials":credentials(), "connect_loopback":"192.0.2.1:443"
        }]))),
        Err(DeliveryError::Configuration(_))
    ));
}
