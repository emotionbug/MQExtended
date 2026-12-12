use std::{convert::Infallible, net::Ipv4Addr};

use hyper::{body::Incoming, server::conn::http1 as server_http1, service::service_fn};
use rcgen::{CertifiedKey, generate_simple_self_signed};
use rustls::{ServerConfig, crypto::aws_lc_rs, pki_types::PrivateKeyDer};
use serde_json::json;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use super::*;

const ACCOUNT: &str = "123456789012";
const DOWNLINK: &str = "iotwireless:SendDataToWirelessDevice";
const POSITION: &str = "iotwireless:UpdateResourcePosition";
const UNTAG: &str = "iotdeviceadvisor:UntagResource";
const ENDPOINT: &str = "iotdeviceadvisor:GetEndpoint";
const TIMESTAMP: &str = "2026-01-02T03:04:05Z";
const DOWNLINK_URI: &str = "/wireless-devices/eui%3Aabcd/data";
const POSITION_URI: &str =
    "/resource-positions/90d94f3e-688e-4bc9-b5db-f101e44ca215?resourceType=WirelessDevice";
const UNTAG_URI: &str = "/tags/arn%3Aaws%3Aiotdeviceadvisor%3Aeu-west-1%3A123456789012%3Asuitedefinition%2F1f5b13f3-02d5-4bcc-9d5c-1da2475ff1b0?tagKeys=b%2C2&tagKeys=a%20%2B%26";
const ENDPOINT_URI: &str = "/endpoint?authenticationMethod=X509ClientCertificate&thingArn=arn%3Aaws%3Aiot%3Aeu-west-1%3A123456789012%3Athing%2FMyThing";
const DOWNLINK_BODY: &[u8] = br#"{"TransmitMode": 0, "PayloadData": "aGVsbG8="}"#;
const POSITION_BODY: &[u8] = br#"{"type":"Point","coordinates":[10.5,20.5]}"#;

fn outbound_credential() -> Credential {
    Credential {
        access_key: "PROVIDERKEY123".into(),
        secret_key: "provider-test-secret".into(),
        session_token: Some("provider-test-token".into()),
    }
}

fn provider_config(
    origin: &str,
    region: &str,
    ca_file: Option<PathBuf>,
    actions: &[&str],
) -> ProviderConfig {
    ProviderConfig {
        origin: origin.into(),
        region: region.into(),
        credentials: outbound_credential(),
        operations: actions.iter().map(|action| (*action).into()).collect(),
        account_grants: BTreeMap::from([(
            ACCOUNT.into(),
            actions.iter().map(|action| (*action).into()).collect(),
        )]),
        ca_file,
    }
}

fn local_signature(
    method: &Method,
    uri: &Uri,
    service: &str,
    body: &[u8],
    content_type: Option<&'static str>,
) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(header::HOST, HeaderValue::from_static("local.example.test"));
    headers.insert(
        header::COOKIE,
        HeaderValue::from_static("local-cookie=secret"),
    );
    headers.insert(
        "x-amz-principal",
        HeaderValue::from_static("local-principal"),
    );
    headers.insert(
        "x-forwarded-host",
        HeaderValue::from_static("injected.example.test"),
    );
    if let Some(content_type) = content_type {
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    }
    let credential = Credential {
        access_key: "LOCALKEY123".into(),
        secret_key: "local-test-secret".into(),
        session_token: Some("local-test-token".into()),
    };
    let now = TIMESTAMP.parse().unwrap();
    sigv4::sign(
        method,
        uri,
        &mut headers,
        body,
        &credential,
        now,
        "us-east-1",
        service,
    )
    .unwrap();
    sigv4::verify(
        method,
        uri,
        &headers,
        body,
        &credential,
        now,
        "us-east-1",
        service,
    )
    .unwrap();
    headers
}

#[test]
fn wire_targets_and_signatures_match_offline_botocore_model() {
    let providers = Providers::from_config(ProvidersConfig {
        wireless: Some(provider_config(
            "https://wire.example.test",
            "us-west-2",
            None,
            &[DOWNLINK, POSITION],
        )),
        device_advisor: Some(provider_config(
            "https://advisor.example.test",
            "eu-west-1",
            None,
            &[UNTAG, ENDPOINT],
        )),
    })
    .unwrap();
    // Targets, payload bytes, and reference signatures from botocore 1.44.13's
    // REST-JSON serializer and SigV4Auth using the fixed clock/credentials here.
    let vectors = [
        (
            "iotwireless",
            Method::POST,
            DOWNLINK_URI,
            DOWNLINK,
            DOWNLINK_BODY,
            Some("application/json"),
            "38ed3b7e4f944a6f03c50177f698ce63ded7a902622054fb40b286a1a17a7336",
        ),
        (
            "iotwireless",
            Method::PATCH,
            POSITION_URI,
            POSITION,
            POSITION_BODY,
            None,
            "bcdecc9d3d36a21bc77d3ba081f330d672acfc63e07f2e9be8301cbbdfcde02b",
        ),
        (
            "iotdeviceadvisor",
            Method::DELETE,
            UNTAG_URI,
            UNTAG,
            &[][..],
            None,
            "f2cad3fea1528d88bfda5767fcf36e6b95012e7c40160c1dfa40ac0bcebd02bb",
        ),
        (
            "iotdeviceadvisor",
            Method::GET,
            ENDPOINT_URI,
            ENDPOINT,
            &[][..],
            None,
            "5200835de917ddf266588dfed2e35d73185e7ea3b877f2f5e0cc893cca7fa62e",
        ),
    ];
    for (service, method, target, action, body, content_type, signature) in vectors {
        let uri: Uri = target.parse().unwrap();
        let route = providers.route(service, &method, &uri).unwrap();
        assert_eq!(route.action(), action);
        let inbound = local_signature(&method, &uri, service, body, content_type);
        let outbound = route
            .signed_request(
                &inbound,
                Bytes::from_static(body),
                TIMESTAMP.parse().unwrap(),
            )
            .unwrap();
        assert_eq!(outbound.uri(), &uri);
        assert_eq!(outbound.method(), &method);
        let auth = outbound.headers()[header::AUTHORIZATION].to_str().unwrap();
        assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=PROVIDERKEY123/"));
        assert_eq!(auth.rsplit_once("Signature=").unwrap().1, signature);
    }
}

#[test]
fn config_is_explicit_and_origin_cannot_be_a_target_or_contain_credentials() {
    let empty: ProvidersConfig = serde_json::from_value(json!({})).unwrap();
    assert!(Providers::from_config(empty).unwrap().wireless.is_none());
    for origin in [
        "http://wire.example.test",
        "https://wire.example.test/resource",
        "https://wire.example.test?",
        "https://wire.example.test#",
        "https://user:secret@wire.example.test",
        "https://wire.example.test:0",
        "https://wire.example.test:99999",
        "https://wire%2Eexample.test",
    ] {
        assert!(parse_origin(origin).is_none(), "{origin}");
    }
    assert_eq!(
        parse_origin("https://WIRE.example.test:443/").unwrap().2,
        "wire.example.test"
    );
    assert_eq!(parse_origin("https://[::1]:8443").unwrap().2, "[::1]:8443");
    let mut config: ProvidersConfig = serde_json::from_value(json!({"wireless": {
        "origin": "https://wire.example.test", "region": "us-west-2", "ca_file": "wireless.pem",
        "credentials": {"access_key_id": "TEST", "secret_access_key": "sensitive", "session_token": "sensitive"},
        "operations": [DOWNLINK], "account_grants": { ACCOUNT: [DOWNLINK] }
    }})).unwrap();
    assert!(!format!("{config:?}").contains("sensitive"));
    config.resolve_paths(Path::new("/settings"));
    assert_eq!(
        config.wireless.unwrap().ca_file.unwrap(),
        Path::new("/settings/wireless.pem")
    );
    for action in ["iotwireless:*", ENDPOINT, "iotwireless:UnmodeledAction"] {
        assert!(
            Provider::new(
                Service::Wireless,
                provider_config("https://wire.example.test", "us-west-2", None, &[action])
            )
            .is_err()
        );
    }
    let mut config = provider_config("https://wire.example.test", "us-west-2", None, &[DOWNLINK]);
    config
        .account_grants
        .get_mut(ACCOUNT)
        .unwrap()
        .push(POSITION.into());
    assert!(Provider::new(Service::Wireless, config).is_err());
}

#[test]
fn matches_only_modeled_method_path_and_operation_specific_query() {
    let providers = Providers::from_config(ProvidersConfig {
        wireless: Some(provider_config(
            "https://wire.example.test",
            "us-west-2",
            None,
            &[DOWNLINK],
        )),
        device_advisor: Some(provider_config(
            "https://advisor.example.test",
            "eu-west-1",
            None,
            &[UNTAG, ENDPOINT],
        )),
    })
    .unwrap();

    let check = |service, method: Method, target: &str, expected| {
        let uri: Uri = target.parse().unwrap();
        let route = providers.route(service, &method, &uri);
        assert_eq!(
            route.ok().map(|route| route.action()),
            expected,
            "{service} {method} {uri}"
        );
    };
    let wireless = "iotwireless";
    let advisor = "iotdeviceadvisor";
    check(
        wireless,
        Method::GET,
        "/wireless-devices/device?identifierType=WirelessDeviceId",
        Some("iotwireless:GetWirelessDevice"),
    );
    check(
        wireless,
        Method::GET,
        "/wireless-devices?wirelessDeviceType=Sidewalk&maxResults=5",
        Some("iotwireless:ListWirelessDevices"),
    );
    check(wireless, Method::POST, DOWNLINK_URI, Some(DOWNLINK));
    check(
        wireless,
        Method::GET,
        "/wireless-devices/device/data?WirelessDeviceType=LoRaWAN",
        Some("iotwireless:ListQueuedMessages"),
    );
    check(
        wireless,
        Method::DELETE,
        "/wireless-devices/device/data?messageId=all",
        Some("iotwireless:DeleteQueuedMessages"),
    );
    check(advisor, Method::GET, ENDPOINT_URI, Some(ENDPOINT));
    check(advisor, Method::DELETE, UNTAG_URI, Some(UNTAG));
    check(
        advisor,
        Method::POST,
        "/suiteDefinitions/suite-123456/suiteRuns",
        Some("iotdeviceadvisor:StartSuiteRun"),
    );
    check(
        advisor,
        Method::GET,
        "/suiteDefinitions/suite-123456/suiteRuns/run-12345678/report",
        Some("iotdeviceadvisor:GetSuiteRunReport"),
    );
    check(wireless, Method::GET, ENDPOINT_URI, None);
    check(
        advisor,
        Method::GET,
        "/endpoint?endpointType=iot%3AData-ATS",
        None,
    );
    check(
        advisor,
        Method::GET,
        "/endpoint?X-Amz-Credential=caller",
        None,
    );
    check(
        advisor,
        Method::GET,
        "/endpoint?%58-Amz-Credential=caller",
        None,
    );
    check(
        advisor,
        Method::GET,
        "/endpoint?thingArn=a;X-Amz-Credential=b",
        None,
    );
    check(
        advisor,
        Method::GET,
        "/endpoint?thingArn=a&thingArn=b",
        None,
    );
    check(
        advisor,
        Method::GET,
        "https://attacker.example.test/endpoint",
        None,
    );
    check(wireless, Method::GET, "/wireless-devices/device", None);
    check(
        wireless,
        Method::DELETE,
        "/wireless-devices/device/data?MessageId=all",
        None,
    );
    check(
        wireless,
        Method::DELETE,
        "/wireless-devices/device/data?messageId=",
        None,
    );
    check(
        wireless,
        Method::DELETE,
        "/wireless-devices/device/data?messageId=%00",
        None,
    );
    check(
        wireless,
        Method::GET,
        "/wireless-devices?nextToken=a+b",
        None,
    );
    for path in [
        "/wireless-devices/../data",
        "/wireless-devices/%2E%2E/data",
        "/wireless-devices/%252E%252E/data",
        "/wireless-devices/a%2Fb/data",
        "/wireless-devices/a%5Cb/data",
        "/wireless-devices//data",
        "/wireless-devices/a/data/",
        "/wireless-devices/a%3Fquery/data",
    ] {
        check(wireless, Method::POST, path, None);
    }
    check(
        advisor,
        Method::DELETE,
        "/tags/arn%3Aaws%3Aiotdeviceadvisor%3Aeu-west-1%3A123456789012%3Asuite%2F..%2Fother?tagKeys=a",
        None,
    );
    let list: Uri = "/wireless-devices".parse().unwrap();
    let route = providers.route(wireless, &Method::GET, &list).unwrap();
    assert_eq!(
        route.authorize(ACCOUNT).unwrap_err().status,
        StatusCode::FORBIDDEN
    );
}

fn tls_fixture(name: &str) -> (tempfile::TempDir, PathBuf, TlsAcceptor) {
    let dir = tempfile::tempdir().unwrap();
    let ca_file = dir.path().join("upstream.pem");
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec![name.to_owned()]).unwrap();
    std::fs::write(&ca_file, cert.pem()).unwrap();
    let server_tls = ServerConfig::builder_with_provider(aws_lc_rs::default_provider().into())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivateKeyDer::try_from(signing_key.serialize_der()).unwrap(),
        )
        .unwrap();
    (
        dir,
        ca_file,
        TlsAcceptor::from(std::sync::Arc::new(server_tls)),
    )
}

#[tokio::test]
async fn loopback_tls_forwards_both_services_and_replaces_inbound_authority() {
    let (_dir, ca_file, acceptor) = tls_fixture("127.0.0.1");
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let origin = format!("https://{address}");
    let providers = Providers::from_config(ProvidersConfig {
        wireless: Some(provider_config(
            &origin,
            "us-west-2",
            Some(ca_file.clone()),
            &[DOWNLINK],
        )),
        device_advisor: Some(provider_config(
            &origin,
            "eu-west-1",
            Some(ca_file),
            &[UNTAG],
        )),
    })
    .unwrap();
    let peer = tokio::spawn(async move {
        for (service, region, method, uri, payload) in [
            (
                "iotwireless",
                "us-west-2",
                Method::POST,
                DOWNLINK_URI,
                DOWNLINK_BODY,
            ),
            (
                "iotdeviceadvisor",
                "eu-west-1",
                Method::DELETE,
                UNTAG_URI,
                &[][..],
            ),
        ] {
            let (stream, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(stream).await.unwrap();
            let mut http = server_http1::Builder::new();
            http.keep_alive(false);
            http.serve_connection(
                TokioIo::new(tls),
                service_fn(move |request: Request<Incoming>| {
                    let method = method.clone();
                    async move {
                        let (parts, body) = request.into_parts();
                        assert_eq!(parts.method, method);
                        assert_eq!(parts.uri.path_and_query().unwrap().as_str(), uri);
                        assert_eq!(
                            parts.headers[header::HOST].to_str().unwrap(),
                            address.to_string()
                        );
                        assert_eq!(parts.headers["x-amz-security-token"], "provider-test-token");
                        assert!(!parts.headers.contains_key(header::COOKIE));
                        assert!(!parts.headers.contains_key("x-amz-principal"));
                        assert!(!parts.headers.contains_key("x-forwarded-host"));
                        let body = body.collect().await.unwrap().to_bytes();
                        assert_eq!(body, payload);
                        sigv4::verify(
                            &parts.method,
                            &parts.uri,
                            &parts.headers,
                            &body,
                            &outbound_credential(),
                            TIMESTAMP.parse().unwrap(),
                            region,
                            service,
                        )
                        .unwrap();
                        let mut response = Response::new(Full::new(Bytes::from_static(
                            br#"{"message":"provider response"}"#,
                        )));
                        *response.status_mut() = StatusCode::CONFLICT;
                        response.headers_mut().insert(
                            header::CONTENT_TYPE,
                            HeaderValue::from_static("application/json"),
                        );
                        response.headers_mut().insert(
                            "x-amzn-errortype",
                            HeaderValue::from_static("ConflictException"),
                        );
                        response.headers_mut().insert(
                            "x-amzn-requestid",
                            HeaderValue::from_static("upstream-request-id"),
                        );
                        response
                            .headers_mut()
                            .insert(header::SET_COOKIE, HeaderValue::from_static("private=1"));
                        Ok::<_, Infallible>(response)
                    }
                }),
            )
            .await
            .unwrap();
        }
    });

    for (service, method, target, payload, content_type) in [
        (
            "iotwireless",
            Method::POST,
            DOWNLINK_URI,
            DOWNLINK_BODY,
            Some("application/json"),
        ),
        ("iotdeviceadvisor", Method::DELETE, UNTAG_URI, &[][..], None),
    ] {
        let uri: Uri = target.parse().unwrap();
        let route = providers.route(service, &method, &uri).unwrap();
        let inbound = local_signature(&method, &uri, service, payload, content_type);
        let now = TIMESTAMP.parse().unwrap();
        let denied = route
            .forward_at("000000000000", &inbound, Bytes::from_static(payload), now)
            .await
            .unwrap_err();
        assert_eq!(denied.status, StatusCode::FORBIDDEN);
        let oversized = Bytes::from(vec![0; MAX_REQUEST_BYTES + 1]);
        let rejected = route
            .forward_at(ACCOUNT, &inbound, oversized, now)
            .await
            .unwrap_err();
        assert_eq!(rejected.status, StatusCode::PAYLOAD_TOO_LARGE);
        let mut unsigned = inbound.clone();
        unsigned.insert(header::ACCEPT, HeaderValue::from_static("application/json"));
        let invalid = route
            .forward_at(ACCOUNT, &unsigned, Bytes::from_static(payload), now)
            .await
            .unwrap_err();
        assert_eq!(invalid.status, StatusCode::BAD_REQUEST);
        let response = route
            .forward_at(ACCOUNT, &inbound, Bytes::from_static(payload), now)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_eq!(response.headers()["x-amzn-errortype"], "ConflictException");
        assert_eq!(
            response.headers()["x-amzn-requestid"],
            "upstream-request-id"
        );
        assert!(!response.headers().contains_key(header::SET_COOKIE));
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            br#"{"message":"provider response"}"#.as_slice()
        );
    }
    timeout(Duration::from_secs(5), peer)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn tls_identity_is_verified_and_redirects_are_not_returned() {
    let method = Method::POST;
    let uri: Uri = DOWNLINK_URI.parse().unwrap();
    let inbound = local_signature(
        &method,
        &uri,
        "iotwireless",
        DOWNLINK_BODY,
        Some("application/json"),
    );
    for (name, trust_ca, expect_http) in [
        ("wrong.example.test", true, false),
        ("127.0.0.1", false, false),
        ("127.0.0.1", true, true),
    ] {
        let (_dir, ca_file, acceptor) = tls_fixture(name);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let fixture = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            match acceptor.accept(stream).await {
                Err(_) => assert!(!expect_http),
                Ok(tls) => {
                    assert!(expect_http);
                    let _ = server_http1::Builder::new()
                        .keep_alive(false)
                        .serve_connection(
                            TokioIo::new(tls),
                            service_fn(move |request: Request<Incoming>| async move {
                                request.into_body().collect().await.unwrap();
                                let mut response = Response::new(Full::new(Bytes::new()));
                                *response.status_mut() = StatusCode::TEMPORARY_REDIRECT;
                                response.headers_mut().insert(
                                    header::LOCATION,
                                    HeaderValue::from_static("https://127.0.0.1:1/redirected"),
                                );
                                Ok::<_, Infallible>(response)
                            }),
                        )
                        .await;
                }
            }
        });
        let providers = Providers::from_config(ProvidersConfig {
            wireless: Some(provider_config(
                &format!("https://{address}"),
                "us-west-2",
                trust_ca.then_some(ca_file),
                &[DOWNLINK],
            )),
            device_advisor: None,
        })
        .unwrap();
        let route = providers.route("iotwireless", &method, &uri).unwrap();
        let error = route
            .forward_at(
                ACCOUNT,
                &inbound,
                Bytes::from_static(DOWNLINK_BODY),
                TIMESTAMP.parse().unwrap(),
            )
            .await
            .unwrap_err();
        assert_eq!(error.status, StatusCode::BAD_GATEWAY);
        timeout(Duration::from_secs(5), fixture)
            .await
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn chunked_upstream_response_is_limited_without_content_length() {
    use http_body_util::StreamBody;
    use hyper::body::Frame;

    const CHUNK: &[u8] = &[0; 64 * 1024];
    let (_dir, ca_file, acceptor) = tls_fixture("127.0.0.1");
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let fixture = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(stream).await.unwrap();
        let _ = server_http1::Builder::new()
            .keep_alive(false)
            .serve_connection(
                TokioIo::new(tls),
                service_fn(|request: Request<Incoming>| async move {
                    request.into_body().collect().await.unwrap();
                    let frames = (0..=MAX_RESPONSE_BYTES / CHUNK.len())
                        .map(|_| Ok::<_, Infallible>(Frame::data(Bytes::from_static(CHUNK))));
                    Ok::<_, Infallible>(Response::new(StreamBody::new(tokio_stream::iter(frames))))
                }),
            )
            .await;
    });
    let providers = Providers::from_config(ProvidersConfig {
        wireless: Some(provider_config(
            &format!("https://{address}"),
            "us-west-2",
            Some(ca_file),
            &[DOWNLINK],
        )),
        device_advisor: None,
    })
    .unwrap();
    let method = Method::POST;
    let uri: Uri = DOWNLINK_URI.parse().unwrap();
    let route = providers.route("iotwireless", &method, &uri).unwrap();
    let inbound = local_signature(
        &method,
        &uri,
        "iotwireless",
        DOWNLINK_BODY,
        Some("application/json"),
    );
    let error = route
        .forward(ACCOUNT, &inbound, Bytes::from_static(DOWNLINK_BODY))
        .await
        .unwrap_err();
    assert_eq!(error.status, StatusCode::BAD_GATEWAY);
    timeout(Duration::from_secs(5), fixture)
        .await
        .unwrap()
        .unwrap();
}
