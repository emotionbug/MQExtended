use serde_json::{Value, json};

use super::ServerConfig;

#[test]
fn aws_iot_certificate_requires_direct_tls_client_authentication() {
    let input = json!({
        "aws_iot_config": "iot endpoint.json",
        "listeners": [{
            "port": 8883,
            "certfile": "TLS/server.pem",
            "keyfile": "TLS/server.key",
            "cafile": "TLS/device CA.pem",
            "require_certificate": true,
            "aws_iot_certificate": true
        }]
    });
    let config = ServerConfig::parse(&input.to_string()).unwrap();
    assert!(config.listeners[0].tls.aws_iot_certificate);
    assert_eq!(
        config.listeners[0].tls.cafile.as_deref(),
        Some(std::path::Path::new("TLS/device CA.pem"))
    );
    for key in ["certfile", "keyfile", "cafile", "require_certificate"] {
        let mut bad = input.clone();
        bad["listeners"][0].as_object_mut().unwrap().remove(key);
        assert_iot_listener_error(&bad, "aws_iot_certificate");
    }
    for (key, value) in [
        ("enable_proxy_protocol", json!(1)),
        ("use_identity_as_username", json!(true)),
        ("use_subject_as_username", json!(true)),
        ("use_username_as_clientid", json!(true)),
        ("mount_point", json!("site/")),
        ("protocol", json!("http_api")),
    ] {
        let mut bad = input.clone();
        bad["listeners"][0][key] = value;
        assert_iot_listener_error(&bad, "aws_iot_certificate");
    }
    let mut no_endpoint = input;
    no_endpoint
        .as_object_mut()
        .unwrap()
        .remove("aws_iot_config");
    assert_iot_listener_error(&no_endpoint, "aws_iot_certificate");
}

#[test]
fn jitr_opt_in_is_for_pinned_direct_certificate_listeners_only() {
    let input = json!({
        "aws_iot_config": "iot.json",
        "listeners": [{
            "port": 8883,
            "certfile": "server.pem",
            "keyfile": "server.key",
            "cafile": "device-ca.pem",
            "require_certificate": true,
            "aws_iot_certificate": true,
            "aws_iot_jitr": {"sni": "Device.Example", "ca_certificate_id": "a".repeat(64)}
        }]
    });
    let config = ServerConfig::parse(&input.to_string()).unwrap();
    assert_eq!(
        config.listeners[0].tls.aws_iot_jitr.as_ref().unwrap().sni,
        "device.example"
    );
    for (key, value) in [
        ("protocol", json!("websockets")),
        ("aws_iot_certificate", json!(false)),
        ("disable_client_cert_date_checks", json!(true)),
        ("capath", json!("certificates")),
        ("aws_iot_authorizer", json!("device.example")),
    ] {
        let mut bad = input.clone();
        bad["listeners"][0][key] = value;
        assert_iot_listener_error(&bad, "aws_iot_jitr");
    }
    for (key, value) in [
        ("sni", json!("127.0.0.1")),
        ("ca_certificate_id", json!("a".repeat(63))),
        ("ca_certificate_id", json!("A".repeat(64))),
        ("unknown", json!(true)),
    ] {
        let mut bad = input.clone();
        bad["listeners"][0]["aws_iot_jitr"][key] = value;
        assert_iot_listener_error(&bad, "aws_iot_jitr");
    }
}

#[test]
fn aws_iot_signed_websocket_requires_tls_and_literal_authority() {
    let input = json!({
        "listeners": [{
            "protocol": "websockets",
            "port": 9443,
            "certfile": "TLS/server.pem",
            "keyfile": "TLS/server.key",
            "aws_iot_websocket": "Iot.Example:9443"
        }],
        "aws_iot_config": "iot.json"
    });
    let config = ServerConfig::parse(&input.to_string()).unwrap();
    assert_eq!(
        config.listeners[0].aws_iot_websocket.as_deref(),
        Some("Iot.Example:9443")
    );
    let mut ip = input.clone();
    ip["listeners"][0]["aws_iot_websocket"] = json!("[::1]:9443");
    let config = ServerConfig::parse(&ip.to_string()).unwrap();
    assert_eq!(
        config.listeners[0].aws_iot_websocket.as_deref(),
        Some("[::1]:9443")
    );
    for (key, value) in [
        ("aws_iot_websocket", json!("https://iot.example:9443/mqtt")),
        ("aws_iot_websocket", json!("iot.example:0")),
        ("aws_iot_websocket", json!(true)),
        ("protocol", json!("mqtt")),
        ("enable_proxy_protocol", json!(1)),
        ("require_certificate", json!(true)),
        ("mount_point", json!("site/")),
    ] {
        let mut bad = input.clone();
        bad["listeners"][0][key] = value;
        assert_iot_listener_error(&bad, "aws_iot_websocket");
    }
    let mut no_key = input;
    no_key["listeners"][0]
        .as_object_mut()
        .unwrap()
        .remove("keyfile");
    assert_iot_listener_error(&no_key, "aws_iot_websocket");
}

#[test]
fn aws_iot_custom_authorizer_requires_dedicated_direct_tls() {
    let input = json!({
        "aws_iot_config": "iot.json",
        "listeners": [{
            "port": 8883,
            "certfile": "TLS/server.pem",
            "keyfile": "TLS/server.key",
            "aws_iot_authorizer": "Device.Example:8883"
        }]
    });
    for protocol in ["mqtt", "websockets"] {
        let mut good = input.clone();
        good["listeners"][0]["protocol"] = json!(protocol);
        let config = ServerConfig::parse(&good.to_string()).unwrap();
        assert_eq!(
            config.listeners[0].aws_iot_authorizer.as_deref(),
            Some("Device.Example:8883")
        );
    }
    let mut localhost = input.clone();
    localhost["listeners"][0]["aws_iot_authorizer"] = json!("localhost:8883");
    assert!(ServerConfig::parse(&localhost.to_string()).is_ok());
    for ip in ["127.0.0.1:8883", "[::1]:8883"] {
        let mut bad = input.clone();
        bad["listeners"][0]["aws_iot_authorizer"] = json!(ip);
        let error = ServerConfig::parse(&bad.to_string())
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("requires a DNS hostname for TLS SNI"),
            "{error}"
        );
    }
    for (key, value) in [
        ("aws_iot_authorizer", json!(true)),
        ("aws_iot_authorizer", json!("https://device.example:8883")),
        ("aws_iot_authorizer", json!("device.example:0")),
        ("protocol", json!("http_api")),
        ("enable_proxy_protocol", json!(1)),
        ("require_certificate", json!(true)),
        ("use_identity_as_username", json!(true)),
        ("use_subject_as_username", json!(true)),
        ("use_username_as_clientid", json!(true)),
        ("mount_point", json!("site/")),
        ("aws_iot_websocket", json!("device.example:8883")),
    ] {
        let mut bad = input.clone();
        bad["listeners"][0][key] = value;
        assert_iot_listener_error(&bad, "aws_iot_authorizer");
    }
    for key in ["certfile", "keyfile"] {
        let mut no_keypair = input.clone();
        no_keypair["listeners"][0]
            .as_object_mut()
            .unwrap()
            .remove(key);
        assert_iot_listener_error(&no_keypair, "aws_iot_authorizer");
    }
    let mut mtls = input.clone();
    mtls["listeners"][0]["cafile"] = json!("TLS/client-ca.pem");
    mtls["listeners"][0]["require_certificate"] = json!(true);
    mtls["listeners"][0]["aws_iot_certificate"] = json!(true);
    assert_iot_listener_error(&mtls, "aws_iot_authorizer");
    #[cfg(unix)]
    {
        let mut unix = input.clone();
        unix["listeners"][0]["port"] = json!(0);
        unix["listeners"][0]["unix_socket_path"] = json!("mqtt.sock");
        assert_iot_listener_error(&unix, "aws_iot_authorizer");
    }
    let mut no_endpoint = input;
    no_endpoint
        .as_object_mut()
        .unwrap()
        .remove("aws_iot_config");
    assert_iot_listener_error(&no_endpoint, "aws_iot_authorizer");
}

#[test]
fn aws_iot_domain_requires_a_typed_listener_object_and_endpoint() {
    let input = json!({
        "aws_iot_config": "iot.json",
        "listeners": [{
            "port": 9443,
            "protocol": "websockets",
            "certfile": "server.pem",
            "keyfile": "server.key",
            "tls_version": "tlsv1.3",
            "aws_iot_websocket": "device.example:9443",
            "aws_iot_domain": {
                "configuration_name": "device-domain",
                "domain_name": "device.example",
                "server_certificate_arn": "arn:aws:acm:us-east-1:123456789012:certificate/12345678-1234-1234-1234-123456789012"
            }
        }]
    });
    let config = ServerConfig::parse(&input.to_string()).unwrap();
    let domain = config.listeners[0].aws_iot_domain.as_ref().unwrap();
    assert_eq!(domain.configuration_name, "device-domain");
    assert_eq!(domain.domain_name, "device.example");
    assert!(domain.server_certificate_arn.starts_with("arn:aws:acm:"));
    assert_eq!(domain.security_policy, None);

    for name in [
        "configuration_name",
        "domain_name",
        "server_certificate_arn",
    ] {
        let mut missing = input.clone();
        missing["listeners"][0]["aws_iot_domain"]
            .as_object_mut()
            .unwrap()
            .remove(name);
        assert_iot_listener_error(&missing, "aws_iot_domain");
    }
    for (key, value) in [
        ("domain_name", json!(42)),
        ("server_certificate_arn", json!("")),
        ("unknown", json!("value")),
        ("security_policy", Value::Null),
    ] {
        let mut bad = input.clone();
        bad["listeners"][0]["aws_iot_domain"][key] = value;
        assert_iot_listener_error(&bad, "aws_iot_domain");
    }
    let mut no_endpoint = input;
    no_endpoint
        .as_object_mut()
        .unwrap()
        .remove("aws_iot_config");
    // Check the domain requirement even in the absence of another AWS opt-in.
    no_endpoint["listeners"][0]
        .as_object_mut()
        .unwrap()
        .remove("aws_iot_websocket");
    assert_iot_listener_error(&no_endpoint, "aws_iot_domain");
}

fn assert_iot_listener_error(input: &Value, option: &str) {
    let error = ServerConfig::parse(&input.to_string())
        .unwrap_err()
        .to_string();
    assert!(
        error.contains(option) && error.contains("$.listeners[0]"),
        "{error}"
    );
}
