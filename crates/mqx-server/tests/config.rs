use std::{fs, path::Path, time::Duration};

use mqx_cluster::{
    ClusterSecurity, DEFAULT_MAX_SNAPSHOT_SIZE, MAX_SNAPSHOT_SIZE, MAX_STORAGE_RESERVE,
};
use mqx_server::{
    ListenerProtocol, LogDestination, LogType, ProxyProtocol, ServerConfig, parse_command_line_port,
};
use serde_json::{Value, json};

fn parse(input: &Value) -> ServerConfig {
    ServerConfig::parse(&input.to_string()).unwrap()
}

fn reject(input: &Value) {
    assert!(ServerConfig::parse(&input.to_string()).is_err(), "{input}");
}

#[test]
fn unattended_broker_limits_default_and_allow_explicit_overrides() {
    let defaults = ServerConfig::parse("{}").unwrap().limits;
    assert_eq!(defaults.max_queued_bytes, 16_777_216);
    assert_eq!(
        defaults.persistent_client_expiration,
        Some(Duration::from_secs(30 * 86400))
    );
    assert_eq!(
        defaults.retain_expiry_interval,
        Some(Duration::from_secs(3600))
    );
    assert_eq!(
        defaults.retain_max_age,
        Some(Duration::from_secs(90 * 86400))
    );
    for (value, expected) in [
        (json!("never"), None),
        (json!(0), None),
        (json!("30d"), Some(Duration::from_secs(30 * 86400))),
    ] {
        assert_eq!(
            parse(&json!({"retain_max_age": value}))
                .limits
                .retain_max_age,
            expected
        );
    }
    let config = json!({
        "max_queued_bytes": 0, "persistent_client_expiration": "never", "retain_expiry_interval": 15,
    });
    let limits = parse(&config).limits;
    assert_eq!(limits.max_queued_bytes, 0);
    assert_eq!(limits.persistent_client_expiration, None);
    assert_eq!(
        limits.retain_expiry_interval,
        Some(Duration::from_secs(900))
    );
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("broker.json");
    fs::write(&path, config.to_string()).unwrap();
    assert_eq!(
        ServerConfig::load_for_reload(path)
            .unwrap()
            .limits
            .persistent_client_expiration,
        None
    );
}

#[test]
fn json_requires_an_object_typed_values_and_unique_known_keys() {
    for input in [
        "",
        "listener 1888\nallow_anonymous true\n",
        r#"["listener 1888"]"#,
        r#"{"unknown_option":"unknown"}"#,
        r#"{"pid_file":"a","pid_file":"b"}"#,
        r#"{"listeners":[{"port":1888,"port":1889}]}"#,
        r#"{"listeners":[{"port":1888,"tls_version":"tlsv1.2","tls_version":"tlsv1.3"}]}"#,
        r#"{"listeners":[{"port":1888,"unknown_option":true}]}"#,
        r#"{"persistence":"true"}"#,
        r#"{"allow_anonymous":1}"#,
        r#"{"listeners":[{"port":1888,"require_certificate":"false"}]}"#,
        r#"{"autosave_interval":"10"}"#,
        r#"{"memory_limit":1.5}"#,
        r#"{"listeners":[{"port":"1888"}]}"#,
        r#"{"listeners":[{"port":1888,"accept_protocol_versions":["3"]}]}"#,
        r#"{"plugins":[{"path":"mosquitto_dynamic_security.so","options":{"config_file":"a","config_file":"b"}}]}"#,
        r#"{"cluster":{"node_id":2,"bind":"127.0.0.1:9002","data_dir":"raft","insecure_plaintext":true,"peers":{"2":"127.0.0.1:9002","2":"127.0.0.1:9003"}}}"#,
    ] {
        assert!(ServerConfig::parse(input).is_err(), "{input:?}");
    }
}

#[test]
fn storage_kms_optional_fields_must_be_omitted_not_null() {
    let dir = tempfile::tempdir().unwrap();
    let valid = json!({
        "persistence": true,
        "storage_kms": {
            "region": "us-east-1",
            "key_arn": "arn:aws:kms:us-east-1:123456789012:key/01234567-89ab-cdef-0123-456789abcdef",
            "origin": "https://127.0.0.1:9443",
            "envelope_file": dir.path().join("standalone.json"),
            "credentials": {
                "access_key_id_env": "MQX_KMS_ACCESS_KEY_ID",
                "secret_access_key_env": "MQX_KMS_SECRET_ACCESS_KEY",
            },
        },
    });
    assert!(parse(&valid).storage_kms.is_some());

    let mut null_ca = valid.clone();
    null_ca["storage_kms"]["ca_file"] = Value::Null;
    reject(&null_ca);
    let mut null_token = valid;
    null_token["storage_kms"]["credentials"]["session_token_env"] = Value::Null;
    reject(&null_token);
}

#[test]
fn rejects_invalid_global_and_listener_values() {
    for input in [
        json!({"user":""}),
        json!({"accept_protocol_versions":[3]}),
        json!({"mount_point":"test/"}),
        json!({"listeners":[{}]}),
        json!({"listeners":[{"port":100000}]}),
        json!({"listeners":[{"port":0}]}),
        json!({"listeners":[{"port":1888,"mount_point":"test/+/"}]}),
        json!({"listeners":[{"port":1888,"protocol":"test"}]}),
        json!({"listeners":[{"port":1888,"accept_protocol_versions":[3,6]}]}),
        json!({"listeners":[{"port":1888,"accept_protocol_versions":[]}]}),
        json!({"listeners":[{"port":1888,"maximum_qos":3}]}),
        json!({"listeners":[{"port":1888,"maximum_qos":-1}]}),
        json!({"max_inflight_messages":65536}),
        json!({"max_packet_size":19}),
        json!({"message_size_limit":556000000}),
        json!({"max_keepalive":65536}),
        json!({"max_keepalive":-1}),
        json!({"websockets_headers_size":65536}),
        json!({"memory_limit":-1}),
        json!({"sys_interval":65536}),
        json!({"listeners":[{"port":1888,"max_topic_alias":65536}]}),
        json!({"listeners":[{"port":1888,"max_topic_alias_broker":-1}]}),
        json!({"listeners":[{"port":1888,"listener_auto_id_prefix":""}]}),
        json!({"listeners":[{"port":1888,"certfile":""}]}),
        json!({"listeners":[{"port":1888,"keyfile":""}]}),
        json!({"listeners":[{"port":1888,"certfile":"server.crt","keyfile":"server.key","tls_version":"invalid"}]}),
        json!({"listeners":[{"port":1888,"enable_proxy_protocol":2,"use_subject_as_username":true}]}),
        json!({"listeners":[{"port":1888,"enable_proxy_protocol":2,"certfile":"server.crt","keyfile":"server.key"}]}),
        json!({"psk_file":"secret.txt"}),
        json!({"listeners":[{"port":1888,"psk_hint":"hint"}]}),
    ] {
        reject(&input);
    }
}

#[test]
fn protocol_versions_and_alias_limits_apply_only_to_their_listener() {
    let config = parse(&json!({
        "retain_expiry_interval": 2,
        "listeners": [
            {"port":1888,"accept_protocol_versions":[5],"max_topic_alias":0,"max_topic_alias_broker":65535},
            {"port":1889,"accept_protocol_versions":[3,4]},
        ],
    }));
    let [v5, legacy] = config.listeners.as_slice() else {
        panic!("expected two listeners")
    };
    assert!(v5.disable_protocol_v3 && v5.disable_protocol_v4 && !v5.disable_protocol_v5);
    assert!(
        !legacy.disable_protocol_v3 && !legacy.disable_protocol_v4 && legacy.disable_protocol_v5
    );
    assert_eq!(
        (v5.max_topic_alias, v5.max_topic_alias_broker),
        (0, u16::MAX)
    );
    assert_eq!(
        (legacy.max_topic_alias, legacy.max_topic_alias_broker),
        (10, 10)
    );
    assert_eq!(
        config.limits.retain_expiry_interval,
        Some(Duration::from_secs(120))
    );
}

#[test]
fn empty_json_binds_loopback_but_explicit_listener_does_not_allow_anonymous() {
    let config = parse(&json!({}));
    assert!(config.local_only);
    assert!(config.allow_anonymous_for(&config.listeners[0]));
    let config = parse(&json!({"listeners":[{"port":1888,"host":"localhost"}]}));
    assert!(!config.local_only);
    assert!(!config.allow_anonymous_for(&config.listeners[0]));
    assert_eq!(config.listeners[0].host.as_deref(), Some("localhost"));
}

#[test]
fn queued_bytes_config_has_no_message_count_cap() {
    let config = parse(&json!({
        "sys_interval": 1, "max_queued_messages": 0, "max_queued_bytes": 400,
        "listeners": [{"port":1888}],
    }));
    assert_eq!(config.limits.max_queued_messages, 0);
    assert_eq!(config.limits.max_queued_bytes, 400);
    assert_eq!(config.listeners[0].port, 1888);
    assert!(!config.local_only);
}

#[test]
fn escaped_paths_and_numeric_limits_survive_json_decoding() {
    let config = ServerConfig::parse(
        r#"{
        "listeners":[{"port":2032,"max_qos":2}], "max_keepalive":37,
        "password_file":"/path containing spaces", "acl_file":"/different # \"literal\" path",
        "max_inflight_messages":65535, "persistent_client_expiration":"2m"
    }"#,
    )
    .unwrap();
    assert_eq!(config.listeners[0].port, 2032);
    assert_eq!(config.listeners[0].max_qos, 2);
    assert_eq!(config.limits.max_keepalive, 37);
    assert_eq!(config.limits.max_inflight_messages, 0);
    assert_eq!(
        config.limits.persistent_client_expiration,
        Some(Duration::from_secs(2 * 30 * 86400))
    );
    assert_eq!(
        config.security.password_file.as_deref(),
        Some(Path::new("/path containing spaces"))
    );
    assert_eq!(
        config.security.acl_file.as_deref(),
        Some(Path::new("/different # \"literal\" path"))
    );
}

#[test]
fn command_line_ports_are_repeatable_only_in_local_only_mode() {
    for argument in ["0", "65536"] {
        assert!(parse_command_line_port(argument, 0).is_err());
    }
    assert!(parse_command_line_port("1234", 10).is_err());
    assert_eq!(parse_command_line_port("01884extra", 0).unwrap(), 1884);
    let config =
        parse(&json!({"per_listener_settings":true})).with_command_line_ports(&[1884, 1885]);
    assert_eq!(
        config
            .listeners
            .iter()
            .map(|listener| listener.port)
            .collect::<Vec<_>>(),
        [1884, 1885]
    );
    assert!(
        config
            .listeners
            .iter()
            .all(|listener| config.allow_anonymous_for(listener))
    );
    let config = parse(&json!({"listeners":[{"port":1886}]})).with_command_line_ports(&[1885]);
    assert_eq!(config.listeners[0].port, 1886);
}

#[test]
fn includes_load_sorted_json_without_implicit_listener_scope() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("a1.json"),
        r#"{"listeners":[{"port":1888}],"allow_anonymous":true}"#,
    )
    .unwrap();
    fs::write(
        dir.path().join("A2.json"),
        r#"{"listeners":[{"port":1889,"listener_allow_anonymous":false}],"allow_anonymous":false}"#,
    )
    .unwrap();
    for name in ["not-a-config.JSON", "legacy.conf"] {
        fs::write(dir.path().join(name), "not_a_config_option\n").unwrap();
    }
    let root = json!({"include_dir":dir.path()});
    let config = parse(&root);
    assert_eq!(config.listeners[0].port, 1889);
    assert_eq!(config.listeners[1].port, 1888);
    assert!(!config.allow_anonymous_for(&config.listeners[0]));
    assert!(config.allow_anonymous_for(&config.listeners[1]));
    let invalid = dir.path().join("zz.json");
    fs::write(&invalid, r#"{"listener_auto_id_prefix":"example-"}"#).unwrap();
    reject(&root);
    fs::write(&invalid, root.to_string()).unwrap();
    reject(&root);
    fs::write(&invalid, "listener 1890\n").unwrap();
    reject(&root);
}

#[test]
fn security_scope_preserves_per_listener_anonymous_override_and_prefix() {
    let global = parse(&json!({
        "allow_anonymous": true, "password_file":"global.pass", "auto_id_prefix":"global-",
        "listeners":[{"port":1888,"listener_allow_anonymous":false},{"port":1889,"listener_auto_id_prefix":"device-"}],
    }));
    assert!(!global.allow_anonymous_for(&global.listeners[0]));
    assert!(global.allow_anonymous_for(&global.listeners[1]));
    assert_eq!(
        global
            .security_for(&global.listeners[1])
            .password_file
            .as_deref(),
        Some(Path::new("global.pass"))
    );
    assert_eq!(
        global.listeners[0].security.auto_id_prefix.as_deref(),
        Some("global-")
    );
    assert_eq!(
        global.listeners[1].security.auto_id_prefix.as_deref(),
        Some("device-")
    );

    let scoped = parse(&json!({"per_listener_settings":true,"listeners":[
        {"port":1888,"listener_allow_anonymous":true,"password_file":"listener.pass","allow_zero_length_clientid":false},
        {"port":1889},
    ]}));
    assert!(scoped.allow_anonymous_for(&scoped.listeners[0]));
    assert!(!scoped.allow_anonymous_for(&scoped.listeners[1]));
    assert_eq!(
        scoped.credential_paths_for(&scoped.listeners[0]).0,
        Some(Path::new("listener.pass"))
    );
    assert_eq!(scoped.credential_paths_for(&scoped.listeners[1]).0, None);
    assert!(
        !scoped
            .security_for(&scoped.listeners[0])
            .allow_zero_length_clientid
    );
    reject(&json!({"allow_anonymous":true,"per_listener_settings":true}));
    reject(&json!({"listeners":[{"port":1888,"password_file":"listener.pass"}]}));
}

fn bridge_options(options: Value) -> Value {
    let mut bridge = json!({"name":"upstream","addresses":["localhost"],"topics":[{"pattern":"psk/test","direction":"out"}]});
    bridge
        .as_object_mut()
        .unwrap()
        .extend(options.as_object().unwrap().clone());
    json!({"bridges":[bridge]})
}

#[test]
fn bridge_psk_and_required_ocsp_validate_at_config_load() {
    const KEY: &str = "000aB";
    let parsed = parse(&bridge_options(
        json!({"bridge_psk":KEY,"bridge_identity":"peer"}),
    ));
    let tls = &parsed.bridges[0].tls;
    assert_eq!(tls.identity.as_deref(), Some("peer"));
    assert_eq!(tls.psk.as_ref().unwrap().as_bytes(), &[0, 0xab]);
    assert!(!format!("{parsed:?}").contains(KEY));

    let parsed = parse(&bridge_options(json!({
        "bridge_require_ocsp":true,"bridge_cafile":"root.pem","bridge_certfile":"cert.pem","bridge_keyfile":"key.pem",
    })));
    assert!(parsed.bridges[0].tls.require_ocsp);
    assert!(
        !parse(&bridge_options(json!({"bridge_require_ocsp":false}))).bridges[0]
            .tls
            .require_ocsp
    );
    for options in [
        json!({"bridge_identity":"peer"}),
        json!({"bridge_psk":"deadbeef"}),
        json!({"bridge_psk":"0xPRIVATE","bridge_identity":"peer"}),
        json!({"bridge_psk":"deadbeef","bridge_identity":"peer","bridge_cafile":"root.pem"}),
        json!({"bridge_psk":"deadbeef","bridge_identity":"peer","bridge_tls_use_os_certs":true}),
        json!({"bridge_psk":"deadbeef","bridge_identity":"peer","bridge_tls_version":"tlsv1.3"}),
        json!({"bridge_psk":"deadbeef","bridge_identity":"peer","bridge_require_ocsp":true}),
        json!({"bridge_require_ocsp":true}),
        json!({"bridge_require_ocsp":true,"bridge_cafile":"ca.pem","bridge_certfile":"client.pem"}),
    ] {
        let error = ServerConfig::parse(&bridge_options(options).to_string())
            .unwrap_err()
            .to_string();
        assert!(!error.contains("PRIVATE") && !error.contains("deadbeef"));
    }
}

const DYNSEC: &str = "mosquitto_dynamic_security.so";

#[test]
fn dynsec_plugins_follow_global_and_listener_local_scope() {
    let config = parse(
        &json!({"password_file":"users.pass","listeners":[{"port":1888},{"port":1889}],"plugins":[{
            "path":"/usr/lib/mosquitto_dynamic_security.so", "deny_special_chars":false,
            "options":{"CONFIG_FILE":"config files/dynsec.json ","password_init_file":"/run/secrets/dynsec","ignored":"yes"},
        }]}),
    );
    let active = config.dynamic_security.as_ref().unwrap();
    assert_eq!(active.config_file, Path::new("config files/dynsec.json "));
    assert_eq!(
        active.password_init_file.as_deref(),
        Some(Path::new("/run/secrets/dynsec"))
    );
    assert!(active.before_file);
    assert!(
        config
            .listeners
            .iter()
            .all(|listener| listener.dynamic_security.as_ref() == Some(active))
    );

    let config = parse(&json!({"per_listener_settings":true,"listeners":[
        {"port":1888,"plugins":[{"path":DYNSEC,"options":{"config_file":"dynsec.json"}}]}, {"port":1889},
    ]}));
    let active = config.dynamic_security.as_ref().unwrap();
    assert_eq!(config.listeners[0].dynamic_security.as_ref(), Some(active));
    assert!(active.before_file);
    assert!(config.listeners[1].dynamic_security.is_none());
}

#[test]
fn dynsec_named_plugin_attaches_only_to_explicit_listeners() {
    for per_listener_settings in [false, true] {
        let mut config = json!({
            "per_listener_settings":per_listener_settings,
            "plugins":[{"name":"dynsec","path":DYNSEC,"options":{"CONFIG_FILE":"dynsec.json"}}],
            "listeners":[{"port":1888,"plugins":["dynsec"]},{"port":1889},{"port":1890,"plugins":["dynsec"]}],
        });
        if per_listener_settings {
            config["listeners"][0]["password_file"] = json!("users.pass");
        } else {
            config["password_file"] = json!("users.pass");
        }
        let config = parse(&config);
        let active = config.dynamic_security.as_ref().unwrap();
        assert_eq!(active.config_file, Path::new("dynsec.json"));
        assert_eq!(active.before_file, per_listener_settings);
        assert_eq!(config.listeners[0].dynamic_security.as_ref(), Some(active));
        assert!(config.listeners[1].dynamic_security.is_none());
        assert_eq!(config.listeners[2].dynamic_security.as_ref(), Some(active));
    }
}

#[test]
fn dynsec_global_plugin_applies_to_local_only_and_command_line_listeners() {
    let config =
        parse(&json!({"plugins":[{"path":DYNSEC,"options":{"config_file":"dynsec.json"}}]}));
    assert!(config.dynamic_security.is_some());
    assert_eq!(
        config.listeners[0].dynamic_security,
        config.dynamic_security
    );
    let config = config.with_command_line_ports(&[1888, 1889]);
    assert!(
        config
            .listeners
            .iter()
            .all(|listener| listener.dynamic_security == config.dynamic_security)
    );
    let config =
        parse(&json!({"plugins":[{"path":DYNSEC,"options":{"password_init_file":"password"}}]}));
    assert!(config.dynamic_security.is_none());
    assert!(config.listeners[0].dynamic_security.is_none());
}

#[test]
fn dynsec_named_loads_attach_across_json_includes() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("dynsec.json"), json!({"plugins":[{"name":"dynsec","path":DYNSEC,"options":{"config_file":"dynsec.json"}}]}).to_string()).unwrap();
    let config =
        parse(&json!({"include_dir":dir.path(),"listeners":[{"port":1888,"plugins":["dynsec"]}]}));
    assert!(config.listeners[0].dynamic_security.is_some());
}

#[test]
fn dynsec_rejects_unsupported_plugins_and_invalid_scope() {
    let named = json!({"name":"dynsec","path":DYNSEC,"options":{"config_file":"dynsec.json"}});
    for config in [
        json!({"plugins":[{"path":"/opt/custom/auth.so"}]}),
        json!({"plugins":[{"path":DYNSEC,"options":{"config_file":false}}]}),
        json!({"plugins":[{"path":DYNSEC,"options":{"config_file":""}}]}),
        json!({"listeners":[{"port":1888,"plugins":["dynsec"]}]}),
        json!({"plugins":[named],"listeners":[{"port":1888}]}),
        json!({"plugins":[named,named],"listeners":[{"port":1888,"plugins":["dynsec"]}]}),
        json!({"plugins":[named],"listeners":[{"port":1888,"plugins":["dynsec","dynsec"]}]}),
        json!({"plugins":[{"path":DYNSEC,"options":{"config_file":"first.json"}},{"path":DYNSEC,"options":{"config_file":"second.json"}}]}),
    ] {
        reject(&config);
    }
}

#[test]
fn bridge_blocks_keep_address_order_identity_and_remapped_filters() {
    let config = parse(&json!({"bridges":[{
        "name":"first","addresses":["primary:1884","secondary"],"clientid":"remote","local_clientid":"local",
        "bridge_protocol_version":"mqttv50","local_cleansession":false,"start_type":"lazy","restart_timeout":[2,20,30],
        "topics":[{"pattern":"with spaces/#","direction":"both","qos":1,"local_prefix":"local/","remote_prefix":"remote/"},
                  {"pattern":"","direction":"in","qos":0,"local_prefix":"from","remote_prefix":"to"}],
    },{"name":"second","addresses":["primary"],"topics":[{"pattern":"#"}]}]}));
    let [first, second] = &config.bridges[..] else {
        panic!("expected two bridge blocks")
    };
    assert_eq!(
        first.addresses,
        [("primary".into(), 1884), ("secondary".into(), 1883)]
    );
    assert_eq!(first.remote_clientid, "remote");
    assert_eq!(first.local_clientid, "local");
    assert!(!first.default_local_clientid && !first.default_remote_clientid);
    assert_eq!(first.protocol, mqx_bridge::Protocol::V5);
    assert_eq!(first.start, mqx_bridge::Start::Lazy);
    assert_eq!(first.local_clean_session, Some(false));
    assert_eq!(
        first.restart,
        mqx_bridge::Restart {
            initial_ms: 2000,
            base_ms: 2000,
            cap_ms: 20000,
            stable_secs: 30
        }
    );
    assert_eq!(first.topics[0].local_filter, "local/with spaces/#");
    assert_eq!(first.topics[0].remote_filter, "remote/with spaces/#");
    assert_eq!(first.topics[1].local_filter, "from");
    assert_eq!(first.topics[1].remote_filter, "to");
    assert_eq!(
        second.local_clientid,
        format!("local.{}", second.remote_clientid)
    );
    assert!(second.default_local_clientid && second.default_remote_clientid);
}

#[test]
fn malformed_bridge_blocks_fail_at_config_load() {
    let valid = json!({"name":"one","addresses":["host"],"topics":[{"pattern":"#"}]});
    for input in [
        json!({"topics":[{"pattern":"#"}]}),
        json!({"bridges":[{"name":"one","topics":[{"pattern":"#"}]}]}),
        json!({"bridges":[{"name":"one","addresses":["host"]}]}),
        bridge_options(json!({"addresses":["host:0"]})),
        bridge_options(json!({"addresses":"host"})),
        bridge_options(json!({"topics":[{"pattern":"","direction":"both"}]})),
        bridge_options(json!({"topics":[{"pattern":"#","direction":"invalid"}]})),
        bridge_options(json!({"topics":[{"pattern":"#","qos":"1"}]})),
        json!({"bridges":[valid,valid]}),
    ] {
        reject(&input);
    }
}

#[test]
fn persistence_paths_preserve_spaces_and_autosave_settings() {
    let default = ServerConfig::default().persistence;
    assert!(!default.enabled);
    assert_eq!(default.autosave_interval, 1800);
    assert!(!default.autosave_on_changes);
    assert_eq!(default.mosquitto_path(), Path::new("mosquitto.db"));
    let config = parse(&json!({
        "persistence":true,"persistence_location":"/path name","persistence_file":"custom.db",
        "autosave_interval":-1,"autosave_on_changes":true,
    }))
    .persistence;
    assert!(config.enabled);
    assert_eq!(config.mosquitto_path(), Path::new("/path name/custom.db"));
    assert_eq!(config.autosave_interval, 0);
    assert!(config.autosave_on_changes);
    assert!(!parse(&json!({"persistence":false})).persistence.enabled);
    assert!(
        parse(&json!({"retained_persistence":true}))
            .persistence
            .enabled
    );
    reject(&json!({"persistence":false,"retained_persistence":true}));
}

#[cfg(unix)]
#[test]
fn port_zero_uses_the_socket_path_instead_of_a_tcp_hostname() {
    let config = parse(
        &json!({"listeners":[{"port":0,"unix_socket_path":"mqtt socket.sock"},{"port":1883,"host":"localhost"}]}),
    );
    assert!(!config.local_only);
    let [unix, tcp] = config.listeners.as_slice() else {
        panic!("expected Unix and TCP listeners")
    };
    assert_eq!(unix.port, 0);
    assert_eq!(
        unix.unix_socket_path.as_deref(),
        Some(Path::new("mqtt socket.sock"))
    );
    assert_eq!(unix.host, None);
    assert_eq!(tcp.host.as_deref(), Some("localhost"));
    assert_eq!(tcp.unix_socket_path, None);
    reject(&json!({"listeners":[{"port":0,"host":"localhost"}]}));
}

#[test]
fn http_api_configuration_uses_listener_options() {
    let config = parse(
        &json!({"sys_interval":0,"listeners":[{"port":9883,"protocol":"http_api","http_dir":".","require_certificate":true}]}),
    );
    assert_eq!(config.sys_interval, 0);
    assert_eq!(config.listeners[0].protocol, ListenerProtocol::HttpApi);
    assert!(config.listeners[0].http_dir.as_ref().unwrap().is_absolute());
    assert!(config.listeners[0].tls.require_certificate);
    assert_eq!(ServerConfig::default().sys_interval, 10);
}

#[test]
fn websocket_and_proxy_transport_options_are_preserved_in_configuration() {
    let config = parse(&json!({"websockets_headers_size":8192,"listeners":[{
        "port":1888,"protocol":"websockets","websockets_origin":["https://first.example","https://second.example"],
        "http_dir":".","enable_proxy_protocol":2,"proxy_protocol_v2_require_tls":true,
    }]}));
    let listener = &config.listeners[0];
    assert_eq!(listener.protocol, ListenerProtocol::Websockets);
    assert_eq!(
        listener.websockets_origins,
        ["https://first.example", "https://second.example"]
    );
    assert!(listener.http_dir.as_ref().unwrap().is_absolute());
    assert_eq!(listener.enable_proxy_protocol, Some(ProxyProtocol::V2));
    assert!(listener.proxy_protocol_v2_require_tls);
    assert_eq!(config.limits.packet_buffer_size, 8192);
}

#[test]
fn log_none_clears_previous_selections_but_not_following_selections() {
    let config = parse(&json!({
        "log_type":["error","none","notice"],"log_dest":["stderr","none","stdout",{"file":"/tmp/broker logs"}],
        "connection_messages":false,
    }));
    assert_eq!(
        config.log.types.into_iter().collect::<Vec<_>>(),
        [LogType::Notice]
    );
    assert_eq!(
        config.log.destinations.into_iter().collect::<Vec<_>>(),
        [
            LogDestination::Stdout,
            LogDestination::File("/tmp/broker logs".into())
        ]
    );
    assert!(!config.log.connection_messages);
}

#[test]
fn shared_database_rejects_mixed_authorities_and_ambiguous_ownership() {
    let db = json!({"node_id": 2, "connection_file": "/secrets/pg"});
    let mut config = json!({"shared_database": db});
    let parsed = parse(&config);
    assert_eq!(parsed.shared_database.unwrap().node_id, 2);
    assert!(!parsed.auto_recover);
    for (key, value) in [
        ("cluster", cluster()["cluster"].clone()),
        ("persistence", json!(true)),
        ("auto_recover", json!(true)),
        ("auto_recover_timeout", json!(1000)),
        ("aws_iot_config", json!("aws.json")),
    ] {
        config[key] = value;
        reject(&config);
        config.as_object_mut().unwrap().remove(key);
    }
    for invalid in [
        json!({"node_id":0,"connection_file":"pg"}),
        json!({"node_id":1,"connection_file":""}),
        json!({"node_id":1,"password":"do-not-log"}),
        json!({"node_id":1,"connection_file":"pg","cluster":"wrong"}),
    ] {
        reject(&json!({"shared_database":invalid}));
    }
}

fn cluster() -> Value {
    json!({"cluster":{
        "node_id":u64::MAX, "bind":"[::]:9001", "data_dir":"raft storage",
        "peers":{"2":"192.0.2.2:9002","18446744073709551615":"[::1]:9001"},
    }})
}

fn cluster_tls(overrides: Value) -> Value {
    let mut config = cluster();
    config["cluster"]["cafile"] = json!("secrets/cluster CA.pem");
    config["cluster"]["certfile"] = json!("secrets/node.pem");
    config["cluster"]["keyfile"] = json!("secrets/node.key");
    config["cluster"]
        .as_object_mut()
        .unwrap()
        .extend(overrides.as_object().unwrap().clone());
    config
}

#[test]
fn cluster_membership_and_default_deadlines_reach_the_raft_config() {
    assert!(ServerConfig::default().cluster.is_none());
    let config = parse(&cluster_tls(json!({}))).cluster.unwrap();
    assert_eq!(config.node_id, u64::MAX);
    assert_eq!(config.raft_addr, "[::]:9001".parse().unwrap());
    assert_eq!(config.peers[&2], "192.0.2.2:9002".parse().unwrap());
    assert_eq!(config.peers[&u64::MAX], "[::1]:9001".parse().unwrap());
    assert_eq!(config.data_dir, Path::new("raft storage"));
    let ClusterSecurity::Tls {
        ca_file,
        cert_file,
        key_file,
    } = config.security
    else {
        panic!("expected TLS")
    };
    assert_eq!(ca_file, Path::new("secrets/cluster CA.pem"));
    assert_eq!(cert_file, Path::new("secrets/node.pem"));
    assert_eq!(key_file, Path::new("secrets/node.key"));
    assert_eq!(config.max_snapshot_size, DEFAULT_MAX_SNAPSHOT_SIZE);
    assert_eq!(config.heartbeat_interval, Duration::from_millis(100));
    assert_eq!(config.election_timeout_min, Duration::from_millis(400));
    assert_eq!(config.election_timeout_max, Duration::from_millis(800));
    assert_eq!(config.lease_interval, Duration::from_millis(1000));
    assert_eq!(config.lease_timeout, Duration::from_millis(5000));
    assert_eq!(config.request_timeout, Duration::from_millis(5000));
    let custom = cluster_tls(json!({
        "heartbeat_interval":150,"election_timeout":[360,700],"lease_interval":1700,"lease_timeout":4800,
        "request_timeout":6900,"max_snapshot_size":123456,
    }));
    let config = parse(&custom).cluster.unwrap();
    assert_eq!(config.heartbeat_interval, Duration::from_millis(150));
    assert_eq!(config.election_timeout_min, Duration::from_millis(360));
    assert_eq!(config.election_timeout_max, Duration::from_millis(700));
    assert_eq!(config.lease_interval, Duration::from_millis(1700));
    assert_eq!(config.lease_timeout, Duration::from_millis(4800));
    assert_eq!(config.request_timeout, Duration::from_millis(6900));
    assert_eq!(config.max_snapshot_size, 123456);
}

#[test]
fn automatic_recovery_defaults_by_mode_and_validates_its_timeout() {
    assert!(ServerConfig::default().auto_recover);
    assert!(!parse(&json!({"auto_recover":false})).auto_recover);
    let standalone = parse(&json!({"auto_recover_timeout":700}));
    assert!(standalone.auto_recover);
    assert_eq!(
        standalone.auto_recover_timeout,
        Some(Duration::from_millis(700))
    );
    let mut single = cluster_tls(json!({}));
    single["cluster"]["peers"]
        .as_object_mut()
        .unwrap()
        .remove("2");
    for input in [single, cluster_tls(json!({}))] {
        let config = parse(&input);
        assert!(config.auto_recover);
        assert!(config.cluster.unwrap().auto_recover);
    }
    let mut disabled = cluster_tls(json!({}));
    disabled["auto_recover"] = json!(false);
    assert!(!parse(&disabled).cluster.unwrap().auto_recover);
    for extra_peer in [false, true] {
        let mut input = cluster_tls(json!({}));
        if extra_peer {
            input["cluster"]["peers"]["3"] = json!("192.0.2.3:9003");
        }
        input["auto_recover"] = json!(true);
        input["auto_recover_timeout"] = json!(1200);
        let cluster = parse(&input).cluster.unwrap();
        assert!(cluster.auto_recover);
        assert_eq!(
            cluster.auto_recover_timeout,
            Some(Duration::from_millis(1200))
        );
    }
    reject(&json!({"auto_recover":false,"auto_recover_timeout":700}));
}

#[test]
fn membership_generation_can_exclude_the_local_node_but_bootstrap_cannot() {
    let mut input = cluster_tls(json!({
        "node_id":1,"bind":"127.0.0.1:7001","data_dir":"node1",
        "peers":{"2":"127.0.0.1:7002"},"membership_generation":17,
    }));
    let config = parse(&input);
    assert!(!config.auto_recover);
    let config = config.cluster.unwrap();
    assert_eq!(config.membership_generation, 17);
    assert!(!config.peers.contains_key(&1));
    assert!(!config.auto_recover);
    input["auto_recover"] = json!(true);
    reject(&input);
    let join = parse(&cluster_tls(json!({"join":true}))).cluster.unwrap();
    assert!(join.join && join.auto_recover);
}

#[test]
fn partial_or_conflicting_cluster_configuration_fails_at_startup() {
    for options in [
        json!({"lease_timeout":8000}),
        json!({"node_id":0}),
        json!({"node_id":2}),
        json!({"node_id":2,"bind":"localhost:9002"}),
        json!({"node_id":2,"bind":"[::]:0"}),
        json!({"node_id":2,"bind":"127.0.0.1:9002"}),
        json!({"node_id":2,"bind":"127.0.0.1:9002","data_dir":"state"}),
        json!({"node_id":2,"bind":"127.0.0.1:9002","data_dir":"state","peers":{"3":"127.0.0.1:9003"}}),
        json!({"peers":{"0":"[::1]:9002"}}),
        json!({"peers":{"2":"0.0.0.0:9002"}}),
        json!({"election_timeout":[100]}),
        json!({"request_timeout":0}),
    ] {
        reject(&json!({"cluster":options}));
    }
    for (key, value) in [
        ("unknown", json!(1)),
        ("state_format", json!(2)),
        ("qos1_replay_batch", json!(true)),
    ] {
        let input = cluster_tls(json!({(key): value}));
        assert_eq!(
            ServerConfig::parse(&input.to_string())
                .unwrap_err()
                .to_string(),
            format!("Error: Unknown configuration variable '{key}'. (at <config>, $.cluster)")
        );
    }
    assert!(ServerConfig::parse(r#"{"cluster":{"node_id":18446744073709551616}}"#).is_err());
    for options in [
        json!({"peers":{"2":"192.0.2.2:9002","3":"192.0.2.2:9002","18446744073709551615":"[::1]:9001"}}),
        json!({"lease_interval":5000}),
        json!({"heartbeat_interval":400}),
        json!({"election_timeout":[400,400]}),
    ] {
        reject(&cluster_tls(options));
    }
}

#[test]
fn cluster_section_can_span_the_main_file_and_an_included_file() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("01-node.json"),
        r#"{"cluster":{"peers":{"1":"127.0.0.1:9001"},"insecure_plaintext":true}}"#,
    )
    .unwrap();
    let config = parse(&json!({"cluster":{"node_id":1,"bind":"127.0.0.1:9001","data_dir":"raft"},"include_dir":dir.path()})).cluster.unwrap();
    assert_eq!(config.peers[&1], config.raft_addr);
    assert!(matches!(
        config.security,
        ClusterSecurity::InsecurePlaintext
    ));
}

#[test]
fn cluster_configuration_requires_explicit_transport_security() {
    for options in [
        json!({}),
        json!({"insecure_plaintext":false}),
        json!({"cafile":"ca.pem"}),
        json!({"cafile":"ca.pem","insecure_plaintext":true}),
        json!({"insecure_plaintext":true}),
        json!({"insecure_plaintext":"yes"}),
        json!({"bind":"0.0.0.0:9001","insecure_plaintext":true}),
    ] {
        let mut input = cluster();
        input["cluster"]
            .as_object_mut()
            .unwrap()
            .extend(options.as_object().unwrap().clone());
        reject(&input);
    }
    reject(&cluster_tls(json!({"insecure_plaintext":true})));
    let secure = parse(&cluster_tls(json!({"insecure_plaintext":false})));
    assert!(matches!(
        secure.cluster.unwrap().security,
        ClusterSecurity::Tls { .. }
    ));
}

#[test]
fn snapshot_size_limit_matches_the_cluster_storage_bounds() {
    for size in [
        1,
        64 * 1024 * 1024 + 1,
        256 * 1024 * 1024 + 1,
        MAX_SNAPSHOT_SIZE,
    ] {
        let input = cluster_tls(json!({"max_snapshot_size":size}));
        assert_eq!(parse(&input).cluster.unwrap().max_snapshot_size, size);
    }
    for size in [0, MAX_SNAPSHOT_SIZE + 1] {
        reject(&cluster_tls(json!({"max_snapshot_size":size})));
    }
}

#[test]
fn storage_reserve_is_automatic_unless_configured() {
    assert_eq!(
        parse(&cluster_tls(json!({})))
            .cluster
            .unwrap()
            .storage_reserve,
        None
    );
    for size in [0, 4096, MAX_STORAGE_RESERVE] {
        let config = parse(&cluster_tls(json!({"storage_reserve":size})));
        assert_eq!(config.cluster.unwrap().storage_reserve, Some(size));
    }
    for value in [json!(MAX_STORAGE_RESERVE + 1), json!(-1), json!("1G")] {
        reject(&cluster_tls(json!({"storage_reserve":value})));
    }
}

#[test]
fn builtin_websockets_accept_libwebsockets_log_level_without_using_it() {
    let config = parse(
        &json!({"websockets_log_level":8,"listeners":[{"port":1888,"protocol":"websockets"}]}),
    );
    assert_eq!(config.listeners[0].protocol, ListenerProtocol::Websockets);
}

#[test]
fn post_parse_tls_and_proxy_checks_apply_to_http_listeners() {
    for options in [
        json!({"certfile":"server.pem"}),
        json!({"cafile":"ca.pem"}),
        json!({"enable_proxy_protocol":2,"use_subject_as_username":true}),
    ] {
        let mut listener = json!({"port":1888,"protocol":"http_api"});
        listener
            .as_object_mut()
            .unwrap()
            .extend(options.as_object().unwrap().clone());
        reject(&json!({"listeners":[listener]}));
    }
}
