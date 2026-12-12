#![cfg(feature = "external-auth")]

use std::{fs, path::Path};

use mqx_extauth::Library;
use mqx_server::ServerConfig;
use serde_json::{Value, json};

fn kms_config() -> Value {
    json!({
        "allow_anonymous":false,"allow_zero_length_clientid":false,"acl_file":"clients.acl",
        "listeners":[{"port":8883,"host":"127.0.0.1","certfile":"broker.pem","keyfile":"broker-key.pem"}],
        "plugins":[{"path":"/usr/lib/mqext_kms.so","options":{
            "audience":"broker.example","public_key_sensor":"sensor.pem",
        }}],
    })
}

#[test]
fn kms_requires_an_effective_tls_listener_and_native_acl_without_identity_bypasses() {
    let original = kms_config();
    let config = ServerConfig::parse(&original.to_string()).unwrap();
    assert_eq!(config.external_plugins[0].library, Library::Kms);
    assert_eq!(config.listeners[0].external_plugin, Some(0));
    assert_eq!(
        config.credential_paths_for(&config.listeners[0]),
        (None, Some(Path::new("clients.acl")))
    );
    let reject = |edit: fn(&mut Value)| {
        let mut config = original.clone();
        edit(&mut config);
        assert!(
            ServerConfig::parse(&config.to_string()).is_err(),
            "{config}"
        );
    };
    for edit in [
        (|config: &mut Value| {
            config.as_object_mut().unwrap().remove("acl_file");
        }) as fn(&mut Value),
        |config| {
            let listener = config["listeners"][0].as_object_mut().unwrap();
            listener.remove("certfile");
            listener.remove("keyfile");
        },
        |config| config["allow_anonymous"] = json!(true),
        |config| {
            config
                .as_object_mut()
                .unwrap()
                .remove("allow_zero_length_clientid");
        },
        |config| config["password_file"] = json!("clients.pw"),
        |config| config["listeners"][0]["protocol"] = json!("http_api"),
        |config| config["listeners"][0]["use_username_as_clientid"] = json!(true),
        |config| config["listeners"][0]["use_identity_as_username"] = json!(true),
        |config| config["listeners"][0]["use_subject_as_username"] = json!(true),
        |config| config["plugins"][0]["deny_special_chars"] = json!(false),
    ] {
        reject(edit);
    }
}

#[test]
fn named_kms_listener_validation_does_not_apply_to_other_listeners() {
    let config = ServerConfig::parse(&json!({
        "per_listener_settings":true,
        "plugins":[{"name":"kms","path":"mqext_kms.so","options":{"audience":"broker.example","public_key_sensor":"sensor.pem"}}],
        "listeners":[
            {"port":8883,"protocol":"websockets","plugins":["kms"],"certfile":"broker.pem","keyfile":"broker-key.pem",
             "listener_allow_anonymous":false,"allow_zero_length_clientid":false,"acl_file":"clients.acl"},
            {"port":1883,"listener_allow_anonymous":true},
        ],
    }).to_string()).unwrap();
    assert_eq!(config.listeners[0].external_plugin, Some(0));
    assert_eq!(config.listeners[1].external_plugin, None);
    assert!(config.allow_anonymous_for(&config.listeners[1]));
}

#[test]
fn kms_revalidates_reload_settings_against_the_startup_plugin() {
    let original = kms_config();
    let bound = ServerConfig::parse(&original.to_string()).unwrap();
    let file = tempfile::NamedTempFile::new().unwrap();
    for edit in [
        (|config: &mut Value| config["listeners"][0]["listener_allow_anonymous"] = json!(true))
            as fn(&mut Value),
        |config| {
            config.as_object_mut().unwrap().remove("acl_file");
        },
        |config| config["listeners"][0]["use_identity_as_username"] = json!(true),
    ] {
        let mut config = original.clone();
        edit(&mut config);
        fs::write(file.path(), config.to_string()).unwrap();
        let mut fresh = ServerConfig::load_for_reload(file.path()).unwrap();
        assert!(fresh.retain_startup_plugins(&bound).is_err(), "{config}");
    }
    let mut changed = original;
    changed["plugins"][0]["options"] =
        json!({"audience":"ignored.example","public_key_sensor":"ignored.pem"});
    fs::write(file.path(), changed.to_string()).unwrap();
    let mut fresh = ServerConfig::load_for_reload(file.path()).unwrap();
    fresh.retain_startup_plugins(&bound).unwrap();
    assert_eq!(
        fresh.external_plugins[0].options,
        bound.external_plugins[0].options
    );
}
