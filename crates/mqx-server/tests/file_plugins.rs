use std::{fs, path::Path};

use mqx_server::ServerConfig;
use serde_json::{Value, json};

const PASSWORD: &str = "mosquitto_password_file.so";
const ACL: &str = "mosquitto_acl_file.so";
const DYNAMIC: &str = "mosquitto_dynamic_security.so";
const SPARKPLUG: &str = "mosquitto_sparkplug_aware.so";

fn parse(input: Value) -> ServerConfig {
    ServerConfig::parse(&input.to_string()).unwrap()
}

fn reject(input: Value) {
    assert!(ServerConfig::parse(&input.to_string()).is_err(), "{input}");
}

#[test]
fn global_plugins_select_stock_file_policies_and_preserve_option_strings() {
    let config = parse(json!({
        "listeners": [{"port":1888}, {"port":1889}],
        "plugins": [
            {"path":format!("/usr/lib/{PASSWORD}"),"options":{"password_file":"files/active password"}},
            {"path":format!("/usr/lib/{ACL}"),"options":{"acl_file":"files/access policy "},"deny_special_chars":false},
        ],
    }));
    for listener in &config.listeners {
        assert_eq!(
            config.credential_paths_for(listener),
            (
                Some(Path::new("files/active password")),
                Some(Path::new("files/access policy "))
            ),
        );
    }
}

#[test]
fn global_plugin_and_listener_scope_work_together() {
    let config = parse(json!({
        "per_listener_settings": true,
        "plugins": [{"path":PASSWORD,"options":{"password_file":"global.pw"}}],
        "listeners": [
            {"port":1888,"plugins":[{"path":ACL,"options":{"acl_file":"first.acl"}}]},
            {"port":1889,"acl_file":"second.acl"}, {"port":1890},
        ],
    }));
    for (listener, expected) in
        config
            .listeners
            .iter()
            .zip([Some("first.acl"), Some("second.acl"), None])
    {
        assert_eq!(
            config.credential_paths_for(listener),
            (Some(Path::new("global.pw")), expected.map(Path::new))
        );
    }
}

#[test]
fn named_loads_from_includes_share_options_only_with_attached_listeners() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("plugins.json"),
        json!({"plugins":[
            {"name":"login","path":PASSWORD,"options":{"password_file":"shared.pw"}},
            {"name":"topics","path":ACL,"options":{"acl_file":"access.acl"}},
        ]})
        .to_string(),
    )
    .unwrap();
    let config = parse(json!({"include_dir":dir.path(),"listeners":[
        {"port":1888,"plugins":["login","topics"]},{"port":1889},{"port":1890,"plugins":["login"]},
    ]}));
    assert_eq!(
        config.credential_paths_for(&config.listeners[0]),
        (Some(Path::new("shared.pw")), Some(Path::new("access.acl")))
    );
    assert_eq!(
        config.credential_paths_for(&config.listeners[1]),
        (None, None)
    );
    assert_eq!(
        config.credential_paths_for(&config.listeners[2]),
        (Some(Path::new("shared.pw")), None)
    );
}

#[test]
fn rejects_unknown_options_modules_and_invalid_attachments() {
    for (path, options) in [
        (PASSWORD.into(), json!({})),
        (PASSWORD.into(), json!({"PASSWORD_FILE":"users"})),
        (ACL.into(), json!({"password_file":"users"})),
        (ACL.into(), json!({"acl_file":""})),
        (ACL.into(), json!({"acl_file":true})),
        (
            format!("/opt/custom/lib{PASSWORD}"),
            json!({"password_file":"users"}),
        ),
        (
            format!("/opt/custom/{PASSWORD}.1"),
            json!({"password_file":"users"}),
        ),
        (
            format!("/opt/custom/{PASSWORD}/wrapper.so"),
            json!({"password_file":"users"}),
        ),
    ] {
        reject(json!({"plugins":[{"path":path,"options":options}]}));
    }
    let topics = json!({"name":"topics","path":ACL,"options":{"acl_file":"access.acl"}});
    for input in [
        json!({"plugins":[{"name":PASSWORD,"path":"/unrelated/auth.so"}],"listeners":[{"port":1888,"plugins":[PASSWORD]}]}),
        json!({"plugins":[topics],"listeners":[{"port":1888}]}),
        json!({"plugins":[topics,topics],"listeners":[{"port":1888,"plugins":["topics"]}]}),
        json!({"plugins":[topics],"listeners":[{"port":1888,"plugins":["topics","topics"]}]}),
        json!({"listeners":[{"port":1888,"plugins":["topics"]}]}),
    ] {
        reject(input);
    }
}

#[test]
fn rejects_distinct_files_with_overlapping_callbacks() {
    let global = json!({"path":PASSWORD,"options":{"password_file":"global.pw"}});
    let local = json!({"path":ACL,"options":{"acl_file":"plugin.acl"}});
    for input in [
        json!({"password_file":"direct.pw","plugins":[global]}),
        json!({"acl_file":"direct.acl","listeners":[{"port":1888,"plugins":[local]}]}),
        json!({"listeners":[{"port":1888,"plugins":[{"path":PASSWORD,"options":{"password_file":"local.pw"}}]}],"plugins":[global]}),
        json!({"plugins":[local,{"path":ACL,"options":{"acl_file":"other.acl"}}]}),
        json!({"plugins":[local,{"path":DYNAMIC,"options":{"config_file":"security.json"}}]}),
    ] {
        reject(input);
    }
}

#[test]
fn permits_redundant_and_disjoint_file_policies() {
    let config = parse(json!({
        "password_file":"same.pw", "plugins":[{"path":PASSWORD,"options":{"password_file":"same.pw"}}],
        "listeners":[
            {"port":1888,"plugins":[{"path":ACL,"options":{"acl_file":"first.acl"}}]},
            {"port":1889,"plugins":[{"path":ACL,"options":{"acl_file":"second.acl"}}]},
        ],
    }));
    for (listener, acl) in config.listeners.iter().zip(["first.acl", "second.acl"]) {
        assert_eq!(
            config.credential_paths_for(listener),
            (Some(Path::new("same.pw")), Some(Path::new(acl)))
        );
    }
    let config = parse(json!({"listeners":[
        {"port":1888,"plugins":[{"path":ACL,"options":{"acl_file":"first.acl"}}]},
        {"port":1889,"plugins":[{"path":DYNAMIC,"options":{"config_file":"security.json"}}]},
    ]}));
    assert_eq!(
        config.credential_paths_for(&config.listeners[0]),
        (None, Some(Path::new("first.acl")))
    );
    assert!(config.listeners[0].dynamic_security.is_none());
    assert_eq!(
        config.credential_paths_for(&config.listeners[1]),
        (None, None)
    );
    assert!(config.listeners[1].dynamic_security.is_some());
}

#[test]
fn reload_preserves_initialized_paths_and_rejects_new_overlap() {
    let bound = parse(
        json!({"plugins":[{"path":PASSWORD,"options":{"password_file":"active.pw"}}],"listeners":[{"port":1888}]}),
    );
    let file = tempfile::NamedTempFile::new().unwrap();
    fs::write(file.path(), r#"{"plugins":[{"path":"/unsupported.so","options":{"unknown":"option"}}],"listeners":[{"port":1888}]}"#).unwrap();
    let mut fresh = ServerConfig::load_for_reload(file.path()).unwrap();
    fresh.retain_startup_plugins(&bound).unwrap();
    assert_eq!(
        fresh.credential_paths_for(&fresh.listeners[0]).0,
        Some(Path::new("active.pw"))
    );
    assert_eq!(fresh.plugin_inventory, ["password-file"]);

    fs::write(
        file.path(),
        r#"{"listeners":[{"port":1888}],"password_file":"conflicting.pw"}"#,
    )
    .unwrap();
    let mut fresh = ServerConfig::load_for_reload(file.path()).unwrap();
    assert!(fresh.retain_startup_plugins(&bound).is_err());
}

#[test]
fn sparkplug_scope_matches_the_declaration_and_multiple_callbacks_are_rejected() {
    let config = parse(json!({"plugins":[{"path":SPARKPLUG,"options":{"ignored":"yes"}}]}))
        .with_command_line_ports(&[1888, 1889]);
    assert!(config.sparkplug_aware);
    assert!(
        config
            .listeners
            .iter()
            .all(|listener| listener.sparkplug_aware)
    );

    let config = parse(
        json!({"plugins":[{"name":"sparkplug","path":SPARKPLUG}],"listeners":[{"port":1888,"plugins":["sparkplug"]},{"port":1889}]}),
    );
    assert!(!config.sparkplug_aware);
    assert!(config.listeners[0].sparkplug_aware);
    assert!(!config.listeners[1].sparkplug_aware);

    reject(
        json!({"plugins":[{"path":SPARKPLUG}],"listeners":[{"port":1888,"plugins":[{"path":SPARKPLUG}]}]}),
    );
}

#[test]
fn plugin_inventory_is_in_load_order_and_excludes_builtins_and_inactive_dynsec() {
    let config = parse(json!({
        "plugins":[
            {"name":"topics","path":ACL},
            {"path":PASSWORD,"options":{"password_file":"login.pw"}},
            {"path":DYNAMIC},{"path":SPARKPLUG},
        ],
        "password_file":"login.pw","listeners":[{"port":1888,"plugins":["topics"]}],
    }));
    assert_eq!(
        config.plugin_inventory,
        ["acl-file", "password-file", "sparkplug-aware"]
    );
}

#[test]
fn bad_plugin_policy_data_fails_startup_not_config_syntax_check() {
    use std::{net::TcpListener, process::Command};

    let dir = tempfile::tempdir().unwrap();
    // If loading is accidentally skipped, the child must still exit rather
    // than waiting for a connection on a listener this test cannot manage.
    let occupied = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = occupied.local_addr().unwrap().port();
    let file = dir.path().join("broker.json");
    let policy = dir.path().join("policy");
    for (module, option, bad) in [
        (PASSWORD, "password_file", "sensor:bad\n"),
        (ACL, "acl_file", "topic readwrite invalid#\n"),
    ] {
        fs::write(&policy, bad).unwrap();
        let mut plugin = json!({"path":module,"options":{}});
        plugin["options"][option] = json!(policy);
        fs::write(
            &file,
            json!({
                "standalone":true, "user":"root", "listeners":[{"port":port,"host":"127.0.0.1"}],
                "plugins":[plugin], "log_dest":["stderr"],
            })
            .to_string(),
        )
        .unwrap();
        let command = || {
            let mut command = Command::new(env!("CARGO_BIN_EXE_mqextended"));
            command
                .arg("-c")
                .arg(&file)
                .env("TOKIO_WORKER_THREADS", "2");
            command
        };
        assert!(
            command()
                .arg("--test-config")
                .output()
                .unwrap()
                .status
                .success()
        );
        let output = command().output().unwrap();
        assert_eq!(output.status.code(), Some(3), "{output:?}");
    }
}
