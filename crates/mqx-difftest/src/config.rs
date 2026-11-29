//! The shared scenario vocabulary is Mosquitto text; only the reference reads it.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

type Object = Map<String, Value>;

#[derive(Debug, thiserror::Error)]
#[error("fixture configuration line {line}, '{directive}': {message}")]
pub struct JsonConfigError {
    line: usize,
    directive: String,
    message: &'static str,
}

/// Translate shared Mosquitto scenario text into MQExtended's native JSON.
///
/// This is a fixture helper, not a migration tool. It does not read legacy
/// includes or guess at the meaning of unknown or unrepresentable directives.
pub fn json_config(text: &str) -> Result<String, JsonConfigError> {
    let mut config = Config::default();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim_start_matches(' ');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, raw) = line.split_once(' ').unwrap_or((line, ""));
        config
            .directive(Directive { key, raw })
            .map_err(|message| JsonConfigError {
                line: index + 1,
                directive: key.into(),
                message,
            })?;
    }
    Ok(config.finish().to_string())
}

#[derive(Default)]
struct Config {
    root: Object,
    cluster: Object,
    listeners: Vec<Object>,
    bridges: Vec<Object>,
    plugins: Vec<Object>,
    names: BTreeMap<String, usize>,
    attachments: Vec<(usize, usize)>,
    listener: Option<usize>,
    plugin: Option<usize>,
    default_listener: Option<usize>,
    per_listener: bool,
    security_seen: bool,
}

impl Config {
    fn directive(&mut self, d: Directive<'_>) -> Result<(), &'static str> {
        let key = d.key;
        match key {
            "listener" => {
                let words = d.arguments(1, 2)?;
                let port = integer(words[0])?;
                let endpoint = words.get(1).copied();
                let mut listener = Object::new();
                listener.insert("port".into(), json!(port));
                if port == 0 {
                    let path = endpoint.ok_or("Unix listeners require a socket path")?;
                    listener.insert("unix_socket_path".into(), json!(path));
                } else if let Some(host) = endpoint {
                    listener.insert("host".into(), json!(host));
                }
                self.listener = Some(self.listeners.len());
                self.listeners.push(listener);
            }
            "port" | "bind_address" => {
                let index = *self.default_listener.get_or_insert_with(|| {
                    self.listeners
                        .push(Object::from_iter([("port".into(), json!(1883))]));
                    self.listeners.len() - 1
                });
                self.listener = Some(index);
                let listener = &mut self.listeners[index];
                if key == "port" {
                    listener.insert("port".into(), d.scalar(Integer)?);
                } else {
                    set_unique(listener, "host", d.scalar(Text)?)?;
                }
            }
            "per_listener_settings" => {
                let enabled = d.boolean()?;
                if enabled && !self.per_listener && self.security_seen {
                    return Err("must precede security settings");
                }
                self.per_listener |= enabled;
                self.root.insert(key.into(), json!(self.per_listener));
            }
            "allow_anonymous"
            | "allow_zero_length_clientid"
            | "auto_id_prefix"
            | "password_file"
            | "acl_file" => {
                self.security_seen = true;
                let kind = if key.starts_with("allow_") {
                    Boolean
                } else {
                    Text
                };
                let per_listener = self.per_listener;
                let name = match (per_listener, key) {
                    (true, "allow_anonymous") => "listener_allow_anonymous",
                    (true, "auto_id_prefix") => "listener_auto_id_prefix",
                    _ => key,
                };
                let object = if per_listener {
                    self.listener()?
                } else {
                    &mut self.root
                };
                if key == "auto_id_prefix" {
                    set_unique(object, name, d.scalar(kind)?)?;
                } else {
                    object.insert(name.into(), d.scalar(kind)?);
                }
            }
            "auth_plugin" | "plugin" | "global_plugin" => {
                let listener = if key != "global_plugin" && self.per_listener {
                    Some(self.listener.ok_or("requires a listener")?)
                } else {
                    None
                };
                let index = self.declare_plugin(d.text()?, None);
                if let Some(listener) = listener {
                    self.attachments.push((listener, index));
                }
                self.security_seen = true;
            }
            "plugin_load" => {
                let (name, path) = d
                    .text()?
                    .split_once(' ')
                    .ok_or("requires a name and path")?;
                if self.names.contains_key(name) {
                    return Err("duplicate plugin name");
                }
                self.declare_plugin(path.trim_start_matches(' '), Some(name));
            }
            "plugin_use" => {
                let listener = self
                    .listener
                    .filter(|index| Some(*index) != self.default_listener)
                    .ok_or("requires an explicit listener")?;
                let name = d.text()?;
                let index = *self
                    .names
                    .get(name)
                    .ok_or("plugin was not previously declared")?;
                if self.attachments.contains(&(listener, index)) {
                    return Err("plugin is already attached to this listener");
                }
                self.attachments.push((listener, index));
                self.plugin = Some(index);
            }
            "auth_plugin_deny_special_chars" => {
                self.plugin()?
                    .insert("deny_special_chars".into(), d.scalar(Boolean)?);
            }
            "connection" => {
                let name = d.one()?;
                if self.bridges.iter().any(|bridge| bridge["name"] == name) {
                    return Err("duplicate bridge name");
                }
                self.bridges
                    .push(Object::from_iter([("name".into(), json!(name))]));
            }
            "address" | "addresses" | "topic" | "restart_timeout" | "bridge_tcp_keepalive" => {
                d.bridge_field(self.bridge()?)?;
            }
            "websockets_origin" => {
                append(self.listener()?, key, d.scalar(Text)?);
            }
            "accept_protocol_versions" => {
                let versions = d
                    .text()?
                    .split([',', ' ', '\t'])
                    .filter(|word| !word.is_empty())
                    .map(|word| {
                        word.parse::<u8>()
                            .ok()
                            .filter(|version| (3..=5).contains(version))
                            .map(|version| json!(version))
                            .ok_or("expected protocol versions 3, 4 or 5")
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                self.listener()?.insert(key.into(), Value::Array(versions));
            }
            "log_dest" => {
                let value = d.text()?;
                let dest = if value == "file" {
                    return Err("missing log file path");
                } else if let Some(("file", path)) = value.split_once(' ') {
                    let path = path.trim_start_matches([' ', '\t']);
                    json!({"file": path})
                } else {
                    d.scalar(Word)?
                };
                append(&mut self.root, key, dest);
            }
            "log_type" => append(&mut self.root, key, d.scalar(Word)?),
            "retain_max_age" if d.one()? == "0" => {
                self.root.insert(key.into(), json!(0));
            }
            "include_dir" => return Err("use native JSON for include directories"),
            _ if key.starts_with("cluster_") => d.cluster_field(&mut self.cluster)?,
            _ if plugin_option(key).is_some() => {
                let key = plugin_option(key).expect("plugin option");
                let value = d.raw.trim_start_matches([' ', '\t']);
                if key.len() < 3 || value.is_empty() {
                    return Err("requires a plugin option name and value");
                }
                let Value::Object(options) = self
                    .plugin()?
                    .get_mut("options")
                    .expect("declared plugin has options")
                else {
                    unreachable!("plugin options must be an object");
                };
                set_unique(options, key, json!(value))?;
            }
            _ => {
                if let Some((canonical, kind, unique)) = bridge_scalar(key) {
                    let value = d.scalar(kind)?;
                    if unique {
                        set_unique(self.bridge()?, canonical, value)?;
                    } else {
                        self.bridge()?.insert(canonical.into(), value);
                    }
                } else if let Some((kind, unique)) = listener_scalar(key) {
                    let value = d.scalar(kind)?;
                    let key = if key == "maximum_qos" { "max_qos" } else { key };
                    if unique {
                        set_unique(self.listener()?, key, value)?;
                    } else {
                        self.listener()?.insert(key.into(), value);
                    }
                } else if let Some((canonical, kind, unique)) = root_scalar(key) {
                    let value = d.scalar(kind)?;
                    if unique {
                        set_unique(&mut self.root, canonical, value)?;
                    } else {
                        self.root.insert(canonical.into(), value);
                    }
                } else {
                    return Err("no native JSON mapping");
                }
            }
        }
        Ok(())
    }

    fn listener(&mut self) -> Result<&mut Object, &'static str> {
        let index = self
            .listener
            .ok_or("requires a listener or a default listener port/bind_address")?;
        Ok(&mut self.listeners[index])
    }

    fn bridge(&mut self) -> Result<&mut Object, &'static str> {
        self.bridges
            .last_mut()
            .ok_or("requires a bridge connection")
    }

    fn declare_plugin(&mut self, path: &str, name: Option<&str>) -> usize {
        let index = self.plugins.len();
        let mut plugin =
            Object::from_iter([("path".into(), json!(path)), ("options".into(), json!({}))]);
        if let Some(name) = name {
            plugin.insert("name".into(), json!(name));
            self.names.insert(name.into(), index);
        }
        self.plugins.push(plugin);
        self.plugin = Some(index);
        index
    }

    fn plugin(&mut self) -> Result<&mut Object, &'static str> {
        let index = self.plugin.ok_or("requires a plugin declaration")?;
        Ok(&mut self.plugins[index])
    }

    fn finish(mut self) -> Value {
        // Mosquitto's plugin__load_all initializes by declaration order, not
        // plugin_use order. Give local declarations private names so moving them
        // into listener scopes doesn't reorder registration or the API inventory.
        for (listener, index) in self.attachments {
            let plugin = &mut self.plugins[index];
            if !plugin.contains_key("name") {
                let mut name = format!("mqx-fixture-{index}");
                while self.names.contains_key(&name) {
                    name.push('_');
                }
                self.names.insert(name.clone(), index);
                plugin.insert("name".into(), json!(name));
            }
            append(
                &mut self.listeners[listener],
                "plugins",
                plugin["name"].clone(),
            );
        }
        for (key, objects) in [
            ("plugins", self.plugins),
            ("listeners", self.listeners),
            ("bridges", self.bridges),
        ] {
            if !objects.is_empty() {
                self.root.insert(
                    key.into(),
                    Value::Array(objects.into_iter().map(Value::Object).collect()),
                );
            }
        }
        if !self.cluster.is_empty() {
            self.root
                .insert("cluster".into(), Value::Object(self.cluster));
        }
        Value::Object(self.root)
    }
}

fn plugin_option(key: &str) -> Option<&str> {
    key.strip_prefix("plugin_opt_")
        .or_else(|| key.strip_prefix("auth_opt_"))
}

#[derive(Clone, Copy)]
struct Directive<'a> {
    key: &'a str,
    raw: &'a str,
}

impl<'a> Directive<'a> {
    fn text(self) -> Result<&'a str, &'static str> {
        let text = self.raw.trim_ascii();
        if text.is_empty() {
            Err("missing value")
        } else {
            Ok(text)
        }
    }

    fn words(self) -> impl Iterator<Item = &'a str> {
        self.raw
            .split_ascii_whitespace()
            .take_while(|word| !word.starts_with('#'))
    }

    fn arguments(self, min: usize, max: usize) -> Result<Vec<&'a str>, &'static str> {
        let words: Vec<_> = self.words().collect();
        if !(min..=max).contains(&words.len()) {
            return Err("wrong number of arguments");
        }
        Ok(words)
    }

    fn one(self) -> Result<&'a str, &'static str> {
        let mut words = self.words();
        let word = words.next().ok_or("missing value")?;
        if words.next().is_some() {
            Err("expected one value")
        } else {
            Ok(word)
        }
    }

    fn boolean(self) -> Result<bool, &'static str> {
        match self.one()? {
            "true" | "1" => Ok(true),
            "false" | "0" => Ok(false),
            _ => Err("expected a boolean"),
        }
    }

    fn scalar(self, kind: Scalar) -> Result<Value, &'static str> {
        Ok(match kind {
            Boolean => json!(self.boolean()?),
            Integer => json!(integer(self.one()?)?),
            Unsigned => json!(
                self.one()?
                    .parse::<u64>()
                    .map_err(|_| "expected a nonnegative integer")?
            ),
            Text => json!(self.text()?),
            Word => json!(self.one()?),
        })
    }

    fn bridge_field(self, bridge: &mut Object) -> Result<(), &'static str> {
        match self.key {
            "address" | "addresses" => {
                let addresses = self
                    .words()
                    .map(|addr| {
                        if addr.contains(':') {
                            addr.into()
                        } else {
                            format!("{addr}:1883")
                        }
                    })
                    .collect::<Vec<String>>();
                if addresses.is_empty() {
                    return Err("missing bridge addresses");
                }
                set_unique(bridge, "addresses", json!(addresses))?;
            }
            "topic" => append(bridge, "topics", bridge_topic(self.text()?)?),
            name => {
                let words = if name == "restart_timeout" {
                    self.arguments(1, 3)?
                } else {
                    self.arguments(3, 3)?
                };
                let numbers = words
                    .iter()
                    .map(|word| {
                        if name == "restart_timeout" {
                            word.parse::<i32>()
                                .map_err(|_| "expected a decimal integer")
                        } else {
                            integer(word)
                        }
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let value = if numbers.len() == 1 {
                    json!(numbers[0])
                } else {
                    json!(numbers)
                };
                bridge.insert(name.into(), value);
            }
        }
        Ok(())
    }

    fn cluster_field(self, cluster: &mut Object) -> Result<(), &'static str> {
        let name = self
            .key
            .strip_prefix("cluster_")
            .expect("cluster directive");
        let value = match name {
            "peer" => {
                let words = self.arguments(2, 2)?;
                let id = words[0]
                    .parse::<u64>()
                    .map_err(|_| "expected a numeric peer ID")?;
                let Value::Object(peers) = cluster.entry("peers").or_insert_with(|| json!({}))
                else {
                    unreachable!("cluster peers are an object")
                };
                return set_unique(peers, &id.to_string(), json!(words[1]));
            }
            "election_timeout" => {
                let words = self.arguments(2, 2)?;
                let times = words
                    .iter()
                    .map(|word| word.parse::<u64>())
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| "expected election timeout bounds in milliseconds")?;
                json!(times)
            }
            "kubernetes_rollout" => json!(self.arguments(1, usize::MAX)?),
            "join" | "insecure_plaintext" | "qos1_replay_batch" => self.scalar(Boolean)?,
            "node_id"
            | "membership_generation"
            | "state_format"
            | "heartbeat_interval"
            | "lease_interval"
            | "lease_timeout"
            | "request_timeout"
            | "storage_reserve"
            | "max_snapshot_size" => self.scalar(Unsigned)?,
            "bind" => self.scalar(Word)?,
            "data_dir" | "cafile" | "certfile" | "keyfile" => self.scalar(Text)?,
            _ => return Err("no native JSON mapping"),
        };
        set_unique(cluster, name, value)
    }
}

#[derive(Clone, Copy)]
enum Scalar {
    Boolean,
    Integer,
    Unsigned,
    Text,
    Word,
}
use Scalar::{Boolean, Integer, Text, Unsigned, Word};

fn integer(word: &str) -> Result<i32, &'static str> {
    let negative = word.starts_with('-');
    let word = word.strip_prefix(['-', '+']).unwrap_or(word);
    let (digits, base) =
        if let Some(digits) = word.strip_prefix("0x").or_else(|| word.strip_prefix("0X")) {
            (digits, 16)
        } else if word.starts_with('0') {
            (word, 8)
        } else {
            (word, 10)
        };
    if digits.starts_with(['+', '-']) {
        return Err("expected an integer");
    }
    let n = i64::from(u32::from_str_radix(digits, base).map_err(|_| "expected an integer")?);
    i32::try_from(if negative { -n } else { n }).map_err(|_| "integer is out of range")
}

fn set_unique(object: &mut Object, key: &str, value: Value) -> Result<(), &'static str> {
    if object.contains_key(key) {
        return Err("duplicate value");
    }
    object.insert(key.into(), value);
    Ok(())
}

fn append(object: &mut Object, key: &str, value: Value) {
    let Value::Array(items) = object
        .entry(key)
        .or_insert_with(|| Value::Array(Vec::new()))
    else {
        unreachable!("fixture collection must be an array")
    };
    items.push(value);
}

fn bridge_topic(s: &str) -> Result<Value, &'static str> {
    let (pattern, tail) = if let Some(s) = s.strip_prefix('"') {
        let (pattern, tail) = s.split_once('"').ok_or("missing closing topic quote")?;
        (pattern, tail)
    } else {
        s.split_once(' ').unwrap_or((s, ""))
    };
    let mut args = tail.split_ascii_whitespace();
    let direction = args.next().unwrap_or("out").to_ascii_lowercase();
    if !matches!(direction.as_str(), "in" | "out" | "both") {
        return Err("expected bridge topic direction in, out or both");
    }
    let mut args = args.take_while(|word| !word.starts_with('#'));
    let qos = args
        .next()
        .unwrap_or("0")
        .parse::<u8>()
        .map_err(|_| "expected bridge topic QoS")?;
    let mut topic = json!({"pattern": pattern, "direction": direction, "qos": qos});
    for field in ["local_prefix", "remote_prefix"] {
        if let Some(prefix) = args.next().filter(|prefix| *prefix != "\"\"") {
            topic[field] = json!(prefix);
        }
    }
    if args.next().is_some() {
        return Err("too many bridge topic arguments");
    }
    Ok(topic)
}

fn root_scalar(key: &str) -> Option<(&str, Scalar, bool)> {
    let field = match key {
        "allow_duplicate_messages"
        | "queue_qos0_messages"
        | "retain_available"
        | "upgrade_outgoing_qos"
        | "check_retain_source"
        | "set_tcp_nodelay"
        | "connection_messages"
        | "log_timestamp"
        | "autosave_on_changes"
        | "enable_control_api" => (key, Boolean, false),
        "persistence" | "retained_persistence" => ("persistence", Boolean, false),
        "global_max_clients"
        | "global_max_connections"
        | "max_inflight_bytes"
        | "max_inflight_messages"
        | "max_keepalive"
        | "max_packet_size"
        | "max_queued_bytes"
        | "max_queued_messages"
        | "message_size_limit"
        | "sys_interval"
        | "log_facility"
        | "retain_expiry_interval"
        | "autosave_interval"
        | "websockets_log_level"
        | "retry_interval" => (key, Integer, false),
        "memory_limit" | "log_file_max_size" => (key, Unsigned, false),
        "packet_buffer_size" | "websockets_headers_size" => ("packet_buffer_size", Integer, false),
        "persistent_client_expiration" | "retain_max_age" => (key, Word, false),
        "clientid_prefixes" | "user" | "dhparamfile" => (key, Text, false),
        "aws_iot_config"
        | "log_timestamp_format"
        | "pid_file"
        | "persistence_file"
        | "persistence_location" => (key, Text, true),
        "auto_recover" => (key, Boolean, true),
        "auto_recover_timeout" => (key, Unsigned, true),
        _ => return None,
    };
    Some(field)
}

fn listener_scalar(key: &str) -> Option<(Scalar, bool)> {
    let field = match key {
        "listener_allow_anonymous"
        | "proxy_protocol_v2_require_tls"
        | "require_certificate"
        | "use_identity_as_username"
        | "use_subject_as_username"
        | "use_username_as_clientid"
        | "disable_client_cert_date_checks" => (Boolean, false),
        "max_topic_alias"
        | "max_topic_alias_broker"
        | "enable_proxy_protocol"
        | "max_connections"
        | "max_qos"
        | "maximum_qos" => (Integer, false),
        "protocol" | "socket_domain" => (Word, false),
        "mount_point" | "cafile" | "capath" | "certfile" | "keyfile" | "ciphers"
        | "ciphers_tls1.3" | "crlfile" | "tls_keyform" => (Text, false),
        "listener_auto_id_prefix" | "tls_version" | "http_dir" | "bind_interface" => (Text, true),
        _ => return None,
    };
    Some(field)
}

fn bridge_scalar(key: &str) -> Option<(&str, Scalar, bool)> {
    let field = match key {
        "clientid" | "remote_clientid" => ("remote_clientid", Text, true),
        "username" | "remote_username" => ("remote_username", Text, true),
        "password" | "remote_password" => ("remote_password", Text, true),
        "local_clientid"
        | "local_username"
        | "local_password"
        | "notification_topic"
        | "bridge_bind_address"
        | "bridge_cafile"
        | "bridge_capath"
        | "bridge_certfile"
        | "bridge_keyfile"
        | "bridge_identity"
        | "bridge_psk"
        | "bridge_alpn"
        | "bridge_ciphers"
        | "bridge_ciphers_tls1.3"
        | "bridge_tls_version" => (key, Text, true),
        "cleansession"
        | "local_cleansession"
        | "notifications"
        | "notifications_local_only"
        | "round_robin"
        | "try_private"
        | "bridge_attempt_unsubscribe"
        | "bridge_outgoing_retain"
        | "bridge_tls_use_os_certs"
        | "bridge_require_ocsp"
        | "bridge_insecure" => (key, Boolean, false),
        "idle_timeout"
        | "keepalive_interval"
        | "threshold"
        | "bridge_receive_maximum"
        | "bridge_session_expiry_interval"
        | "bridge_max_topic_alias"
        | "bridge_max_packet_size"
        | "bridge_tcp_user_timeout" => (key, Integer, false),
        "start_type" | "bridge_protocol_version" | "bridge_reload_type" => (key, Word, false),
        _ => return None,
    };
    Some(field)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn converted(text: &str) -> Value {
        serde_json::from_str(&json_config(text).unwrap()).unwrap()
    }

    #[test]
    fn global_and_listener_settings_use_native_types_and_scope() {
        let config = converted(concat!(
            "allow_anonymous true\npacket_buffer_size 0x1000\n",
            "persistence 0\nlog_type notice\nlog_type error\nlog_dest stderr\n",
            "log_dest file log dir/broker.log\n",
            "listener 1883 127.0.0.1\nlistener_allow_anonymous false\n",
            "certfile credentials/server cert.pem\n",
            "listener 8083 127.0.0.1\nprotocol websockets\n",
            "accept_protocol_versions 3, 4, 5\n",
            "websockets_origin https://one.example\nwebsockets_origin https://two.example\n",
        ));
        assert_eq!(
            config,
            json!({
                "allow_anonymous": true,
                "packet_buffer_size": 4096,
                "persistence": false,
                "log_type": ["notice", "error"],
                "log_dest": ["stderr", {"file": "log dir/broker.log"}],
                "listeners": [
                    {"port": 1883, "host": "127.0.0.1", "listener_allow_anonymous": false,
                     "certfile": "credentials/server cert.pem"},
                    {"port": 8083, "host": "127.0.0.1", "protocol": "websockets",
                     "accept_protocol_versions": [3, 4, 5],
                     "websockets_origin": ["https://one.example", "https://two.example"]},
                ]
            })
        );
    }

    #[test]
    fn plugin_initialization_order_options_and_attachments_survive_grouping() {
        let config = converted(concat!(
            "per_listener_settings true\n",
            "listener 1883\nallow_anonymous 1\npassword_file first.pw\n",
            "plugin modules/local plugin.so\n",
            "plugin_load named modules/named.so\n",
            "global_plugin modules/global.so\n",
            "plugin_use named\nplugin_opt_query SELECT # literal  \n",
            "auth_plugin_deny_special_chars 0\n",
            "listener 2883\nplugin_use named\n",
        ));
        assert_eq!(
            config,
            json!({
                "per_listener_settings": true,
                "plugins": [
                    {"name": "mqx-fixture-0", "path": "modules/local plugin.so", "options": {}},
                    {"name": "named", "path": "modules/named.so", "deny_special_chars": false,
                     "options": {"query": "SELECT # literal  "}},
                    {"path": "modules/global.so", "options": {}},
                ],
                "listeners": [
                    {"port": 1883, "listener_allow_anonymous": true, "password_file": "first.pw",
                     "plugins": ["mqx-fixture-0", "named"]},
                    {"port": 2883, "plugins": ["named"]},
                ]
            })
        );
    }

    #[test]
    fn bridge_maps_and_cluster_peers_are_grouped() {
        let config = converted(concat!(
            "listener 0 /tmp/test.sock\n",
            "cluster_node_id 1\ncluster_bind 127.0.0.1:7883\n",
            "cluster_peer 1 127.0.0.1:7883\ncluster_peer 2 127.0.0.1:7884\n",
            "cluster_data_dir raft state\ncluster_election_timeout 500 1000\n",
            "connection edge\naddress localhost remote:2883\n",
            "topic #\ntopic \"\" in 1 local/single remote/single\n",
            "topic \"with spaces/#\" both 2 \"\" uplink/\n",
            "restart_timeout 2 5\nbridge_tcp_keepalive 1 2 3\n",
        ));
        assert_eq!(
            config,
            json!({
                "listeners": [{"port": 0, "unix_socket_path": "/tmp/test.sock"}],
                "cluster": {
                    "node_id": 1,
                    "bind": "127.0.0.1:7883",
                    "data_dir": "raft state",
                    "election_timeout": [500, 1000],
                    "peers": {"1": "127.0.0.1:7883", "2": "127.0.0.1:7884"},
                },
                "bridges": [{
                    "name": "edge",
                    "addresses": ["localhost:1883", "remote:2883"],
                    "topics": [
                        {"pattern": "#", "direction": "out", "qos": 0},
                        {"pattern": "", "direction": "in", "qos": 1,
                         "local_prefix": "local/single", "remote_prefix": "remote/single"},
                        {"pattern": "with spaces/#", "direction": "both", "qos": 2,
                         "remote_prefix": "uplink/"},
                    ],
                    "restart_timeout": [2, 5],
                    "bridge_tcp_keepalive": [1, 2, 3],
                }],
            })
        );
    }

    #[test]
    fn unknown_and_ambiguous_fixture_values_fail_without_partial_translation() {
        for text in [
            "listener 1883\nnot_a_directive 1",
            "listener 1883\npersistence maybe",
            "listener 1883\nplugin_use undeclared",
            "plugin local.so\nplugin_opt_query first\nplugin_opt_query second",
            "cluster_peer 1 localhost:1883\ncluster_peer 01 localhost:2883",
            "include_dir snippets",
        ] {
            assert!(json_config(text).is_err(), "{text}");
        }
    }
}
