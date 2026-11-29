# MQExtended broker configuration

MQExtended reads one UTF-8 JSON object from `-c FILE`. The file can have any
extension. `--test-config -c FILE` checks it without starting the broker;
`SIGHUP` rereads the same JSON file and reloads the settings that support
reload. Mosquitto's line-based configuration syntax is not accepted. Do not
use comments, trailing commas, duplicate object members, or `null` as a
substitute for omitting a setting. Keys are case-sensitive. Use JSON booleans
and integers, not strings such as `"true"` or `"1883"`, except inside plugin
`options`, where values must be strings.

For a local development listener:

```json
{
  "listeners": [
    {"port": 1883, "host": "127.0.0.1", "listener_allow_anonymous": true}
  ],
  "log_dest": ["stderr"],
  "log_type": ["error", "warning", "notice", "information"]
}
```

An empty object (`{}`), or an empty `listeners` array with no included
listeners, uses the broker's local-only defaults. An explicit listener with no
`host` can bind on non-loopback interfaces. Relative filenames, including
`include_dir`, resolve from the broker's working directory, not the containing
JSON file. Strings do not require special treatment for spaces: for example,
`"acl_file": "/etc/mqextended/site west.acl"`.

SIGHUP cannot change which addresses a listener binds. Restart to switch
between explicit listeners and the local-only defaults, or to change
`socket_domain` or `bind_interface`.

## Root settings

Use `listeners`, `plugins`, and `bridges` for arrays of declarations. Use a
`cluster` object for Raft settings. The AWS IoT endpoint configuration, if
used, is a separate file selected by the `aws_iot_config` path string.

| Keys | JSON value and meaning |
| --- | --- |
| `user`, `pid_file` | User name or file path string. |
| `per_listener_settings` | Boolean, default `false`. Selects whether built-in credentials and the zero-length client-ID policy belong to the root or to each listener. |
| `allow_anonymous`, `allow_zero_length_clientid`, `auto_id_prefix`, `password_file`, `acl_file` | With `per_listener_settings` off, set the global policy. The first two are booleans; the others are strings. See listener security below. |
| `global_max_clients`, `global_max_connections`, `max_inflight_bytes`, `max_queued_messages`, `max_queued_bytes` | Integer limits; zero (or a negative value) means unlimited. |
| `max_inflight_messages`, `max_keepalive` | Integers; `max_inflight_messages` accepts up to 65535, and 65535 or a nonpositive value means unlimited. `max_keepalive` is 0–65535 seconds. |
| `max_packet_size`, `message_size_limit` | Integer bytes; `max_packet_size` is at least 20, `message_size_limit` is 0–268435455. Prefer `max_packet_size`. |
| `persistent_client_expiration`, `retain_max_age` | Duration strings such as `"30d"`. Unit suffixes are `s`, `h`, `d`, `w`, `m` (30 days), or `y` (365 days). `"never"` disables the age limit; `retain_max_age` also accepts `0` or `"0"`. Defaults are `"30d"` and `"90d"`, respectively. |
| `retain_expiry_interval` | Integer scan interval in minutes, at least 1; defaults to 60 and is capped at 10,000,000. |
| `sys_interval` | Integer `$SYS` update interval in seconds, 0–65535. |
| `queue_qos0_messages`, `retain_available`, `upgrade_outgoing_qos`, `allow_duplicate_messages`, `check_retain_source`, `set_tcp_nodelay`, `enable_control_api` | Booleans. `allow_duplicate_messages` is deprecated. |
| `clientid_prefixes` | String; deprecated. |
| `packet_buffer_size`, `websockets_headers_size` | Aliases; integer bytes in 0–65535. Set at most one. |
| `persistence`, `retained_persistence` | Aliases; boolean, default `false`. Set at most one. Cluster mode stores durable state in Raft instead. |
| `persistence_file`, `persistence_location` | Filename (default `mosquitto.db`) and directory path strings. |
| `storage_kms` | Optional object. Protects standalone native snapshots or a node's Raft snapshots and WAL entry payloads with a data key wrapped by an operator-pinned AWS KMS key. See below. |
| `autosave_interval`, `autosave_on_changes` | Integer interval in seconds (default 1800) and boolean to count changes instead (default `false`). |
| `auto_recover`, `auto_recover_timeout` | Boolean and positive integer timeout in milliseconds; a timeout requires recovery to be enabled. Recovery is on by default in standalone mode, and in cluster mode only for a configured voter using state format 2. |
| `log_dest` | Array of `"stderr"`, `"stdout"`, `"syslog"`, `"topic"`, `"dlt"`, `"none"`, or `{"file":"/path/to/broker.log"}`. At most one file can be configured. Defaults to `stderr` and `dlt`. |
| `log_type` | Array with any of `"error"`, `"warning"`, `"notice"`, `"information"`, `"debug"`, `"subscribe"`, `"unsubscribe"`, `"internal"`, `"websockets"`, `"all"`, or `"none"`. Defaults to the first four. |
| `log_facility`, `log_file_max_size` | Integers. `log_facility` is 0–7 for syslog `local0`–`local7` (omitting it uses `daemon`). `log_file_max_size` is the rotation threshold in bytes (default 64 MiB); 0 disables broker-managed rotation. |
| `connection_messages`, `log_timestamp`, `log_timestamp_format` | The first two are booleans. The last is an optional format string. |
| `include_dir` | Directory path string, allowed once in the main object only. |

`"none"` in a logging array clears entries accumulated before it; `"all"` in
`log_type` enables all categories. An initially empty array replaces the
corresponding default set with no entries. `memory_limit: 0` is accepted; a
positive process-wide allocation limit is unsupported. `retry_interval`
(integer), `dhparamfile` (path string, also accepted on a listener), and
`websockets_log_level` (integer) have no effect.

The main file is applied first, followed by the `.json` files under
`include_dir`, sorted by filename using case-insensitive comparison with a
case-sensitive tie-breaker at each byte. Other extensions are ignored and
includes cannot be nested. The main file and every included file must be
regular files and together may total up to 64 MiB. Listener, plugin, and
bridge arrays append across files. Most root scalars can be overridden by a
later file; `aws_iot_config`,
`storage_kms`, `auto_recover`, `auto_recover_timeout`, root `auto_id_prefix`,
`log_timestamp_format`, `pid_file`, `persistence_file`, and `persistence_location`
can each be set only once. Setting `per_listener_settings` to `true` in any
file enables it for the entire configuration. Log declarations accumulate in
file order after the first occurrence replaces the defaults. Cluster fields
can be spread across files, but any field other than `peers` can be set only
once and each peer ID/address must be unique.

### Customer-managed storage encryption

```json
{
  "persistence": true,
  "persistence_location": "/var/lib/mqextended/data",
  "storage_kms": {
    "region": "us-east-1",
    "key_arn": "arn:aws:kms:us-east-1:123456789012:key/01234567-89ab-cdef-0123-456789abcdef",
    "origin": "https://kms.us-east-1.amazonaws.com",
    "envelope_file": "/var/lib/mqextended/keys/standalone.json",
    "credentials": {
      "access_key_id_env": "MQX_KMS_ACCESS_KEY_ID",
      "secret_access_key_env": "MQX_KMS_SECRET_ACCESS_KEY",
      "session_token_env": "MQX_KMS_SESSION_TOKEN"
    }
  }
}
```

Precreate the storage directory and a separate private envelope directory (mode `0700`, owned by the broker user). Start with empty storage; this is **not** an in-place migration of plaintext data. Grant the outbound principal `kms:GenerateDataKey` and `kms:Decrypt` on the exact symmetric key. An optional absolute `ca_file` pins a private HTTPS trust root. Omit `session_token_env` for credentials without a session token. `--test-config` validates the settings without contacting KMS. A normal start contacts the configured origin; the example real AWS origin is not a test fixture.

To restrict a KMS grant further, require `kms:EncryptionContext:purpose` to equal `mqextended-storage-at-rest-v1` and `kms:EncryptionContext:store` to equal that node's absolute `envelope_file`. Use distinct envelope paths when sharing a KMS principal across stores. Credentials need not be able to create, rotate or delete KMS keys.

On first start the broker durably saves only the KMS-wrapped data key in `envelope_file`. On restart KMS must unwrap it before the service can run. Back up that file with the encrypted storage and restore it to the **same absolute path**: the encryption context includes the path. Do not delete the envelope, change its KMS key ARN or lose permission to decrypt it. Deleting the KMS key can make backups permanently unreadable. Removing `storage_kms` does not decrypt an existing store.

Before accepting clients, a new standalone broker writes an authenticated empty snapshot; it does not wait for the first autosave to record the encryption mode. If initialization is interrupted after staging begins, restart with the original envelope. On reload, the broker refuses to switch to a destination containing an existing native or Mosquitto database; restart to load that database instead.

The broker keeps the unwrapped data key in process memory while it is running. Revoking KMS access prevents a subsequent start; it does not erase an already running broker's key. Bind credential/key changes by restarting. Authenticated encryption detects modification, not replacement with an older complete backup. Protect backup versions, envelope files and credentials against rollback independently.

For Raft, configure `storage_kms` on **each** node, set `cluster.state_format` to `2`, set root `auto_recover` to `false`, leave standalone `persistence` disabled, and give each node its own envelope. The encrypted data key stays local: configure peer mTLS independently to protect traffic. Raft indices, votes, node identity, file names and sizes remain visible. Logs, operator configuration, process memory, swap and external service output are outside this storage boundary. This setting does not provision AWS IAM roles or implement the AWS `UpdateEncryptionConfiguration` API.

## Listeners

Each object in `listeners` needs an integer `port` in 1–65535. For a Unix
domain socket, set `port` to `0` and supply `unix_socket_path` instead of
`host` (Unix only). Listener options belong inside their listener object even
if there is only one listener. JSON object member order never determines scope.

| Keys | JSON value and meaning |
| --- | --- |
| `host`, `unix_socket_path`, `bind_interface` | Host/address, socket pathname, or Linux interface name strings. |
| `protocol`, `socket_domain` | Strings: `"mqtt"` (default), `"websockets"`, or `"http_api"`; `"ipv4"` or `"ipv6"` (omitted allows either). |
| `max_connections`, `max_qos`, `maximum_qos`, `max_topic_alias`, `max_topic_alias_broker` | Integers. Nonpositive `max_connections` is unlimited. `maximum_qos` aliases `max_qos` (0–2, use at most one); alias limits are 0–65535. |
| `accept_protocol_versions` | Nonempty array of integers chosen from `3` (MQTT 3.1), `4` (3.1.1) and `5` (5.0); defaults to all three. |
| `mount_point`, `use_username_as_clientid` | Topic prefix without wildcards (string) and username-to-client-ID mapping (boolean). |
| `listener_allow_anonymous`, `listener_auto_id_prefix` | Boolean and string (at most 50 bytes) to override the listener's anonymous and generated client-ID prefix defaults. Valid in either security mode. |
| `cafile`, `capath`, `certfile`, `keyfile`, `crlfile` | TLS path strings. Set the certificate and key together. `cafile` or `capath` requires both. |
| `ciphers`, `ciphers_tls1.3`, `tls_version` | TLS cipher list strings and version `"tlsv1.2"` (default, allows TLS 1.3 too) or `"tlsv1.3"`. `tls_keyform` accepts only `"pem"`; listener PSK and OpenSSL engine settings are unsupported. |
| `require_certificate`, `disable_client_cert_date_checks`, `use_identity_as_username`, `use_subject_as_username` | TLS client certificate policy booleans. The identity mapping uses the certificate subject's common name; subject mapping uses the subject. |
| `websockets_origin`, `http_dir` | Array of allowed WebSocket origin strings and an existing directory path string for static content. |
| `enable_proxy_protocol`, `proxy_protocol_v2_require_tls` | Integer `1` or `2` and boolean. Enable only behind a trusted proxy. Version 2 cannot be combined with listener TLS cert/key or subject-to-username mapping. |
| `aws_iot_certificate` | Boolean (default `false`) to opt an MQTT or WebSocket listener into AWS IoT client certificate authentication. Requires `aws_iot_config`, `certfile`, `keyfile`, `cafile` or `capath`, and `require_certificate: true`. Cannot be combined with PROXY protocol, username/client-ID mapping, or a mount point. |
| `aws_iot_websocket` | Optional hostname or IP authority string for signed AWS IoT WebSocket requests, e.g. `"iot.example.net:9443"`. Include the port for a non-default public WSS port. Requires TCP `websockets` with `certfile`, `keyfile`, and `aws_iot_config`; incompatible with PROXY protocol, required client certificates, AWS IoT certificate authentication, username/client-ID mapping, or a mount point. |
| `aws_iot_authorizer` | Optional public DNS authority string for a dedicated AWS IoT custom authorizer listener, e.g. `"iot.example.net:8883"`. This selects the listener mode, not an authorizer by name. TLS SNI requires a DNS hostname (`localhost` is valid; IP literals are not). Requires TCP `mqtt` or `websockets` with `certfile`, `keyfile`, and `aws_iot_config`. Cannot be combined with `aws_iot_websocket`, client certificate authentication, PROXY protocol, username/client-ID mapping, or a mount point. |
| `aws_iot_domain` | Optional object with `configuration_name` (AWS IoT domain configuration name), `domain_name` (DNS hostname), `server_certificate_arn` (certificate ARN), and optionally `security_policy` (TLS security policy name). All are strings. Requires `aws_iot_config` and associates that domain configuration with a dedicated matching AWS IoT certificate-authenticated MQTT or SigV4 WebSocket listener. |
| `plugins` | Array of plugin objects or strings naming configured plugins. |

Explicit listeners default to denying anonymous access. With
`per_listener_settings: false`, root `allow_anonymous` controls the default
and `listener_allow_anonymous` can override it. With `per_listener_settings:
true`, the built-in `password_file`, `acl_file`, `allow_zero_length_clientid`,
`allow_anonymous`, and `auto_id_prefix` must be set on individual listeners,
not at the root. Do not set both anonymous or client-ID prefix spellings on
the same listener. Changes to the AWS IoT listener opt-ins require a restart.

An AWS IoT domain listener must set `tls_version` to `"tlsv1.3"` and omit
`ciphers` and `ciphers_tls1.3`. The only supported `security_policy` is
`"IoTSecurityPolicy_TLS13_1_3_2022_10"`, which is also the default when omitted.

## Plugins

An unnamed plugin in the root `plugins` array is global. A named root plugin
is attached by including its name in each target listener's `plugins` array.
Putting the object directly in that listener's array attaches it there only,
regardless of `per_listener_settings`. A named object can also be referenced
from another listener. Names must be unique. Declarations initialize in file
order: root entries first within each file, then listener objects in listener
and plugin array order. References select attachments, not initialization
order; a reference may point to a declaration in any included file.

```json
{
  "plugins": [
    {
      "name": "device-auth",
      "path": "/usr/lib/mosquitto_dynamic_security.so",
      "options": {"config_file": "/etc/mqextended/device security.json"}
    }
  ],
  "listeners": [
    {"port": 1883, "host": "127.0.0.1", "plugins": ["device-auth"]}
  ]
}
```

`path` is a string whose library filename selects a supported implementation.
`name` is optional. `options` is an optional object mapping keys (without
`plugin_opt_` or `auth_opt_`) to strings; for example, use `"true"` for a
plugin option that expects that string. Plugin option values are passed
without trimming. `deny_special_chars` is a boolean for the compatible
external auth plugins; it defaults to `true` for them. Initialized plugins,
options and attachments are startup-only. The broker rejects combinations
whose authentication or ACL callbacks cannot be represented safely. See
[authentication plugins](auth-plugins.md) for plugin-specific settings.

## Cluster

Fields have no `cluster_` prefix inside `cluster`.

```json
{
  "listeners": [{"port": 1883, "host": "127.0.0.1"}],
  "cluster": {
    "node_id": 1,
    "bind": "127.0.0.1:1884",
    "peers": {"1": "127.0.0.1:1884"},
    "data_dir": "/var/lib/mqextended/raft",
    "election_timeout": [600, 1200],
    "insecure_plaintext": true
  }
}
```

Plaintext in this example is for an isolated local setup, not a shared
network. Use `cafile`, `certfile`, and `keyfile` together (path strings) for
mutual TLS between nodes. `insecure_plaintext` (boolean) cannot coexist with
those TLS paths and does not allow a wildcard bind address.

- `node_id` is a positive integer; `bind` is an `IP:port` string (bracket IPv6
  literals). `data_dir` is a path string. Each entry in `peers` maps the
  decimal string of a positive node ID to a routable `IP:port` string.
- `heartbeat_interval`, `lease_interval`, `lease_timeout`, and
  `request_timeout` are positive integer milliseconds. `election_timeout` is
  `[minimum, maximum]` in positive integer milliseconds; the minimum must
  exceed the heartbeat interval and be lower than the maximum. The lease
  timeout must exceed the lease interval.
- `join` and `qos1_replay_batch` are booleans. `membership_generation` is a
  nonnegative integer; `state_format` is `1` or `2` (dynamic membership
  requires `2`).
- `max_snapshot_size` and `storage_reserve` are integer byte counts.
- `kubernetes_rollout` is an array of unique StatefulSet names in ascending
  voter-ID order, with one name per configured voter including this node.

See [clustering](cluster.md) for membership, TLS and rollout instructions.

## Bridges

Each object in `bridges` has a unique `name` and nonempty `addresses` and
`topics` arrays. Address strings accept a hostname, IP, or `host:port` with a
nonzero port number. Bracket IPv6 literals when specifying a port. Omitting the
port uses 1883.

```json
{
  "bridges": [
    {
      "name": "factory",
      "addresses": ["mqtt.example.net:8883"],
      "bridge_cafile": "/etc/ssl/certs/remote-ca.pem",
      "bridge_protocol_version": "mqttv50",
      "restart_timeout": [2, 20, 30],
      "topics": [
        {"pattern": "machines/#", "direction": "out", "qos": 1, "remote_prefix": "site-west/"}
      ]
    }
  ]
}
```

Topics have a required filter `pattern` string, `direction` of `"out"`
(default), `"in"`, or `"both"`, and integer `qos` of 0 (default), 1, or 2.
`local_prefix` and `remote_prefix` are optional topic name strings without
wildcards. An empty `pattern` is a pure remapping and requires both prefixes.

| Keys | JSON value |
| --- | --- |
| `local_clientid`, `remote_clientid`, `local_username`, `remote_username`, `local_password`, `remote_password`, `notification_topic` | Strings. `clientid`, `username`, and `password` are aliases for the corresponding `remote_` keys; do not use both spellings. |
| `cleansession`, `local_cleansession`, `notifications`, `notifications_local_only`, `round_robin`, `try_private`, `bridge_attempt_unsubscribe`, `bridge_outgoing_retain` | Booleans. |
| `idle_timeout`, `keepalive_interval`, `bridge_session_expiry_interval` | Integer seconds. |
| `threshold`, `bridge_max_packet_size`, `bridge_receive_maximum`, `bridge_max_topic_alias`, `bridge_tcp_user_timeout` | Integers, with TCP user timeout in milliseconds. |
| `restart_timeout`, `bridge_tcp_keepalive` | Integer fixed restart delay, or `[base, cap, stable]` (cap and stable are optional, all times in seconds); TCP keepalive is `[idle, interval, counter]` with positive integers and times in seconds. |
| `start_type`, `bridge_reload_type`, `bridge_protocol_version` | Strings: `"automatic"`, `"lazy"`, or `"once"`; `"immediate"` or `"lazy"`; `"mqttv31"`, `"mqttv311"`, or `"mqttv50"`. |
| `bridge_bind_address`, `bridge_cafile`, `bridge_capath`, `bridge_certfile`, `bridge_keyfile`, `bridge_alpn`, `bridge_ciphers`, `bridge_ciphers_tls1.3`, `bridge_tls_version`, `bridge_identity`, `bridge_psk` | Strings. `bridge_psk` is a hexadecimal key used with `bridge_identity`. |
| `bridge_tls_use_os_certs`, `bridge_require_ocsp`, `bridge_insecure` | Booleans. `bridge_insecure` disables hostname verification, not certificate chain verification. |

`address` is an alias for `addresses` and also takes an array. Only one
spelling may be used in a bridge object.
