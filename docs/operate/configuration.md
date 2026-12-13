# Broker configuration

Pass a UTF-8 JSON object to `mqextended -c FILE`. The broker does not read `mosquitto.conf`. Start with [database setup](cluster.md) for SQL or the [standalone example](../../README.md#try-it-without-a-database) to run without a database.

[Command line](#command-line) · [Root settings](#root-settings) · [Database](#database) · [Client access](#client-access) · [Listeners](#listeners) · [Plugins](#plugins) · [Bridges](#bridges) · [Reload or restart](#reload-or-restart)

## Command line

| Command or option | Effect |
| --- | --- |
| `mqextended -c FILE` | Start with one broker file. Use `include_dir` for additional files. |
| `mqextended --test-config -c FILE` | Check the configuration, database connection file and configured IoT settings. Does not bind ports, log in to SQL or test the MQTT password and ACL files. |
| `mqextended --print-schema ENGINE` | Print the [SQL scripts](../reference/database.md) without loading a broker file. |
| `mqextended --check-schema -c FILE` | Connect with the broker login and validate the installed SQL schema without running DDL. |
| `mqextended --version`, `mqextended --help` | Show the build version or CLI usage and exit. |
| `-p PORT` | Select a local MQTT port. Can be repeated. Does not override explicit listeners. |
| `-v`, `-q` | Verbose or quiet logging. Quiet takes precedence. |
| `-d` | Run as a daemon on Unix. Omit this under systemd or in a container. |

Run each schema command on its own. `--check-schema` requires SQL mode. A successful configuration check is not a running broker test.

## File format

Keys are case-sensitive. Use JSON booleans and integers, not strings such as `"true"` or `"1883"`. Plugin `options` are an exception: their values are strings. Omit unused settings; do not use comments, trailing commas, duplicate keys or `null`.

For a local development listener:

```json
{
  "standalone": true,
  "listeners": [
    {"port": 1883, "host": "127.0.0.1", "listener_allow_anonymous": true}
  ],
  "log_dest": ["stderr"],
  "log_type": ["error", "warning", "notice", "information"]
}
```

An empty object (`{}`) selects **SQL storage**, not standalone mode. With no listeners in the main file or includes, the broker adds local MQTT on 1883 and HTTP on 9883. Explicit listeners replace both defaults. Omitting `host` on an explicit listener can expose it beyond loopback.

Relative paths in the broker JSON, including `include_dir`, resolve from the broker's **working directory**, not the JSON file's directory. The bundled service works in `/var/lib/mqextended`. Use absolute paths for service files.

## Root settings

Use arrays for [listeners](#listeners), [plugins](#plugins) and [bridges](#bridges). Review [defaults that differ from Mosquitto](../reference/mosquitto-compatibility.md#defaults), especially for long-lived sessions and offline queues.

### Process and access

| Keys | JSON value and meaning |
| --- | --- |
| `user`, `pid_file` | User name or file path string. |
| `per_listener_settings` | Boolean, default `false`. Selects whether built-in credentials and the zero-length client-ID policy belong to the root or to each listener. |
| `allow_anonymous`, `allow_zero_length_clientid`, `auto_id_prefix`, `password_file`, `acl_file` | With `per_listener_settings` off, set the global policy. The first two are booleans; the others are strings. See listener security below. |
| `include_dir` | Directory path string, allowed once in the main object only. See [included files](#included-files). |
| `aws_iot_config` | Path to a separate [AWS IoT endpoint file](../aws-iot/endpoint.md). Omit to disable the extension. This is unrelated to RDS login. |
| `enable_control_api` | Boolean. Enables the [MQTT broker control API](monitoring.md#mqtt-broker-control-api), not the HTTP listener. |
| `sys_interval` | Integer `$SYS` update interval in seconds, 0–65535. `0` disables publication. |

### Limits and delivery

| Keys | JSON value and meaning |
| --- | --- |
| `global_max_clients` | Up to 100,000 sessions by default, including disconnected clients. An existing client ID can reconnect at the limit. |
| `global_max_connections`, `max_inflight_bytes`, `max_queued_messages`, `max_queued_bytes` | Integer limits. The queue defaults to 1,000 messages and 16 MiB per client. |
| `max_subscriptions_per_client`, `global_max_subscriptions` | 1,024 filters per session and 1,000,000 in total. Replacing an existing filter does not use a new slot. Shared filters count for each member. |
| `global_max_retained_messages`, `global_max_retained_bytes` | 100,000 topics and 256 MiB of retained payloads. To clear a topic even at the limit, publish an empty retained payload to it. |
| `global_max_queued_messages`, `global_max_queued_bytes` | 1,000,000 messages and 1 GiB of payloads across session inboxes and wills waiting for an ACL decision. Includes in-flight deliveries, incoming QoS 2 and deliveries waiting for ACL checks. Each subscriber’s copy counts separately. |
| `max_journal_bytes` | SQL only. Pause admission at 256 MiB of committed journal data and resume below 75% of the threshold. Checked every second, not a hard disk quota. |
| `memory_high_watermark` | Linux only. Process RSS in bytes at which the broker refuses new MQTT work. Default `0` (off). Requires a restart. |
| `max_inflight_messages`, `max_keepalive` | Integers; `max_inflight_messages` accepts up to 65535, and 65535 or a nonpositive value means unlimited. `max_keepalive` is 0–65535 seconds. |
| `max_packet_size`, `message_size_limit` | Integer bytes; `max_packet_size` is at least 20, `message_size_limit` is 0–268435455. Prefer `max_packet_size`. |
| `persistent_client_expiration`, `retain_max_age` | Duration strings such as `"30d"`. Unit suffixes are `s`, `h`, `d`, `w`, `m` (30 days), or `y` (365 days). `"never"` disables the age limit; `retain_max_age` also accepts `0` or `"0"`. Defaults are `"30d"` and `"90d"`, respectively. |
| `retain_expiry_interval` | Integer scan interval in minutes, at least 1; defaults to 60 and is capped at 10,000,000. |
| `queue_qos0_messages`, `retain_available`, `upgrade_outgoing_qos`, `allow_duplicate_messages`, `check_retain_source`, `set_tcp_nodelay` | Booleans. `allow_duplicate_messages` is deprecated. |
| `clientid_prefixes` | String; deprecated. |
| `packet_buffer_size`, `websockets_headers_size` | Aliases; integer bytes in 0–65535. Set at most one. |

The suffix `m` means **months**, not minutes. Setting `retain_max_age` to `"never"` removes only the additional retained limit, not the [90-day message lifetime](../reference/mosquitto-compatibility.md#defaults).

Set a count or byte limit above to `0` to disable that limit. At capacity the broker refuses new sessions or filters and drops new deliveries that would exceed the queue budget. It does not evict another client's messages to make space. An oversized retained replacement leaves the old value in place.

For example, `"retain_max_age": "7d", "retain_expiry_interval": 15` stops replay after seven days and sweeps idle topics every 15 minutes. An earlier MQTT 5 expiry still wins. The broker removes a stored payload once no retained topic or delivery needs it. A SQL delete does not necessarily shrink a database file.

If the journal fills up, [readiness](monitoring.md#http-api) fails. New connections, publishes and subscriptions pause while acknowledgements, disconnects and housekeeping continue. Check for a slow broker or blocked database transaction. Do not delete journal rows manually.

### Storage

| Keys | JSON value and meaning |
| --- | --- |
| `shared_database` | [Database settings](#database). Defaults to PostgreSQL, node 1 and `/etc/mqextended/database.conf`. |
| `standalone` | Boolean, default `false`. Set to `true` to run without a database. Cannot be combined with `shared_database`. |
| `persistence`, `retained_persistence` | Boolean aliases, default `false`. Enable local snapshots in standalone mode. |
| `persistence_file`, `persistence_location` | Base filename (default `mosquitto.db`) and directory. Standalone saves append `.mqx`. SQL uses these paths only for [Mosquitto import](../install/migrate-from-mosquitto.md#5-carry-state-over). |
| `storage_kms` | [KMS encryption](storage-encryption.md) for standalone persistence only. |
| `autosave_interval`, `autosave_on_changes` | Local save interval in seconds (default 1800) and boolean to count changes instead (default `false`). |
| `auto_recover` | Standalone only, default `true`. See [corrupt file handling](backup-and-restore.md#save-failures-and-corruption). Omit the key entirely in SQL mode. |

### Logging

| Keys | JSON value and meaning |
| --- | --- |
| `log_dest` | Array of `"stderr"`, `"stdout"`, `"syslog"`, `"topic"`, `"dlt"`, `"none"`, or `{"file":"/path/to/broker.log"}`. At most one file can be configured. Defaults to `stderr` and `dlt`. |
| `log_type` | Array with any of `"error"`, `"warning"`, `"notice"`, `"information"`, `"debug"`, `"subscribe"`, `"unsubscribe"`, `"internal"`, `"websockets"`, `"all"`, or `"none"`. Defaults to the first four. |
| `log_facility`, `log_file_max_size` | Integers. `log_facility` is 0–7 for syslog `local0`–`local7` (omitting it uses `daemon`). `log_file_max_size` is the rotation threshold in bytes (default 64 MiB); 0 disables broker-managed rotation. |
| `connection_messages`, `log_timestamp`, `log_timestamp_format` | The first two are booleans. The last is an optional format string. |

`"none"` in a logging array clears entries accumulated before it; `"all"` in
`log_type` enables all categories. An initially empty array replaces the
corresponding default set with no entries. `memory_limit: 0` is accepted; a
positive process-wide allocation limit is unsupported. `retry_interval`
(integer), `dhparamfile` (path string, also accepted on a listener), and
`websockets_log_level` (integer) have no effect.

### Memory pressure

Set `memory_high_watermark` **below** the container or service memory limit.
For example, `402653184` starts shedding work at 384 MiB. The broker samples
RSS every 100 ms. At the threshold it refuses new MQTT connections and closes
clients that send PUBLISH or SUBSCRIBE. Other clients can still acknowledge
messages, unsubscribe or ping. Readiness returns `503`; liveness and HTTP
diagnostics stay available. Admission resumes when RSS drops below 90% of
the threshold. This is not a hard cap:
in-flight work, queued data and cluster activity can still use memory.
Keep packet, queue and connection limits in place.

### Included files

The main file is applied first, followed by the `.json` files under
`include_dir`, sorted by filename using case-insensitive comparison with a
case-sensitive tie-breaker at each byte. Other extensions are ignored and
includes cannot be nested. The main file and every included file must be
regular files and together may total up to 64 MiB. Listener, plugin, and
bridge arrays append across files. Most root scalars can be overridden by a
later file; `aws_iot_config`,
`storage_kms`, `auto_recover`, `shared_database`, `standalone`, root `auto_id_prefix`,
`log_timestamp_format`, `pid_file`, `persistence_file`, and `persistence_location`
can each be set only once. Setting `per_listener_settings` to `true` in any
file enables it for the entire configuration. Log declarations accumulate in
file order after the first occurrence replaces the defaults.

## Client access

For a server with a password file and ACL shared by all MQTT listeners, use a TLS listener like this. Merge it with your [storage settings](#storage). The example uses the default SQL connection unless you specify another store.

```json
{
  "password_file": "/etc/mqextended/password_file",
  "acl_file": "/etc/mqextended/acl_file",
  "listeners": [
    {
      "port": 8883,
      "certfile": "/etc/mqextended/server.crt",
      "keyfile": "/etc/mqextended/server.key",
      "listener_allow_anonymous": false
    }
  ]
}
```

Use a Mosquitto password file, not a plaintext list. For example, run `mosquitto_passwd -c password_file sensor1` to **create a new file**. Omit `-c` when adding users to an existing file. An ACL for `sensor1` could contain:

```text
user sensor1
topic write sensors/sensor1/data
topic read sensors/sensor1/commands
```

Install the files at the configured paths with restricted read access for the broker. Test a permitted publish and a denied one. For different policies per listener, set `per_listener_settings` to `true` and move each credential path into the corresponding listener. For live account administration, see [Dynamic Security](../security/dynamic-security.md).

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
| `aws_iot_jitr` | Optional [just-in-time enrollment](../aws-iot/certificate-authorities.md#just-in-time-enrollment) object with `sni` (DNS name) and `ca_certificate_id` (64 lowercase SHA-256 hex digits). Requires direct TCP MQTT, `aws_iot_certificate`, `cafile` without `capath` and certificate date checks. |
| `aws_iot_websocket` | Optional hostname or IP authority string for signed AWS IoT WebSocket requests, e.g. `"iot.example.net:9443"`. Include the port for a non-default public WSS port. Requires TCP `websockets` with `certfile`, `keyfile`, and `aws_iot_config`; incompatible with PROXY protocol, required client certificates, AWS IoT certificate authentication, username/client-ID mapping, or a mount point. |
| `aws_iot_authorizer` | Optional public DNS authority string for a dedicated AWS IoT custom authorizer listener, e.g. `"iot.example.net:8883"`. This selects the listener mode, not an authorizer by name. TLS SNI requires a DNS hostname (`localhost` is valid; IP literals are not). Requires TCP `mqtt` or `websockets` with `certfile`, `keyfile`, and `aws_iot_config`. Cannot be combined with `aws_iot_websocket`, client certificate authentication, PROXY protocol, username/client-ID mapping, or a mount point. |
| `aws_iot_domain` | Optional object with `configuration_name` (AWS IoT domain configuration name), `domain_name` (DNS hostname), `server_certificate_arn` (certificate ARN), and optionally `security_policy` (TLS security policy name). All are strings. Requires `aws_iot_config` and associates that domain configuration with a dedicated matching AWS IoT certificate-authenticated MQTT or SigV4 WebSocket listener. |
| `plugins` | Array of plugin objects or strings naming configured plugins. |

Explicit listeners default to denying anonymous access. With
`per_listener_settings: false`, root `allow_anonymous` controls the default
and `listener_allow_anonymous` can override it. With
`per_listener_settings: true`, the built-in `password_file`, `acl_file`, `allow_zero_length_clientid`,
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
[authentication plugins](../security/auth-plugins.md) for plugin-specific settings.

## Database

Set these fields under `shared_database`. An explicit object needs `node_id` (a positive integer unique to this broker) and `connection_file` (a path). See [examples and file formats](cluster.md#configuration).

| Field | Value |
| --- | --- |
| `node_id` | Required positive integer. Use a different ID per running broker. |
| `connection_file` | Required path to the connection string. Keep it separate from the JSON. |
| `engine` | `postgresql` (default), `mysql`, `mariadb` or `oracle` |
| `schema_mode` | `auto` (default) applies missing SQL at startup. `manual` requires [DBA installation](../reference/database.md#apply-the-sql-yourself) and never runs DDL. |
| `auth` | `password` (default), `iam` for supported RDS engines, or `secrets_manager` |
| `cafile` | Optional CA bundle path. Oracle uses Oracle Net settings instead. |
| `region` | Optional for IAM or Secrets Manager; defaults to the SDK region. Omit for password login. |
| `secret_id` | Required only for Secrets Manager. [AWS setup](cluster.md#aws). |
| `import_mosquitto` | Boolean, default `false`. Enable on the first broker only for a [one-time import](../install/migrate-from-mosquitto.md#5-carry-state-over). |

### Shared settings

The first SQL broker stores settings that must match on future starts: `max_inflight_messages`, `max_inflight_bytes`, `max_queued_messages`, `max_queued_bytes`, `max_packet_size`, `retain_expiry_interval`, `retain_available`, `check_retain_source`, `global_max_clients`, the [subscription, retained, total queue and journal limits](#limits-and-delivery), Sparkplug awareness and the IoT namespace. Changing these in all files and restarting is **not** a migration. The broker rejects mismatches. Keep a copy of the working configuration with your backup.

The seven [reloadable limits](#reload-or-restart) are stored separately. A new broker uses their committed values even if its file differs. Keep each broker's file up to date so a later reload does not revert the change.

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

## Reload or restart

Check the edited JSON first. With the bundled service, `sudo systemctl reload mqextended.service` sends `SIGHUP`. Check the service log for rejected changes. A reload is not a restart.

| Change | How to apply it |
| --- | --- |
| Contents of MQTT password and ACL files or listener certificates and keys | Replace the files at the same paths. The broker [checks for changes automatically](../reference/mosquitto-compatibility.md#deliberate-deviations). A failed automatic reload keeps the previous working files. |
| Password or ACL paths, anonymous access, logging, `sys_interval` | Send `SIGHUP` to each affected broker. Reauthentication can disconnect existing clients. Security initialization failure on an explicit reload can stop the broker. |
| `message_size_limit`, `persistent_client_expiration`, `retain_max_age`, `queue_qos0_messages`, `upgrade_outgoing_qos`, `allow_duplicate_messages`, `clientid_prefixes` | `SIGHUP` on one SQL broker commits the new limits for all brokers. A restart alone does not apply a changed file. |
| Listener address, port, protocol, `socket_domain`, `bind_interface`, listener count or `per_listener_settings` | Restart. |
| `max_connections`, `websockets_origin`, `proxy_protocol_v2_require_tls`, `global_max_connections`, `memory_high_watermark`, `max_keepalive`, `set_tcp_nodelay` | Restart the affected broker. For limits stored in SQL, see [shared settings](#shared-settings) first. |
| Storage mode, database connection settings, `auto_recover`, `storage_kms`, encrypted paths, `aws_iot_config`, IoT listener bindings, plugin declarations or `enable_control_api` | Restart. Check [plugin coordination](../security/auth-plugins.md#in-a-cluster) before changing plugins. |

A reload applies the new message size limit to the next publish or new will, the session expiry limit to subsequent disconnects and `clientid_prefixes` to new connections. Existing listeners reread `mount_point`, `max_qos`, `accept_protocol_versions`, client ID and topic alias policies and client certificate identity settings for new connections. Omitted options can revert to their defaults.

On Unix, `SIGUSR1` requests a local save only when standalone persistence is enabled. It does not back up SQL. `SIGRTMIN` reopens log files.
