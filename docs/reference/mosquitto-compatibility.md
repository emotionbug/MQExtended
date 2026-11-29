# Mosquitto compatibility

The reference is **Mosquitto 2.1.4** (tag `v2.1.4`). When Mosquitto and the MQTT specification disagree, MQExtended matches Mosquitto, because the clients it serves were tested against Mosquitto.

This is a behavioural comparison, not a shared configuration syntax. The real Mosquitto binary takes its own `mosquitto.conf`; MQExtended reads [JSON broker configuration](../operate/configuration.md). The password, ACL and Dynamic Security policy files retain their Mosquitto formats, and MQExtended can [import Mosquitto's persistence file](../install/migrate-from-mosquitto.md#5-carry-state-over).

## Standards and release scope

The [Mosquitto download page](https://mosquitto.org/download/) lists 2.1.4. The [2.0.23 maintenance release](https://mosquitto.org/blog/2026/11/version-2-1-3-released/) is for the older line, not a newer broker baseline.

| Specification | Published status | What that means for MQExtended |
| --- | --- | --- |
| MQTT | The [OASIS publication index](https://docs.oasis-open.org/mqtt/mqtt/) lists [5.0](https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html) as the newest standard, not 5.1 or 6.0. | The broker accepts wire levels 3, 4 and 5. For 3.1.1 use [the text including Errata 01](https://docs.oasis-open.org/mqtt/mqtt/v3.1.1/errata01/os/mqtt-v3.1.1-errata01-os-complete.html); [ISO/IEC 20922:2016](https://www.iso.org/standard/69466.html) covers 3.1.1, not 5.0. [3.1](https://mqtt.org/mqtt-specification/) is the historical protocol. |
| MQTT-SN | [1.2](https://www.oasis-open.org/committees/tc_home.php?wg_abbrev=mqtt-sn) is the input specification. The [2.0 document dated 2026-11-17](https://groups.oasis-open.org/higherlogic/ws/public/document?document_id=73644) is a working draft, not an approved standard. | This is a separate wire protocol. Use an MQTT-SN gateway; there is no native MQTT-SN listener. |
| MQTT over WebSocket | MQTT §6 uses [RFC 6455](https://www.rfc-editor.org/info/rfc6455/). [RFC 8441](https://www.rfc-editor.org/info/rfc8441/) and [RFC 9220](https://www.rfc-editor.org/info/rfc9220/) specify bootstrapping over HTTP/2 and HTTP/3 respectively. | WS/WSS clients use HTTP/1.1 Upgrade. The broker does not implement HTTP/2 or HTTP/3 Extended CONNECT or a native QUIC listener. |
| TLS | [RFC 9846](https://www.rfc-editor.org/info/rfc9846/) supersedes RFC 8446; the negotiated version is still TLS 1.3. | MQTT and WSS listeners support TLS 1.2 and 1.3. This is not an audit of every RFC requirement. |
| Sparkplug | [Eclipse Sparkplug 3.0](https://sparkplug.eclipse.org/specification/version/3.0/) is [ISO/IEC 20237:2023](https://www.iso.org/standard/86204.html). | The optional [Sparkplug-aware plugin](#plugins) publishes birth certificates. This is not Sparkplug certification. |

MQTT 5 support does not imply support for every authentication mechanism. A CONNECT with a nonempty Authentication Method receives CONNACK `0x8C` (Bad Authentication Method); there is no enhanced-authentication plugin. This does not prevent username/password or certificate authentication.

See [client interoperability](../contributing/testing.md#client-sdk-interoperability) for the SDK scenarios covered by the differential suite.

## How to add or change a rule

1. Find the Mosquitto code that decides the behaviour and read it, not the man page.
2. Port it. Keep quirks; a "fix" is a behaviour change a client may notice.
3. Put a comment next to the port naming the Mosquitto file and function.
4. Prove it with Mosquitto's own artefacts: cases extracted from Mosquitto's test suite, output of Mosquitto tools, or a differential run against the real binaries (see [testing](../contributing/testing.md#differential-tests)).

## Rule catalogue

### Topics (`mqx-topic` ← `libcommon/topic_common.c`)

- Topic names: non-empty, at most 65 535 bytes, no `+`/`#`, at most 200 `/` separators (`TOPIC_HIERARCHY_LIMIT`).
- Matching is `topic_matches_sub`, including `foo/#` matching `foo`, `+` matching an empty level, and `$`-topics matched only by `$`-filters.
- ACL pattern substitution replaces whole `%c` / `%u` levels only; an absent or empty substitute never matches.

### Wire format (`mqx-codec` ← `lib/packet_*.c`, `src/handle_*.c`)

- Every MQTT string goes through `mosquitto_validate_utf8`: besides malformed UTF-8 it rejects NUL, control characters U+0001–U+001F and U+007F–U+009F, and non-characters.
- Zero-length strings and binary fields read as absent (`packet__read_binary`). An empty username is anonymous; an empty password is no password.
- Reserved fixed-header flags are checked for MQTT 3.1.1 only; MQTT 3.1 (`MQIsdp`) clients get Mosquitto's leniency, e.g. a username flag without a username is ignored.
- MQTT 5 (`mqx_codec::v5`) follows Mosquitto's separate rules for header and property variable-byte integers, property order and duplicates, and the per-packet allowed property sets (`property__read_all`, `mosquitto_property_check_all`). A property that runs past the declared property length does not end the list: Mosquitto keeps reading properties from the rest of the packet, so the first failure in the packet decides the response.
- A Remaining Length is rejected at its fifth byte; four continued bytes wait for more input (`packet__read_single`).

### Authentication (`mqx-auth` ← `plugins/password-file`, `libcommon/password_common.c`)

- Hashes: `$6$` (SHA-512 of password + salt) and `$7$` (PBKDF2-HMAC-SHA512). Salts of 12 bytes (Mosquitto 2.0) and 64 bytes (2.1) load; hashes must be 64 bytes.
- The password is compared up to its first NUL byte, as Mosquitto passes it with `strlen`.
- No username: the password file abstains and the listener's effective anonymous-access setting decides. Unknown user, wrong or missing password: refused.
- File parsing keeps `strtok` and `mosquitto_fgets` behaviour: a leading `:` is skipped; a line without `:` or with a NUL byte is ignored, and so is a final line without a newline that exactly fills the read buffer; a duplicate user or undecodable hash rejects the whole file. Base64 in hashes is decoded as OpenSSL does: blanks are skipped and unused trailing bits are ignored.

### Authorization (`mqx-auth` ← `plugins/acl-file`)

- SUBSCRIBE and UNSUBSCRIBE are always allowed; `read` is checked per delivered message.
- Topic lines before the first `user` line apply to clients without a username only. A username without a `user` section gets patterns only.
- `deny` entries are checked before all others. The first matching entry that grants the requested access wins.
- With any `pattern` line present, a client id or username containing `+` or `#` is denied everything.
- Lines are split on spaces only; tabs are part of a token, and an indented `#` is not a comment. A line containing a NUL byte ends the file; later lines are ignored.

### Plugins

The `path` in a `plugins` entry selects a built-in implementation by filename; MQExtended does not load code from that path. An unnamed root entry is global. A named root entry applies only to listeners that reference its name, and a plugin object in a listener's `plugins` array applies to that listener. Put plugin-specific string values in `options` without Mosquitto's `plugin_opt_` or `auth_opt_` prefix. Restart to change declarations or their options. See [broker configuration](../operate/configuration.md) for the JSON form.

| Module | Behavior |
| --- | --- |
| `mosquitto_dynamic_security` | See [dynamic security](../security/dynamic-security.md). If writing the JSON fails after a policy change, the applied policy stays in force and the broker retries the save on its 30-second retry cycle. |
| `mosquitto_password_file` | Set the `password_file` key in the plugin's `options` to the Mosquitto hash file path. |
| `mosquitto_acl_file` | Set the `acl_file` key in the plugin's `options` to the Mosquitto ACL file path. |
| `mosquitto_sparkplug_aware` | For an authorized `spBv1.0/+/NBIRTH/+` or `spBv1.0/+/DBIRTH/+/+` PUBLISH, publish a broker-origin copy at `$sparkplug/certificates/<original topic>` with the original QoS. Copies are retained if retention is enabled; an empty payload clears a stored certificate. A global plugin also sees inbound publications from outgoing bridges. |
| `auth-plug` ([mosquitto-auth-plug](https://github.com/jpmens/mosquitto-auth-plug)), `go-auth` ([mosquitto-go-auth](https://github.com/iegomez/mosquitto-go-auth)) | See [third-party auth plugins](../security/auth-plugins.md), including the back-ends that fail to load and the combinations refused at startup. |

Password and ACL plugins can be used together. Both [automatic reload and SIGHUP](#deliberate-deviations) reread these plugins' **startup file paths**. MQExtended refuses different password files or different ACL files serving the same listener, and refuses an explicit file plugin and Dynamic Security on the same listener, rather than dropping a callback.

Use at most one Sparkplug-aware instance per listener. A certificate is not emitted if its prefixed topic cannot fit an MQTT topic name.

### Broker (`mqx-broker` ← `src/handle_*.c`, `src/subs.c`, `src/database.c`)

- Taking over a client id sends the old connection's will when the old or the new session is clean; persistent-to-persistent takeover discards it (`connect__on_authorised`).
- On a slow link, a large PUBLISH may take longer than 1.5 times the Keep Alive interval. Progress receiving its body resets the timer while more than 1000 bytes remain (`lib/packet_mosq.c`: `packet__read_single`); a stalled transfer still times out.
- `mount_point` prefixes SUBSCRIBE filters, PUBLISH topics and Will topics, but not UNSUBSCRIBE filters (`handle__unsubscribe`): unsubscribe with the mounted filter. A Will topic is checked for `$CONTROL/` and topic syntax after the mount point is added (`will__read`); a refused Will closes the connection without CONNACK.
- A denied SUBSCRIBE filter returns 0x80 to MQTT 3.1.1 and 0x87 to MQTT 5, but the requested QoS to MQTT 3.1 clients, without installing the subscription (`handle__subscribe`).
- A PUBREC naming a packet id that is still queued gets its PUBREL and leaves the message queued (`handle__pubrec`, `db__message_update_outgoing`).
- SUBSCRIBE and UNSUBSCRIBE filters are applied one at a time: filters before the first invalid one stay subscribed or unsubscribed when the broker closes the connection, without a SUBACK or UNSUBACK (`handle__subscribe`, `handle__unsubscribe`).
- MQTT 3.1 has no 23-byte client id limit, and CONNACK `session_present` stays 0 for 3.1 clients.
- Outgoing packet ids are consumed even when a message is then dropped as a duplicate or for a full queue (`mosquitto__mid_generate`), with the [allocation and expiry exceptions](#deliberate-deviations) below.
- Disabling `allow_duplicate_messages` suppresses overlapping live copies only for pre-v5 recipients. MQTT 5 keeps separate deliveries from overlapping filters, each with its subscription's QoS and identifier if set (`src/database.c`: `db__message_insert_outgoing`).
- Connection log lines use 2.1's protocol numbers: `p3` for MQTT 3.1, `p4` for 3.1.1.
- MQTT 5 follows the same handlers' v5 branches: `max_topic_alias` and `max_topic_alias_broker`, `accept_protocol_versions` including `5`, and the listener's `disable_protocol_v5`. A CONNECT whose protocol name is `MQTT` followed by a NUL byte is accepted at levels 4 and 5, and `MQIsdp` at level 5 gets the legacy refusal `20 02 00 01` (`handle__connect`'s `strncmp` comparisons).
- With `"enable_control_api": true`, `$CONTROL/broker/v1` provides the read-only listener and plugin inventory (`src/broker_control.c`); see [monitoring](../operate/monitoring.md#mqtt-broker-control-api) for permissions and SIGHUP behavior.

### Transports (`mqx-proxy` ← `src/proxy_v1.c`, `src/proxy_v2.c`; `mqx-ws` ← `lib/net_ws.c`, `src/http_serv.c`)

- PROXY v2 `LOCAL` is a health check: the connection closes without MQTT. v1 `UNKNOWN` falls back to the socket's peer address. The CRC32C TLV is ignored, as Mosquitto does.
- When `enable_proxy_protocol` is `2`, the forwarded certificate CN becomes the username only when both `require_certificate` and `use_identity_as_username` are set; a missing CN is refused at CONNECT with bad credentials. A forwarded CN replaces the CONNECT credentials but still goes through password authentication; only a certificate the listener verified itself bypasses it (`proxy_v2.c`, `handle_connect.c`).
- The built-in WebSocket upgrade accepts any request path, does not require `Host`, and accepts a subprotocol that is a case-sensitive prefix of `mqtt` or `mqttv3.1`. A present `Origin` must be a prefix of an entry in `websockets_origin`. Rejections close silently. `http_dir` is accepted but never served on a WebSocket listener.
- Incoming WebSocket close frames are ignored; the broker sends close 1000 when it ends the connection. Teardown waits at most one second if the peer stops reading.
- On an mTLS listener, enabling `disable_client_cert_date_checks` tolerates expired and not-yet-valid certificates in the client chain. Trust, signatures, client usage and CRL checks still apply. Leave the option off unless your client deployment requires it; it does not affect bridge or cluster TLS.
- A listener with `"port": 0` and `unix_socket_path` opens a Unix socket (`net__socket_listen_unix`). Mosquitto's equivalent directive is `listener 0 <path>`.

### Bridges (`mqx-bridge` ← `src/bridge.c`, `src/bridge_topic.c`, `src/handle_connack.c`, `lib/send_publish.c`)

- Declare outgoing bridges in the [JSON `bridges` array](../operate/configuration.md). Bridge option semantics follow Mosquitto's `config__read_file_core`, with the PSK and OCSP checks below.
- Bridge `topics` patterns, directions and prefixes are remapped as `bridge__add_topic` and `remap_topic_in` do; inbound remapping stops at the first matching entry.
- The default remote client id is `<hostname>.<bridge name>` and the local one `local.<hostname>.<bridge name>`, as in `bridge__new`. In a cluster the ids are fixed when the bridge is first claimed, so a takeover by a node with another hostname keeps them.
- `try_private`, notifications, start types, `restart_timeout` backoff and `round_robin` behave as in `bridge__connect`, `bridge__on_connect` and `bridge_check`.
- An outgoing bridge drops the connection if a packet write does not finish within its configured `keepalive_interval`, then follows its normal reconnect rules.
- A lazy bridge retries when a new offline enqueue reaches its threshold; an unchanged backlog does not repeatedly trigger dials. On broker shutdown the remote connection closes without `DISCONNECT`, allowing the remote broker to publish the bridge Will. Reconfiguring an active bridge still sends `DISCONNECT`.
- As in `lib/send_publish.c`, the outgoing bridge size check drops oversized PUBLISH packets without blocking subscription setup or QoS control packets. Keep control packets within the remote broker's advertised MQTT 5 Maximum Packet Size.
- In a cluster each bridge runs on exactly one node; see [data model](../internals/data-model.md#rules).
- Use `bridge_identity` and `bridge_psk` together for outgoing TLS 1.2 PSK. Supply the key in hexadecimal without `0x`. Do not combine PSK with certificate settings or OCSP on the same bridge.
- Bridge TLS uses OpenSSL with Mosquitto's settings (`net__init_ssl_ctx`, `tls__set_verify_hostname`): `bridge_ciphers` takes an OpenSSL cipher string and defaults to OpenSSL's default list, with `:!aNULL:!eNULL` appended; hostname checks use OpenSSL's defaults, so a certificate without DNS SANs is matched on its subject CN and partial wildcards are allowed. `bridge_tls_use_os_certs` loads OpenSSL's default trust locations.
- A bridge accepts messages as soon as its connection to the remote opens and sends them after CONNACK, as `db__message_insert_outgoing` does; setting `local_cleansession` to `true` discards only messages published while the bridge has no connection.
- Enabling `bridge_require_ocsp` requires certificate trust via `bridge_cafile`, `bridge_capath`, or `bridge_tls_use_os_certs`. The bridge accepts only an unambiguous `GOOD` status for the verified server leaf, signed by its issuer or a delegated responder, with a validity interval covering the current time. It never fetches OCSP responses. Enabling `bridge_insecure` skips hostname verification only.

## Defaults

MQExtended limits how much state an unattended broker keeps. The last column lists JSON settings that restore Mosquitto's behaviour where available. Mosquitto has no `retain_max_age` or `auto_recover` setting and does not recognize the `"never"` value for `persistent_client_expiration`.

| Setting | Mosquitto default | MQExtended default | Mosquitto's behaviour in MQExtended |
| --- | --- | --- | --- |
| `max_queued_messages` | 1000 | 1000 | |
| `max_inflight_messages` | 20 | 20 | |
| `queue_qos0_messages` | false | false | |
| `message_size_limit` | 0 (protocol maximum) | 0 | |
| Anonymous access | false when any listener is configured | same (`allow_anonymous` at the root or `listener_allow_anonymous` per listener) | |
| `persistent_client_expiration` | never | 30 days: a persistent session offline for longer is removed with its subscriptions and queued messages | `"persistent_client_expiration": "never"` |
| `max_queued_bytes` | 0 (no limit) | 16 MiB per client; further messages are dropped as for a full queue | `"max_queued_bytes": 0` |
| `retain_expiry_interval` | off | 60 minutes: retained messages whose MQTT 5 expiry has passed are removed from memory and storage | Turning off the periodic sweep does not disable expiry on replay; see the retained topic differences below |
| Message lifetime | no broker-wide ceiling | 90 days from publication; some retained `$SYS/` values are refreshed as described below | no opt-out |
| `retain_max_age` | kept until replaced, cleared or expired | 90 days; a shorter value limits retained replay further | `"retain_max_age": "never"` or `"retain_max_age": 0` disables only this additional limit |
| `auto_recover` | (no such option) | true in standalone mode, and in a cluster when `cluster.peers` includes this node; see [automatic recovery](../operate/cluster.md#automatic-recovery) and [deliberate deviations](#deliberate-deviations) for persistence | `"auto_recover": false` |

For a session saved to `.mqx` while its client is still connected, MQExtended calculates the expiry deadline from the save time and applies `persistent_client_expiration`. Mosquitto's autosave writer does not apply the server cap to these sessions. This does not expire live connections: after a crash the last save may predate the actual disconnect, and downtime counts toward the saved deadline. A session already offline keeps its existing deadline, or stays unlimited if it had none. Restarting does not start a new clock for a native snapshot. This does not change [Mosquitto imports](../install/migrate-from-mosquitto.md#5-carry-state-over) or cap outgoing bridges' local sessions.

The earlier deadline wins. For example, an MQTT 5 message with a one-day expiry lasts at most one day; a one-year expiry or no expiry lasts at most 90 days. A reconnect, QoS retry or broker restart does not renew a stored message. A new publication replacing a retained value starts a new lifetime. If you need an ordinary retained setting to remain available, republish it before it expires.

The broker refreshes a retained `$SYS/` value in place if it has no MQTT 5 expiry and is broker-generated or its publisher still has a session, as with a bridge's connection-state topic. Queued copies keep their original deadline, and an orphaned client-published `$SYS/` value still expires.

Session expiry is independent: if a subscriber's session expires after 30 days offline, its queue goes with it. If the session survives, each queued message still has its original deadline. Use `"retain_max_age": "30d"`, for example, to shorten retained replay without changing ordinary queues. Expiry stops delivery at the deadline. Periodic cleanup frees idle payloads; snapshots and WAL compaction reclaim disk space separately.

With `queue_qos0_messages` enabled, queued QoS 0 messages count against `max_queued_messages` and `max_queued_bytes` like QoS 1 and 2. Mosquitto counts only QoS 1 and 2 (`database.c: db__ready_for_queue`), so an offline client that only receives QoS 0 can queue without limit there.

## Deliberate deviations

| Deviation | What you see |
| --- | --- |
| `$argon2id$` hashes are rejected | Mosquitto 2.1.4 builds without `WITH_ARGON2` by default and rejects them too |
| Non-UTF-8 entries in `password_file` / `acl_file` are kept or dropped instead of matched byte-wise | MQTT usernames and topics are validated UTF-8, so such entries can never match |
| Base64 in a hash field longer than 1024 bytes that is also malformed can decode differently | OpenSSL's base64 BIO reads in 1024-byte chunks; the values Mosquitto writes are never this long |
| Accepted TCP connections use kernel keepalive | On Linux the kernel sends up to three probes 30 seconds apart after 300 seconds idle. A vanished peer is detected even with MQTT Keep Alive set to 0. MQTT Keep Alive timing is unchanged. Kernel keepalive does not apply to Unix sockets. |
| A refused CONNECT cannot hold an admission slot indefinitely | If the broker cannot finish writing the refusal CONNACK within 30 seconds, it closes the connection and releases the slot. |
| Retained expiry removes empty topic levels; clearing an absent value creates none (`retain.c`: `retain__expire`, `retain__store`) | This applies to MQTT 5 expiry, the broker's message lifetime and `retain_max_age`. Republishing to an expired topic whose branch was removed puts it after its surviving siblings in replay order; Mosquitto keeps its old position. Once expiry removes all children of `$root`, `$root/#` does not replay a retained `$root` message. Mosquitto still replays it after expiry, but not after an explicit clear of the children. |
| An absent non-shared MQTT 5 UNSUBSCRIBE filter under a non-`$SYS` dollar root with no remaining subscriptions behaves as if the root never existed (`subs.c`: `sub__remove`) | When allowed, the filter gets `0x00` if it is first or the preceding filter's reason code otherwise, instead of Mosquitto's `0x11` for a root it kept. |
| Outgoing packet id allocation skips ids in use by the session, including in-flight and queued deliveries and bridge control packets | If all 65,535 ids are in use, a new QoS 1 or 2 delivery is dropped as for a full queue. An expired PUBLISH awaiting PUBACK or PUBREC keeps its id and in-flight slot until acknowledgement or reconnect. If a QoS 2 exchange has already reached PUBREL, it still completes after a persistent reconnect. |
| `$SYS/broker/heap/*` is not published | Mosquitto only publishes it in builds with memory tracking, so clients cannot rely on it |
| Persistence is written to `<persistence_file>.mqx`, not `mosquitto.db` | The Mosquitto file is read once for [migration](../install/migrate-from-mosquitto.md#5-carry-state-over) and left untouched for rollback. See [defaults](#defaults) for expiry after a crash. |
| A damaged, identifiable plaintext database can start the broker empty instead of exiting | `auto_recover` is on by default. MQExtended can move a corrupt plaintext database to `<file>.discarded` and start empty, where Mosquitto exits 1. An unknown native format, empty native image or encrypted-store authentication failure is not eligible for automatic discard. With `"auto_recover": false` an unreadable, symbolic-link, nonregular or corrupt file, or an empty `.mqx`, stops the broker with exit status 1. An empty legacy `mosquitto.db` starts empty in both brokers. Automatic recovery leaves nonregular paths alone and retries a blocked native snapshot on subsequent saves; a valid replacement is not overwritten. Filesystem access errors are not evidence of corruption. |
| [Cluster storage pressure](../operate/cluster.md#storage-and-state-growth) limits new durable state | Mosquitto keeps accepting new state while persistence writes fail. MQExtended keeps serving live traffic but stops storing nonempty retained publishes, drops new offline deliveries, and refuses new persistent sessions until space recovers. |
| MQTT and HTTPS listener TLS files reload automatically, with checks every 10 seconds | Both reload changed `certfile` and `keyfile`. MQTT also reloads `cafile`, `capath` (including replaced hashed CA link targets) and `crlfile`; HTTPS uses only the certificate and key. A failed reload keeps the working TLS context and is retried. New TLS connections use the replaced context; existing connections stay open. SIGHUP still attempts the reload immediately. |
| Password and ACL files reload automatically after they stay unchanged across two checks 10 seconds apart | A permission or ownership fix on Unix triggers a reload even if the contents are unchanged. If a file cannot be read or parsed, the broker logs the error and keeps the previous policy. In a cluster, a policy loaded without a serving lease is registered once the lease returns. SIGHUP still reloads immediately and stops the broker if security initialization fails, as Mosquitto does. |
| The Helm chart [rolls outdated voter Pods automatically](../install/kubernetes.md#restart-and-upgrade) | Kubernetes replaces one broker at a time. Clients connected to the replaced Pod reconnect; three voters retain a Raft majority |
| A Unix listener refuses a non-socket path or a socket still accepting connections | A typo cannot replace an existing file or disconnect clients from a running listener. A stale socket is still reclaimed. Use a service-owned directory and serialize starts; pathname checks are not a lock against concurrent directory changes. |
| `log_timestamp_format` is rendered by Chrono, not libc `strftime` | Identical for the standard conversions; only libc-specific extensions differ |
| A `log_dest` file entry (`{"file": "path"}`) rotates at 64 MiB and keeps four `<file>.<UTC time>` archives in rotation order, even if the wall clock steps back | If rotation or pruning fails, the active file stops growing once it reaches the threshold. The broker retries on subsequent log output after a delay, while other destinations keep receiving lines. `"log_file_max_size": 0` restores Mosquitto's single growing file; external log rotation still works and its files are not pruned by the broker. |
| The `"dlt"` entry in `log_dest` logs nothing and `"syslog"` has no console fallback | Syslog sends to `/dev/log` and drops lines rather than blocking when the socket is full. While `/dev/log` is unavailable it drops lines and retries on later log output, at most once per second. If you direct logs to `"stdout"` or `"stderr"`, have your supervisor drain them. |
| An invalid Dynamic Security policy file stops the broker | Mosquitto would run with an empty policy; refusing to start is the safe reading of the same file ([dynamic security](../security/dynamic-security.md#differences-from-the-c-plugin)) |
| Bridge reconnect delays follow `restart_timeout` without Mosquitto's event-loop jitter | The remote broker sees the same connect sequence; only the exact retry instants differ |
| An MQTT 5 outgoing bridge advertises Receive Maximum 65,535 when `max_inflight_messages` is `0` | Mosquitto sends 0, which MQTT 5 brokers refuse as a protocol error, so that bridge never connects |
| Bridge TLS appends `:!aNULL:!eNULL` to `bridge_ciphers`, and PSK bridges default to `PSK:!aNULL:!eNULL` | Unauthenticated cipher suites are never negotiated; only a remote that offers nothing else is refused |
| A PROXY v1 header on a TLS listener is read before the TLS handshake | Mosquitto 2.1.4 accepts neither order with TLS 1.2 or 1.3, so no working Mosquitto setup depends on it |
| PROXY headers split across TCP reads are reassembled | Mosquitto closes such a connection; an intact header is handled the same way |
| Outgoing WebSocket frames are always binary | Mosquitto's send opcode can follow a half-read incoming frame; clients accept binary MQTT frames |

## Unsupported directives

These are **Mosquitto reference directives or values** with no supported equivalent in MQExtended's [JSON configuration](../operate/configuration.md). Do not copy them into the JSON file. MQExtended rejects unknown settings and unsupported values instead of silently ignoring them.

| Mosquitto directive or value | Why there is no supported equivalent |
| --- | --- |
| `psk_file`, `psk_hint` | Incoming TLS-PSK needs to transmit the configured identity hint. The safe OpenSSL binding exposes the server callback but not the hint setter. Outgoing bridge PSK is supported. |
| `tls_engine`, `tls_engine_kpass_sha1`, `tls_keyform engine` | No provider for legacy OpenSSL ENGINE private keys or engine PIN controls. The broker does not substitute a PEM key. |
| `plugin`, `auth_plugin`, `plugin_load` for libraries outside the [supported set](#plugins) | Arbitrary Mosquitto C plugin ABIs are not loaded. |
| `memory_limit` above 0 | No fallible, process-wide equivalent of Mosquitto's tracked allocation limit. An address-space cap or systemd `MemoryMax` can kill the process rather than reject one operation. |
