# Migrating from Mosquitto

How to move a running Mosquitto deployment to MQExtended without touching clients. Behaviour differences between MQExtended and Mosquitto 2.1.4 are listed in [Mosquitto compatibility](../reference/mosquitto-compatibility.md); this doc covers the procedure.

## 1. Check the configuration

Translate the existing `mosquitto.conf` into a new [MQExtended JSON file](../operate/configuration.md). The two brokers take different formats: MQExtended does not read `mosquitto.conf`, and renaming the file does not convert it. Keep the original file for rollback. Review each listener, TLS and authentication scope, plugin, bridge and included file. For `include_dir`, translate the included files as well; MQExtended only reads `.json` members, in sorted order. Review [unsupported Mosquitto directives](../reference/mosquitto-compatibility.md#unsupported-directives) before deciding whether you can migrate.

For example, if Mosquitto serves MQTT over TLS on port 8883 with global password and ACL settings, the corresponding MQExtended file can be:

```json
{
  "password_file": "/etc/mosquitto/passwd",
  "acl_file": "/etc/mosquitto/acl",
  "listeners": [
    {
      "port": 8883,
      "protocol": "mqtt",
      "certfile": "/etc/mosquitto/tls/server.pem",
      "keyfile": "/etc/mosquitto/tls/server.key",
      "listener_allow_anonymous": false
    }
  ]
}
```

Use the original bind addresses, ports and credential paths where appropriate. For per-listener credentials, set `per_listener_settings` to `true`, and put the paths on the corresponding listener objects instead. For plugins, see [authentication plugins](../security/auth-plugins.md) and [Dynamic Security](../security/dynamic-security.md).

Check the new file without starting the broker:

```sh
mqextended --test-config -c /etc/mqextended/mqextended.json
```

An unknown or invalid JSON setting is a configuration error, not an ignored option. This check does not open `password_file` or `acl_file` or bind sockets. Start the broker in a test environment to check file access, TLS and authentication. The password and ACL files keep their original formats, as does the plugin's separate Dynamic Security policy JSON.

A file that leaves a setting out gets MQExtended's [defaults](../reference/mosquitto-compatibility.md#defaults). Check the 30-day offline session expiry and the 16 MiB per-client queue limit if devices stay away for months. Keeping a session longer preserves its subscriptions, not messages past their 90-day lifetime.

## 2. Find out what your Mosquitto version is

MQExtended reproduces 2.1.4. If you run an older Mosquitto, compare the defaults that changed for anything your clients rely on. The ones that bite most often:

- `max_packet_size` defaults to 2 000 000 bytes in 2.1.4. If any client sends larger packets, set it explicitly.
- `password_file` hashes from every 2.x version load (`$7$` with 12- or 64-byte salts); 1.x `$6$` hashes load too.
- The connection log line encodes the protocol differently. Up to 2.0 it is `p1` = MQTT 3.1, `p2` = 3.1.1; from 2.1 (and in MQExtended) `p3` = 3.1, `p4` = 3.1.1; `p5` = MQTT 5 in all versions. Adjust log parsers.

## 3. Learn what the clients do from the broker side

You cannot inspect the clients, but Mosquitto's log shows their settings. With `connection_messages true`:

```text
New client connected from 10.1.2.3:51234 as sensor-01 (p2, c0, k60, u'dev').
```

`c0` means a persistent session (clean session off), `k` is the keepalive, `u` the username. Summarise:

```sh
grep "New client connected" mosquitto.log \
  | sed -E 's/.* as (.+) \(p([0-9]), c([0-9]), k([0-9]+).*/p\2 c\3 k\4/' | sort | uniq -c | sort -rn
```

Then restart Mosquitto once in a quiet period and watch two things:

- Do all clients come back? Clients without automatic reconnect need a restart at cutover.
- Do `c0` clients send SUBSCRIBE again after reconnecting? If not, they rely on the broker keeping their sessions; carry the sessions over with step 5.

## 4. Run MQExtended in place of `mosquitto`

`mqextended` retains the command-line flags (`-c`, `-d`, `-p`, `-v`, `--test-config`). Update your service unit or container entrypoint to use the `mqextended` binary **and** pass the validated JSON path. For example, the [bundled systemd installation](linux.md#install-a-standalone-linux-service) uses:

```ini
ExecStart=/opt/mqextended/current/bin/mqextended -c /etc/mqextended/mqextended.json
```

After changing a systemd unit, run `systemctl daemon-reload` before starting the service. Check the supervisor settings:

- For `Type=notify` units, the broker sends `READY=1` when its listeners are open. With a watchdog timeout of at least two seconds, it checks [local broker liveness](../operate/monitoring.md#http-api) every quarter of the timeout, rounded down to whole seconds with a one-second minimum. It sends `WATCHDOG=1` only when the broker runtime and, where applicable, local Raft core respond. The shipped unit sets `WatchdogSec=5min` (a 75-second check period) and `TimeoutStartSec=30min`.
- A [panic anywhere in the broker process](../operate/cluster.md#automatic-recovery) is fatal. Use a supervisor that restarts it on failure; the shipped systemd unit sets `Restart=on-failure`. Committed cluster state and the last completed standalone snapshot do not require a clean shutdown to recover.
- On Unix the broker raises its soft `RLIMIT_NOFILE` to the inherited hard limit at startup. The shipped unit sets `LimitNOFILE=1048576`. For a finite descriptor limit, the broker reserves space for storage, peers and logs and budgets HTTP API connections separately. When the descriptor budget is full, new connections wait in the listen backlog instead of consuming those reserved descriptors. A listener logs `Listener accept failed: …` once per streak of consecutive accept errors and retries with backoff from 100 milliseconds to five seconds.
- Started as root, it drops to `user` (default `mosquitto`) right after reading the config, before opening certificates, credential files or listeners, honouring `PUID`/`PGID` as Mosquitto does. Ports below 1024 then need the same capability setup as for Mosquitto.
- If you use the shipped systemd unit instead of running the broker as root, its sandbox makes paths outside the managed state directory read-only, and prevents access to home directories. Give the service access to its TLS keys and credentials without making them world-readable.
- `-d` daemonises, `pid_file` is written and removed as Mosquitto does, `UMASK_SET` applies.
- `--version` prints the MQExtended release without opening listeners; use this to identify the binary rather than the Mosquitto compatibility version in `$SYS`.
- Replace MQTT and HTTPS listener TLS files in place to [reload them automatically](../reference/mosquitto-compatibility.md#deliberate-deviations). SIGHUP still attempts the reload immediately; it picks up new `certfile`, `keyfile` and `crlfile` paths from the configuration, keeping the old path for each one you omit.
- Replace the configured `password_file` and `acl_file` in place to [reload policies automatically](../reference/mosquitto-compatibility.md#deliberate-deviations). Both automatic reload and SIGHUP reauthenticate existing MQTT clients and refresh HTTP access. To change the paths or other reloadable settings, finish writing the JSON and referenced files before sending SIGHUP. SIGHUP also rereads the anonymous-access settings for bound listeners. Each listener's options are reset to their defaults and reread, as Mosquitto's `listener__set_defaults` does, and apply to new connections: `mount_point`, `max_qos`, `accept_protocol_versions`, `use_username_as_clientid`, client id and topic alias limits, `require_certificate`, `use_identity_as_username` and `use_subject_as_username`. Adding or removing a listener, changing `per_listener_settings`, `max_connections`, `websockets_origin` or `proxy_protocol_v2_require_tls` requires a restart. SIGUSR1 saves the persistence file; SIGRTMIN reopens log files.
- SIGHUP applies the broker-wide options Mosquitto 2.1.4 applies (`conf.c: config__copy`), at the same moments: `message_size_limit` to the next PUBLISH (a Will at the next CONNECT), `persistent_client_expiration` to sessions that disconnect afterwards, `queue_qos0_messages`, `upgrade_outgoing_qos` and `allow_duplicate_messages` to the next queued or delivered message, `clientid_prefixes` to the next CONNECT. MQExtended also reloads `retain_max_age` for the retained sweep. The other limits keep their startup values: `global_max_clients`, `global_max_connections`, `max_inflight_messages`, `max_inflight_bytes`, `max_queued_messages`, `max_queued_bytes`, `max_keepalive`, `max_packet_size`, `check_retain_source`, `retain_expiry_interval`, `retain_available` and `set_tcp_nodelay`. A SIGHUP that changes one of these logs that it needs a restart.
- Any MQTT listener that cannot start (port in use, unloadable certificate, unresolvable host) exits with status 1. A failed `http_api` listener does not stop the broker, but a configuration whose only listeners are `http_api` does not start.

## 5. Carry state over

With `"persistence": true`, MQExtended reads Mosquitto's own `mosquitto.db` on its first start and imports retained messages, persistent sessions with their subscriptions, and queued and in-flight messages. It never writes that file: its own state goes to the same path with `.mqx` appended, and from then on that file wins.

Mosquitto does not store publication time. On import, MQExtended starts each message's 90-day lifetime at the import time. An existing earlier MQTT expiry still wins. The native snapshot records the deadline so restarting does not grant another 90 days.

- **Standalone:** stop Mosquitto so it can save the database. Put a copy of the saved database in the MQExtended service's writable state directory. Set `persistence_location` and `persistence_file` to locate that copy and start MQExtended with the new JSON file. With the shipped systemd unit, use `/var/lib/mqextended` for the location; an existing custom unit may also set `MOSQUITTO_PERSISTENCE_LOCATION`, which overrides the JSON location.
- **Cluster:** enable `persistence` and set `persistence_location` and `persistence_file` to locate the Mosquitto database on only the node with the lowest id, on its first start. It imports through the replicated log before it accepts clients, so every node gets the same state. No imported records are visible until the last part is applied. After one hour without progress, the cluster abandons the incomplete import and admits clients again. On other nodes, and after bootstrap, the `persistence` setting changes nothing; cluster state is always durable. The same node imports `dynamic-security.json` if you use [dynamic security](../security/dynamic-security.md#in-a-cluster).

For standalone brokers, a failed autosave retries without waiting for new traffic. The delay starts at one second and doubles up to 60 seconds; pending changes remain pending. A reload resets the delay. Manual and shutdown saves do not wait for it, and a failed final save exits nonzero. Restart to load an existing snapshot when changing the persistence destination; reload will not overwrite a file the broker never loaded. With `auto_recover` enabled a damaged, recognizable plaintext native image can be moved aside. An unknown format or failed encrypted-store authentication stops startup instead of discarding data. With `auto_recover` disabled even a recognized corrupt plaintext image stops startup.

For a standalone cold backup, stop the broker successfully, then back up its native `.mqx` file, config and referenced credentials together. Restore them with their original permissions on an isolated broker using the same release before reconnecting clients. Leaving out the `.mqx` file may reimport an older `mosquitto.db`. One exception: after automatic recovery, a `.mqx.discarded` file tells the broker not to repeat that import, even if it crashed before its first fresh save. For replicated state, follow the [cluster restore procedure](../operate/backup-and-restore.md#cold-backup-and-restore) instead.

For a KMS-protected store, also back up each node's wrapped data-key envelope. Restore the file to the same absolute path and retain decrypt permission for its original KMS key. Plaintext Mosquitto migration and automatic Raft reseeding are deliberately unavailable in this mode. See [customer-managed storage encryption](../operate/storage-encryption.md).

Without a persistence file, copy retained messages instead, right before switching: subscribe to `#` on Mosquitto with a user that may read everything, collect every message delivered with the retain flag, and publish each one with retain to MQExtended. Copying after the switch would overwrite values that clients already updated. Persistent sessions then start empty.

## 6. Cut over

Mosquitto and MQExtended must never serve clients behind the same address at the same time: messages do not flow between them.

1. Test the MQExtended nodes with a real client whose destination you redirect (`/etc/hosts` or a DNAT rule on one test machine).
2. Stop Mosquitto, carry state over (step 5), and switch the load balancer's backends to the MQExtended nodes.
3. Keep Mosquitto installed and retain its original `mosquitto.conf` and service settings until you are confident. To roll back, stop MQExtended and start Mosquitto with its original config and untouched `mosquitto.db`; anything that happened on MQExtended since the switch is not carried back.
