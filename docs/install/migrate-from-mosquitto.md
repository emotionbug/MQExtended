# Migrate from Mosquitto

Keep your client addresses, protocols, credentials and topics. Replace the broker configuration and, if needed, import a copy of `mosquitto.db`. Rehearse on an isolated address and a disposable store before you switch production traffic.

## 1. Check compatibility

The reference is Mosquitto **2.1.4**. Review [unsupported directives](../reference/mosquitto-compatibility.md#unsupported-directives), [plugins](../reference/mosquitto-compatibility.md#plugins) and [default limits](../reference/mosquitto-compatibility.md#defaults). In particular:

- Check the 2,000,000-byte default packet limit, 16 MiB per-client queue limit and 30-day offline session expiry. Keeping a session longer does not extend the 90-day message lifetime.
- Existing `$7$` password hashes with 12- or 64-byte salts and legacy `$6$` hashes are supported. Do not assume every password plugin or hash format is supported.
- Keep `mosquitto.conf`, the original service definition, TLS files, password and ACL files, Dynamic Security policy and the original database for rollback.

## 2. Check how clients reconnect

With `connection_messages true`, Mosquitto logs the protocol, clean flag and keepalive:

```text
New client connected from 10.1.2.3:51234 as sensor-01 (p2, c0, k60, u'dev').
```

```sh
grep 'New client connected' mosquitto.log \
  | sed -E 's/.* as (.+) \(p([0-9]), c([0-9]), k([0-9]+).*/p\2 c\3 k\4/' | sort | uniq -c | sort -rn
```

`k60` means a 60-second keepalive. Through Mosquitto 2.0, `p1` and `p2` mean MQTT 3.1 and 3.1.1. In 2.1 and MQExtended the codes are `p3` and `p4`. `p5` means MQTT 5.

For MQTT 3.x, `c0` requests a persistent session. For MQTT 5, check Clean Start and Session Expiry together. Find clients that rely on previous subscriptions instead of subscribing again. Check previous outage logs or rehearse a disconnect: clients that do not reconnect automatically need a restart at cutover.

## 3. Translate the configuration

MQExtended does not read `mosquitto.conf`. Translate each listener, security scope, plugin, bridge and included file into [broker JSON](../operate/configuration.md). `include_dir` reads `.json` files only. Password files, ACLs and the [Dynamic Security policy](../security/dynamic-security.md) keep their Mosquitto formats.

For example, this test broker uses the existing TLS and password files. It has no persistence yet. Choose the destination store in step 5.

```json
{
  "standalone": true,
  "password_file": "/etc/mosquitto/passwd",
  "acl_file": "/etc/mosquitto/acl",
  "listeners": [
    {
      "port": 8883,
      "certfile": "/etc/mosquitto/tls/server.pem",
      "keyfile": "/etc/mosquitto/tls/server.key",
      "listener_allow_anonymous": false
    }
  ]
}
```

Preserve the original bind addresses. For per-listener credentials, set `per_listener_settings` to `true` and move the password and ACL paths into each listener. Keep listener ports and order stable: imported records use the first matching client listener for a port.

## 4. Rehearse the switch

Run `mqextended --test-config -c /etc/mqextended/mqextended.json`. This does not open the password and ACL files, bind sockets or test database writes. Start an isolated broker under its intended service account. Check both allowed and denied operations, TLS, a retained publish and a persistent client reconnect.

Use the [Linux unit](linux.md#install-a-linux-service) or configure your supervisor to run:

```ini
ExecStart=/opt/mqextended/current/bin/mqextended -c /etc/mqextended/mqextended.json
```

Do not use `-d` with the bundled unit. See [service settings](linux.md#service-behaviour) and [reload rules](../operate/configuration.md#reload-or-restart). For a database deployment, prepare a separate, empty production database. Do not use one that already holds rehearsal sessions.

## 5. Carry state over

Stop incoming traffic and stop Mosquitto cleanly before copying its final `mosquitto.db`. Keep the original untouched. Give the new broker a readable copy. The import covers retained messages, persistent sessions, subscriptions, queued and in-flight messages. Since Mosquitto does not store publication time, MQExtended starts the 90-day lifetime at import; an earlier MQTT expiry still wins.

### Into SQL

Remove `standalone` and `persistence` from the test configuration. Merge in these settings, adapting the [database connection](../operate/cluster.md) and file paths:

```json
{
  "shared_database": {
    "node_id": 1,
    "connection_file": "/etc/mqextended/database.conf",
    "import_mosquitto": true
  },
  "persistence_location": "/var/lib/mqextended",
  "persistence_file": "mosquitto.db"
}
```

Start **one broker** against the empty store. For DBA-managed tables, set `schema_mode` to `manual` inside `shared_database` first. The path here is an import source, not a second store. The Helm chart does not mount a Mosquitto file for you; run the import with a broker that has the file and the intended [shared settings](../operate/configuration.md#shared-settings) before starting the StatefulSet.

### Into a standalone file

Keep `"standalone": true`. Add `"persistence": true`, `persistence_location` and `persistence_file` pointing to the copy. Use a writable directory without a previous `.mqx` file. A custom unit's `MOSQUITTO_PERSISTENCE_LOCATION` overrides the JSON location. The bundled unit unsets it. Direct import into an [encrypted local store](../operate/storage-encryption.md) is not supported.

### Verify the import

Check the log for `Imported Mosquitto persistence database from …` and the restored counts. A running process alone does not prove an import: a missing source or an existing store can result in no import. Test a known retained topic and resume a known session. For SQL, disable `import_mosquitto` in the configuration before future starts. Stop a temporary import broker before reusing its node ID.

If you have **no Mosquitto database**, persistent sessions start empty. To preserve retained messages, collect retained deliveries from the old broker while publishers are paused, **before** stopping it. Subscribe with read access to the required topics (`#` does not match topics beginning with `$`). Republish the saved values with the retain flag to the new broker before admitting clients.

## 6. Cut over

Never serve Mosquitto and MQExtended behind the same address at the same time. They do not exchange state.

1. Check [readiness](../operate/monitoring.md) and verify the import before adding other brokers. Test a publish across two brokers if using more than one.
2. Switch the service address to MQExtended. Watch reconnects, authentication failures and queue delivery.
3. To roll back, stop MQExtended and start Mosquitto using its original configuration and database. Changes made after the switch are not copied back.
