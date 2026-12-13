# Choose how to run MQExtended

The first decision is where to keep MQTT state. The number of brokers can change later if you start with SQL.

| You need | Broker JSON | What survives a restart |
| --- | --- | --- |
| One or more brokers using SQL | `shared_database` (the default mode) | Committed MQTT state in the database, including persistent sessions and queued messages |
| One broker with local storage | `"standalone": true, "persistence": true` | State in the last successful local save |
| A temporary broker for testing | `"standalone": true` | No MQTT session or message data |

## One database, one or more brokers

Point every broker at the same writable database. Give each one a different positive `node_id`. Each broker keeps routing information and active state in memory and [reads offline queues and retained payloads on demand](internals/data-model.md#recovery). Adding a broker adds connection capacity; it does not split stored messages between machines.

```text
                            ┌─ broker 1 ─┐
clients ── service address ─┤            ├─ writable SQL database
                            └─ broker 2 ─┘
```

Any broker can accept a connection. Use your load balancer or Kubernetes Service to route new connections to [ready brokers](operate/monitoring.md). If one fails, an existing TCP connection breaks. A client that reconnects with the same client ID and resumes its session can continue on another broker. A clean start discards the old session. The broker cannot reconnect a client that does not retry.

One broker can serve alone while the database is available. If the database fails, brokers stop serving rather than save conflicting changes locally. Plan availability and backups for the database as well as the brokers.

Choose [Linux](install/linux.md) or [Kubernetes](install/kubernetes.md). Both use the same [database settings](operate/cluster.md).

## One broker without SQL

Use the [local example](../README.md#try-it-without-a-database) for a temporary broker. To keep state between starts, enable [standalone persistence](operate/backup-and-restore.md#standalone-broker). A crash can lose changes since the last save. Never point two brokers at the same file.

Changing `standalone` selects a different store. It does not move data between a native `.mqx` file and SQL. The [Mosquitto importer](install/migrate-from-mosquitto.md#5-carry-state-over) reads a Mosquitto database, not a native MQExtended file.

## If you already run Mosquitto

Keep the client protocol and addresses. Translate `mosquitto.conf` to [JSON](operate/configuration.md) and check the [default limits](reference/mosquitto-compatibility.md#defaults) against your offline clients. MQExtended reads Mosquitto password, ACL and Dynamic Security files but does not load arbitrary C plugins. Follow the [migration guide](install/migrate-from-mosquitto.md) before switching traffic.
