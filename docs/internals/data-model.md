# Data model

Each broker keeps a working copy of the shared MQTT state. The database records its changes. Standalone mode uses memory and optionally saves local snapshots.

## Tiers

| Tier | Contents | Written on | Read by |
| --- | --- | --- | --- |
| 1. Metadata | client-id ownership and connection epoch; persistent-session subscriptions and settings; will messages; retained messages; node membership and leases | connect, disconnect, (un)subscribe, retained publish, node events | every node: subscription index, takeover, CONNACK `session_present`, retained delivery |
| 2. Inbox | queued messages and in-flight state of persistent sessions | every message to a persistent subscriber, every acknowledgement | the node currently serving that session |

Transient (clean-session) sessions keep their outgoing queue in the memory of the node serving them. Their claim and subscriptions are replicated so every node can route to them, and are removed when the connection ends or the node is declared down.

A message to a persistent session is reserved for sending in the same commit that queues it (or that acknowledges the previous message, when the in-flight window was full). The serving node then sends it without another round. Because the reservation is committed before the packet can be written, a session that resumes on another node resends exactly the reserved messages with DUP set, as Mosquitto's `database.c` marks a message sent before writing it. A crash between commit and socket write can set DUP on a packet the client never received; the spec allows that, and clients treat DUP as a hint only.

## Rules

- **Ownership is an epoch, not a node name.** Every claim increments the epoch. A node acts on a session only while its connection carries the current epoch; anything older is closed.
- **Retained messages are global.** A retained publish is a tier-1 write so every node serves the same retained set to new subscriptions.
- **Wills are replicated at CONNECT.** A node that dies cannot publish its clients' wills; the node that removes it does.
- **Bridge ownership is a claim.** A bridge runs on the node holding the claim on its local client id. A node stops its bridges as soon as it can no longer prove a fresh lease renewal, so it always steps down before a peer can take the bridge over.
- **Security and `$SYS` state are replicated.** Dynamic-security changes and each `$SYS` sample are log commands, so every node enforces the same rules and serves the same retained `$SYS` tree.
- **Third-party plugin verdicts are replicated, never computed in apply.** Reusable ACL verdicts from [auth plugins](../security/auth-plugins.md), and the deliveries and wills waiting for a verdict, are state that commands write and database checkpoints include ([architecture](architecture.md#request-flows)). A standalone `.mqx` file leaves both out: a restart drops the waiting deliveries and asks the plugin again.
- **Limits bound state by default.** Queue length 1000 (`max_queued_messages`) and 16 MiB (`max_queued_bytes`), in-flight window 20 (`max_inflight_messages`), 30-day offline session expiry, and QoS 0 not queued for offline sessions (`queue_qos0_messages` off). The [message lifetime](../reference/mosquitto-compatibility.md#defaults) bounds individual deliveries independently of the session. Reloadable limits are replicated state in a cluster: SIGHUP commits them as one log command, so no node routes, queues or expires with a different value ([cluster](../operate/cluster.md#configuration)).

Deliveries held for an external ACL verdict use a separate waiting queue per session. The broker stops adding to it when its message count reaches `max_queued_messages` or its payload bytes reach `max_queued_bytes`. Later deliveries waiting behind the verdict count towards those limits too.

## Database layout

PostgreSQL uses the `mqextended` schema; the other engines use an `mqextended_` table prefix. The head row holds the format version, settings, last position and checkpoint. Taking its write lock orders journal appends across brokers. A committed position identifies exactly one entry. Nodes track their applied positions and leases in the nodes table.

PostgreSQL notifications wake other brokers. With other engines, brokers poll for new positions. A checkpoint replaces the older journal prefix only once it is safe for readers. Do not truncate individual tables. Use a [consistent database backup](../operate/backup-and-restore.md).

## Standalone storage

With `standalone` and `persistence` enabled, the broker saves to `<persistence_file>.mqx`. A Mosquitto source database is read only during [import](../install/migrate-from-mosquitto.md#5-carry-state-over).
