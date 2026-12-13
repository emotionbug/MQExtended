# How MQTT state is stored

The shared database has two views of the same state: a journal of recent changes and tables for sessions, subscriptions and messages. A broker can acknowledge a committed change before it appears in a table. The journal covers the difference. For table names, grants and queries, see the [SQL reference](../reference/database.md).

## A publish from one broker to another

Suppose a publisher connects to broker A and a persistent subscriber connects to broker B.

1. A records the publish in the shared journal. A journal entry can contain a batch of operations. Brokers can write ordinary message traffic concurrently.
2. The brokers establish a common order for concurrent writes before delivering or acknowledging them. This matters if the same wildcard subscription matches messages entering on different brokers.
3. Each broker applies the ordered changes to its local working state. B owns the subscriber's connection, so B writes the outgoing packet. The subscriber's acknowledgement changes the shared delivery state.
4. The coordinator updates the changed MQTT rows in the background. A broker that needs to restart before that update can recover from the previous rows and the journal.

A publisher's PUBACK is not proof the subscriber has processed the message. Test both paths when [measuring delivery](../operate/performance.md#read-the-result).

## Journal order and cleanup

Normal message batches use one of 64 writer lanes, selected by node ID modulo 64. IDs sharing a lane serialize their writes; 64 is **not** a broker limit. Each lane uses a different range of positions in a round. Client claims, subscriptions and membership changes wait for active writers and use the shared `head` row.

Concurrent transactions can commit in a different order from their assigned positions. Reading the largest visible position alone could skip an earlier write that is still in progress. A broker waits for those writers before replaying through a position. Database notifications speed up discovery; they are not the source of truth.

The coordinator checks for changes once per second. It waits for peers to apply a change before replacing rows they might still read. It saves changed MQTT rows, the covered position (`mqtt_state.applied`) and entry count (`applied_count`) together. It removes journal entries only after the tables and registered brokers have caught up. A slow broker can therefore delay cleanup and trigger the [journal limit](../operate/configuration.md#limits-and-delivery).

## Recovery

A starting broker holds the MQTT state row steady while it reads the tables. This prevents cleanup from removing entries needed for recovery without holding up normal journal writes throughout the load.

It reads sessions, routing filters, deadlines and retained topic headers first. An ordinary offline inbox stays in SQL until reconnect or queue expiry. New messages can join the queue without reading older ones. A matching subscription or retained-message request fetches the retained body. A wildcard can fetch many bodies at once. The broker can discard the in-memory copies again after the corresponding rows are safe to read.

Active sessions, bridges, external access checks and renewable `$SYS/` values can still need bodies at startup. Standalone mode has no database from which to fetch them.

Positions can jump by design. The broker checks the last position and the number of committed entries beyond the stored rows, not whether every integer is present. If a committed entry is missing, startup fails before the new broker registers a lease or removes an expired peer. Never fill gaps by hand.

The broker verifies the stored state version and [shared settings](../operate/configuration.md#shared-settings), registers its node ID and catches up on newer entries before serving clients. Lease renewal runs independently of journal writes and table updates. See [failure and recovery](../operate/cluster.md#failure-and-recovery) for operator actions.

## Rules

- **Session ownership:** a new claim increments the session generation, or epoch. An older connection cannot act for that generation. A clean session ends on disconnect; a persistent session can resume on a different broker until expiry.
- **Delivery:** a persistent session reserves outgoing messages before the socket write. If its broker fails in between, the next broker may resend a packet marked DUP that the client never saw. DUP alone does not prove that the client received an earlier copy.
- **Retained messages:** a retained topic and deliveries can refer to the same payload. A delivery can keep a packet ID even after its payload expires. [Message and session expiry](../reference/mosquitto-compatibility.md#defaults) are separate.
- **Wills and bridges:** other brokers know the will recorded at CONNECT. Removing a failed broker releases its claims and triggers eligible wills. Only the owner of a bridge's local client ID runs it. An unclaimed SQL bridge expires after 30 days. A standalone restart removes saved bridges no longer in the configuration.
- **Security:** Dynamic Security changes and reusable external access decisions enter the ordered journal. A pending verdict can delay later deliveries. The waiting queue has separate `max_queued_messages` and `max_queued_bytes` limits per session. See [authentication plugins](../security/auth-plugins.md#in-a-cluster).

## Standalone storage

Standalone mode has no shared journal or lease. With persistence enabled the broker saves a [local `.mqx` file](../operate/backup-and-restore.md#standalone-broker). Cached external verdicts and deliveries waiting for those verdicts do not survive a standalone restart. The [Mosquitto import file](../install/migrate-from-mosquitto.md#5-carry-state-over) is separate from the native file.
