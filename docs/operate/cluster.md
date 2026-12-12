# Cluster

A cluster is several MQExtended brokers that share their data. A client can connect to any of them, and the service keeps going when one broker stops.

This page explains how to set up and run a cluster: the `cluster` settings, the network between brokers, starting and restarting, disk use, adding and removing brokers, what happens when brokers are lost, and what clients notice. On Kubernetes, start with [Install on Kubernetes](../install/kubernetes.md). [Upgrades](upgrades.md) and [Backup and restore](backup-and-restore.md) have their own pages. For how the brokers copy data to each other, see [Data model](../internals/data-model.md) and [Architecture](../internals/architecture.md).

## Shared PostgreSQL database

If you already operate PostgreSQL, you can run several brokers against one writable database instead of running Raft. The same `mqextended` binary supports both modes. Each broker accepts MQTT clients. A client can reconnect to a different broker with the same client ID and resume its persistent session.

Create a dedicated database owned by the broker role. Put a PostgreSQL connection string in a file only the broker user can read, for example `/etc/mqextended/postgres.conf`:

```text
host=db.example.org port=5432 dbname=mqtt user=mqx password='replace-me' sslmode=require
```

Use the same database, MQTT limits, listener security policies and plugins on all brokers. Set a different positive `node_id` on each one. For example, on the first host:

```json
{
  "password_file": "/etc/mqextended/passwd",
  "listeners": [{"host": "127.0.0.1", "port": 1883}],
  "shared_database": {
    "node_id": 1,
    "connection_file": "/etc/mqextended/postgres.conf",
    "cafile": "/etc/mqextended/postgres-ca.pem"
  }
}
```

Use `node_id: 2` on the second host. Adjust the MQTT bind address and configure [listener TLS](configuration.md) before exposing the listener. The database connection uses TLS with certificate and hostname verification by default. Omit `cafile` for system trust roots. `sslmode=disable` is only accepted for a local Unix socket or loopback IP without `cafile`. `--test-config` checks the connection file and CA, not database reachability.

- Point all brokers at the same primary, not a read replica or a transaction-pooling proxy. The first start creates the `mqextended` schema. No peer ports or local Raft directories are needed.
- PostgreSQL orders writes. Acknowledged subscriptions, retained messages, persistent inboxes and in-flight QoS state survive broker restarts. Each broker keeps the active data in memory. Budget for the whole MQTT state on each host, and for the journal and checkpoints in PostgreSQL. Even non-retained QoS 0 traffic passes through the database; this mode is not a latency guarantee.
- If a broker loses its database connection or cannot renew its lease, it stops instead of serving stale state. Use a service manager to restart it. An existing node ID is reserved for up to six seconds after a crash. Other brokers handle the lost sessions and wills after the lease expires. Clients must reconnect.
- If the database is unavailable, **all brokers stop**. Use PostgreSQL for HA, encryption at rest and backups. Keep `fsync` enabled. Stop the brokers before restoring the database and restart all of them against the same restored primary. Do not copy Raft or `mosquitto.db` files into the database.
- This mode cannot be combined with `cluster`, `persistence: true`, `storage_kms`, `aws_iot_config` or `auto_recover` settings. Restart to change database settings. The Helm chart and the remaining sections of this page describe Raft.

## Configuration

Put peer settings in the `cluster` object of your [broker JSON](configuration.md). Leave both `cluster` and `shared_database` out to run standalone; state then survives a restart only if you enable standalone persistence.

| `cluster` key | JSON value and meaning | Default |
| --- | --- | --- |
| `node_id` | Positive integer unique in the cluster | required |
| `bind` | `"ip:port"` for this node's Raft and mesh traffic | required |
| `peers` | Object mapping node ID strings to `"ip:port"`; include this node and use the same map on every node | required |
| `data_dir` | Path for the Raft log, vote and snapshots; created with mode 0700 if missing | required |
| `cafile` | Path to the CA that signed every node certificate | required unless plaintext |
| `certfile` | Path to this node's certificate; its Common Name must be `mqx-node-<id>` | required unless plaintext |
| `keyfile` | Path to the key for `certfile` | required unless plaintext |
| `insecure_plaintext` | `true` runs peer traffic without TLS; refused with a wildcard `bind` | `false` |
| `max_snapshot_size` | Integer bytes; largest snapshot this node can send or receive, see [storage](#storage-and-state-growth) | 9223372036854775807 on 64-bit, 2147483647 on 32-bit (also the maximum) |
| `storage_reserve` | Integer bytes to hold back for low-space recovery, at most 1 GiB; `0` turns it off, see [storage](#storage-and-state-growth) | 5% of the volume, 64 MiB to 1 GiB |
| `heartbeat_interval` | Raft leader heartbeat interval in milliseconds | `100` |
| `election_timeout` | `[min, max]` in milliseconds | `[400, 800]` |
| `lease_interval` | Lease renewal interval in milliseconds | `1000` |
| `lease_timeout` | Lease age in milliseconds after which a node is declared down | `5000` |
| `request_timeout` | Deadline in milliseconds for a replicated write, including leader changes | `5000` |
| `join` | `true` starts an empty node as a new member of a running cluster instead of bootstrapping one | `false` |
| `membership_generation` | Integer version of `peers`; increase to request a membership change | `0` |
| `kubernetes_rollout` | Array of StatefulSet names for [automatic Kubernetes rollout](../install/kubernetes.md#restart-and-upgrade), one per peer in ascending node ID order; the broker reads the namespace and credentials from the projected service account volume | off; set by the Helm chart |

`auto_recover` and `auto_recover_timeout` are top-level settings, not part of `cluster`. Recovery defaults to `true` unless `cluster.peers` has no entry for this node. If `auto_recover` is enabled, `auto_recover_timeout` is the wait without quorum before continuing alone, in milliseconds; it defaults to `cluster.lease_timeout`. See [automatic recovery](#automatic-recovery) for what state you can lose.

Example `node2.json` for node 2 of three:

```json
{
  "password_file": "/etc/mqextended/passwd",
  "acl_file": "/etc/mqextended/acl",
  "listeners": [
    { "port": 1883, "protocol": "mqtt", "listener_allow_anonymous": false }
  ],
  "cluster": {
    "node_id": 2,
    "bind": "10.0.0.12:7000",
    "peers": {
      "1": "10.0.0.11:7000",
      "2": "10.0.0.12:7000",
      "3": "10.0.0.13:7000"
    },
    "data_dir": "/var/lib/mqextended",
    "cafile": "/etc/mqextended/cluster-ca.pem",
    "certfile": "/etc/mqextended/node2.pem",
    "keyfile": "/etc/mqextended/node2.key"
  }
}
```

On each host, set its own `node_id`, `bind`, `certfile` and `keyfile` and give the broker access to the files and the local `data_dir`. Validate each file with `mqextended --test-config -c node2.json` (substitute the filename for that host), then start its broker with `mqextended -c node2.json`. Peer TLS protects traffic between nodes, not MQTT port 1883 in this example. For client TLS, configure the listener's own certificate and key as in [migration](../install/migrate-from-mosquitto.md#1-check-the-configuration).

Give every node the same `password_file`, `acl_file` and broker limits. Replace the credential and ACL files on every node; each broker [reloads the files automatically](../reference/mosquitto-compatibility.md#deliberate-deviations). A SIGHUP on any node commits that node's `message_size_limit`, `persistent_client_expiration`, `retain_max_age`, `queue_qos0_messages`, `upgrade_outgoing_qos`, `allow_duplicate_messages` and `clientid_prefixes` to the whole cluster, so every node applies them at the same point in the log. Committed values survive restarts and take precedence over a node's file until the next SIGHUP; a node whose file disagrees logs a warning when it starts. Roll the nodes to change the other broker limits.

Issue node certificates from a CA used only for the cluster, one per node, with Common Name `mqx-node-<id>` matching `cluster.node_id`. Every peer connection is mutually authenticated: a node only accepts a peer whose certificate chains to `cluster.cafile` and whose Common Name matches the node id it claims, and it checks the same when it dials out. Addresses play no part in authentication.

To renew a certificate, replace the files in place (write a new file and rename it over the old one, or let your secret store swap them). Both [MQTT listener certificates](../reference/mosquitto-compatibility.md#deliberate-deviations) and peer certificates reload without a signal. A node checks `cluster.cafile`, `cluster.certfile` and `cluster.keyfile` before each new peer connection, at most once per second, and uses them once the CA, chain, key and Common Name are consistent; until then it keeps the previous set and logs a warning. Established peer connections are not interrupted. Renew certificates well before they expire: a connection opened after expiry is refused.

## Network

- Keep `cluster.bind` on a private network even with TLS. If `cluster.insecure_plaintext` is `true`, peer traffic is neither authenticated nor encrypted, and anyone who can reach the port can rewrite broker state; use it only on an isolated network or for tests.
- Peer TCP connections use keepalive. On Linux, after 60 seconds idle the kernel sends up to three probes 10 seconds apart. An idle half-open connection is detected in about 90 seconds and can be replaced on the next dial.
- The MQTT listeners sit behind your load balancer. Any node can serve any client, so the balancer needs no stickiness; least-connections spreads reconnect storms best.
- Probe `GET /api/v1/mqx/ready` on an HTTP API listener, with credentials and a read ACL for that path. It checks the same gate as MQTT admission: security registration and an unexpired quorum-backed voter lease. A partition may remain ready until that lease expires. Use [local liveness](monitoring.md#http-api) to decide whether to restart a node, not to route MQTT traffic.
- One voter can serve and persist data on its own, but has no failover. Two voters require both for a majority. Use three voters to keep serving through one failure, or enable [automatic recovery](#automatic-recovery) if you accept losing writes to keep serving. Without it, never turn an isolated member of a larger cluster into a new single-voter cluster.

## Bootstrap and restart

Start all nodes with identical `cluster.peers` maps and no `cluster.membership_generation`, in any order. The first start bootstraps the cluster exactly once; later starts rejoin from `cluster.data_dir`, and from then on the replicated membership, not the JSON file, decides who the members are. Never reuse a data directory under a different `cluster.node_id`, and never copy one node's data directory to another.

With automatic recovery off, the first voter waits for quorum even if its peers start later than `cluster.request_timeout`. That deadline limits individual requests, not the time allowed to form a cluster. The voter does not serve MQTT or declare startup ready while it waits.

After a restart or loss of its lease, a follower only admits MQTT clients after renewing its lease and applying through a fresh quorum-confirmed read index. Keep it out of the load balancer until `/api/v1/mqx/ready` returns `200`; an open TCP port or an `Alive` membership entry alone is not sufficient.

### MQTT expiry clock

Session expiry, message expiry and delayed wills use a clock committed through Raft. The first leader sets it from its wall clock. Check the nodes' clocks before bootstrapping: there is no prior cluster time to check the first reading against.

After that, a wall-clock step on one node does not move all MQTT deadlines by the size of the step. The leader steers committed time toward its wall clock at between half and twice elapsed time. It refreshes the clock about every 10 seconds when idle; replicas estimate time between commits from local elapsed time. The committed value survives snapshots and cannot go backward. After a full-cluster outage, expiration can be late while the clock catches up. This clock does not set system time or change certificate validity checks. See [clock offset](monitoring.md#prometheus-metrics).

## Storage and state growth

Each node compacts its own WAL. By default it requests a snapshot when the applied broker commands since its last snapshot total the size of that snapshot, with a minimum target of 32 MiB and a maximum of 256 MiB. The first target is 32 MiB. This measures command payloads, not filesystem usage; overwrites count even when the broker state stays small. Lease renewals do not count towards the byte target. A separate 50,000-entry trigger includes leases and bounds how many small entries accumulate before requesting a snapshot. These are triggers, not hard disk limits: writes continue while a snapshot is built.

A successful snapshot replaces `snapshot.mpk`. The node normally keeps 1,000 preceding log entries for replicas catching up and removes older WAL chunks. Allow room for the old and new snapshot together, plus up to two snapshots being received from peers. Temporary files left by a crash are removed at the next start.

On Unix each node preallocates `reserve.mqx` in `cluster.data_dir`: 5% of the volume, at least 64 MiB and at most 1 GiB (`cluster.storage_reserve` overrides it). Headroom is the reserve target plus the current snapshot size, even if the reserve file is absent. On entering a low-space episode, the node releases the reserve, removes `discarded/` and requests compaction. It purges the WAL up to the resulting snapshot instead of keeping the usual 1,000-entry tail; a lagging replica may need the snapshot to catch up. It recreates the reserve only when doing so leaves more than twice the headroom free. Nodes sharing a volume each keep their own reserve. Set `cluster.storage_reserve` to `0` to disable the reserve, emergency compaction and early archive deletion; admission still uses the snapshot size alone as headroom.

A node signals storage pressure when free space falls below its headroom. While any member reports pressure, retained publishes still reach live subscribers but do not replace stored messages; empty retained publishes still clear them. The broker drops new offline deliveries as it does for a full queue and refuses new persistent sessions with Server unavailable (MQTT 3) or Quota exceeded (MQTT 5). Existing sessions can reconnect, clean sessions still connect, and online delivery continues. Pressure clears at twice the headroom, even before the reserve can be restored. Use a dedicated volume: reserve release and compaction cannot protect free space from unrelated writers. See [storage metrics](monitoring.md#prometheus-metrics).

If a local compaction snapshot cannot be staged for lack of disk space or quota, the node removes the incomplete file and keeps running on the previous snapshot and WAL. The storage monitor drives the retry. WAL write or sync failures and fatal snapshot errors still stop the node with status 3 (`Raft node failed: …`). This includes a directory sync failure after publishing a snapshot or an error applying an invalid snapshot in Raft. An invalid transfer rejected before installation does not stop the node. A low-space restart releases the reserve before opening the WAL. If the live state alone fills the volume, expand it before restarting.

An empty cluster can opt into [KMS-backed storage encryption](storage-encryption.md). Each node needs its own wrapped key, including learners. A missing key or authentication failure is not evidence that the node is safe to reseed. Use `auto_recover: false` and back up the wrapped key alongside each node's [cold backup](backup-and-restore.md#cold-backup-and-restore).

The snapshot holds the replicated broker state, so its size follows client behaviour. A node that is new, replaced, or too far behind catches up from the leader's snapshot. `cluster.max_snapshot_size` limits the snapshots this node sends and receives. The transfer length is 64 bits; see [configuration](#configuration) for the default and maximum size on each platform. Keep snapshots within every member's limit so a lagging node can catch up. A node warns when it builds or installs a snapshot above its own limit, and `mqx_raft_snapshot_size_bytes` reports the current size ([monitoring](monitoring.md#prometheus-metrics)). Budget memory for at least twice the snapshot size while a node builds one and three times while it installs one. Size your peer links so the transfer finishes within the snapshot deadlines (90 seconds on the sender, 120 on the receiver).

A broker Raft snapshot stores each distinct shared publication once. Queued and in-flight deliveries, deliveries waiting for an ACL verdict, and retained entries reference it within that snapshot. Delivery flags and queue order are preserved. Separate publications remain separate even when their contents match, so plan for both unique publications and per-delivery state.

If only Raft metadata changed since the last locally built snapshot, the node can reuse its encoded broker state. On supported Linux filesystems it can share the old file's data blocks when the header stays the same length; otherwise it copies the body. This happens outside the state lock. A committed MQTT clock update changes the snapshot even without client traffic, so do not budget for metadata-only compactions on an idle cluster. Clock updates do not themselves trigger a snapshot.

The broker bounds that state by default, unlike Mosquitto ([defaults](../reference/mosquitto-compatibility.md#defaults)):

- A persistent session whose client stays away for 30 days is removed (`persistent_client_expiration`). Until then its offline queue holds at most 1,000 messages and 16 MiB (`max_queued_messages`, `max_queued_bytes`); later messages are dropped as for any full queue.
- With `queue_qos0_messages` enabled, queued QoS 0 messages count against the same limits.
- The [message lifetime](../reference/mosquitto-compatibility.md#defaults) is independent of session expiry. You can shorten retained replay with `retain_max_age`.

Set limits in the [broker JSON](configuration.md), or under `brokerOptions` in the Helm values. Use YAML numbers and booleans for numeric and boolean options, and strings for durations such as `"30d"`.

After a large packet, idle connection read and write buffers return to a small size, and session queue storage shrinks as its backlog drains. On Linux the broker uses jemalloc so freed pages from a burst can return to the kernel instead of keeping resident memory at the burst peak.

With automatic recovery, `discarded/` keeps the most recently discarded state, including `discarded/interrupted-switch/`. The node expires it after 7 days even with the reserve disabled. Age starts from the directory's modification time relative to startup and advances with elapsed time; clock changes while the broker runs do not alter that age. Delete the archive sooner if you don't need it.

For [file log rotation and failure handling](../reference/mosquitto-compatibility.md#deliberate-deviations), give the broker user write access to the log directory. The shipped systemd unit and Helm chart send logs to the journal and container stdout, which journald and the kubelet drain and rotate.

## Changing membership

Membership changes run while the cluster serves traffic. The leader adds a new node as a learner, waits until it has caught up, checks that both the current and the proposed voter sets have a reachable majority, and only then switches voters; it refuses a change that would lose quorum and reports why.

To add a node:

1. Pick a node id that has never been used in this cluster and issue its `mqx-node-<id>` certificate.
2. Start it with an empty `cluster.data_dir`, `cluster.join` set to `true`, and a `cluster.peers` map with entries for itself and the current voters.
3. On every current voter, put the full desired map in `cluster.peers`, set `cluster.membership_generation` to a number higher than the one in use, and send SIGHUP.
4. Wait until the new node shows as a voter in the cluster status before routing clients to it.

To remove a node, delete its entry from `cluster.peers` on every remaining voter, raise `cluster.membership_generation`, and send SIGHUP. The removed node disconnects its MQTT clients (they reconnect through the load balancer) but keeps answering the HTTP status endpoints; stop it once the cluster lists its id as retired.

Applying removal clears the retired node's broker state, including its storage-pressure report and telemetry sample. Its accumulated counters remain in the cluster totals. If the node was already down, its lease is removed at the same point. Otherwise the cluster keeps the lease until the `Down` event handles the node's sessions and wills, then removes it.

To replace a node that died for good, do both in one change: a new id joins as above, and the desired peer list leaves out the dead id. A retired id stays retired across restarts; a node started with a retired id or with the data directory of a removed node is refused. If a majority is lost, bring the missing voters back, or let [automatic recovery](#automatic-recovery) continue without them. Re-bootstrapping a cluster that still has data discards it.

## Automatic recovery

With `auto_recover` on (the default) on every node, a survivor can resume service after losing quorum. Once peers can communicate again, they can rejoin without an operator. This requires working storage, a valid configuration and a shared cluster history. The price is consistency: writes that only reached a discarded branch are lost, even ones the client already saw acknowledged. Set `"auto_recover": false` on every node when keeping every acknowledged message matters more than staying available, and bring lost voters back by hand.

When every desired voter is live and the local quorum lease has been renewed recently, recovery checks reuse that renewal instead of opening a connection to every peer on every tick. Nodes still compare histories periodically (30 seconds between sweeps in a healthy cluster). A stale renewal, missing voter, learner or joint membership restores the normal probe cadence; the healthy sweep interval is not added to the quorum-loss timeout.

- **Losing quorum.** After `auto_recover_timeout` without a successful quorum-backed lease renewal here or at a reachable member, a node can restart as a single voter from its applied state. The timeout is not an end-to-end recovery deadline. Clients reconnect. Each serving branch expires leases independently: subscribers can see a will twice if both sides of a partition continue.
- **Coming back.** A node that returns asks its peers which branch continued. An ancestor that committed past the fork point beats its descendant. Between sibling branches the one with more voters wins, then the higher incarnation, then the lower founder id, then the lower digest. Nodes keep the first fork point and the latest 511; an intermediate ancestor older than that window competes as a sibling. If three or more branches disagree, nodes compare one representative per branch in digest order so that nodes with the same view choose the same winner.
- **Rejoining.** The losing node moves its data to `<data_dir>/discarded/` and rejoins as a learner. It catches up before voting or admitting clients. The survivor restores the latest committed desired membership, even if it was changed online after startup. Without a committed change it uses the configured `cluster.peers` map.
- **Unusable local state.** A node that detects a damaged WAL or snapshot or a mismatched node identity moves the data to `discarded/` and rejoins as an empty node. If no peer answers within six times `auto_recover_timeout`, it starts serving with empty state. A [state version](upgrades.md#state-versions) this release does not support is not damage: the node stops and keeps its data directory.
- **Storage errors.** Put the whole `cluster.data_dir` on the intended volume. `wal/` must be a real directory with a UTF-8 path; the node identity and snapshot must be regular files, not symlinks. A bad path, a disk I/O failure or lack of space during Raft replay stops startup instead of replacing the live data with an empty node. Fix the storage and restart.
- **Crashes during recovery.** A crash before the switch is published leaves the old state in place. The next start completes a published switch. If files needed to finish the journal are missing, automatic recovery starts an empty learner instead of mixing old and new state. `discarded/interrupted-switch/` keeps the damaged journal and remaining live files alongside the previous archive. Each archive slot is replaced, not appended to. Unwritable storage or conflicting journals still stop startup.
- **Process failures.** A panic anywhere in the broker process, including a background task, is fatal. The panic hook attempts to log `Fatal broker panic: …` and exits with status 1, or aborts if it cannot finish reporting. The shipped systemd unit (`Restart=on-failure`, `RestartSec=5s`) and Kubernetes restart it. On restart the node recovers committed state from its durable snapshot and WAL without a clean shutdown.

Give every node the same `auto_recover` settings; a node logs a warning when a peer's differ. A retired node id stays retired: removing a node is a deliberate operator decision. `/api/v1/mqx/cluster` reports `auto_recover`, the branch `incarnation` and `last_survivor_event`, and Prometheus exports `mqx_cluster_auto_recover`, `mqx_cluster_incarnation` and `mqx_cluster_last_recovery_timestamp_seconds{reason=…}`, where the reason is `peer_unreachable`, `peer_won` or `unusable_state`.

## What clients observe when a node fails

These guarantees assume the survivors retain quorum. If automatic recovery has to discard a branch, the [loss rules above](#automatic-recovery) apply instead.

- Clients connected to the failed node lose their connection and reconnect through the load balancer to a surviving node.
- After `cluster.lease_timeout`, the cluster publishes the wills of the failed node's clients, once.
- A persistent session (clean session off) resumes on any node with `session_present` set, its subscriptions, the messages queued while it was away, and unacknowledged messages resent with DUP.
- When a persistent MQTT 3.x subscriber resumes, its node reserves a window of ready QoS 1 messages in one commit: at most 16 eligible packets and 16 KiB. If that node dies between committing a window and finishing its socket writes, the replacement retries unacknowledged packets with the same IDs and DUP set. DUP marks a possible earlier delivery; the client need not have seen that packet before the crash.
- Retained messages and subscriptions of all clients are unaffected.
- A new subscription waits for the other serving voters to apply it. When a peer stops responding, SUBACK can wait for an election and committed lease expiry. Once the local node applies the peer's Down event, it stops waiting for that peer, even if its TCP connection is still open.
- A leader failure pauses writes for about one election timeout; clients see slower acknowledgements. A write not yet sent to the failed leader goes to the new one. A write the failed leader had already received has an unknown outcome, so the broker closes that client's connection and MQTT's resend rules decide on reconnect (see [architecture](../internals/architecture.md)).
- Every node admits new clients only while it can renew its own lease, and renewal needs a leader. Keep `cluster.lease_timeout` well above `cluster.lease_interval` plus the election timeout; the defaults leave several seconds to spare. With tighter values, a leader failure on a loaded host can close admission on the survivors until the new leader renews their leases. Each node logs `Cluster lease expired` and `Cluster lease renewed` around such a gap.
