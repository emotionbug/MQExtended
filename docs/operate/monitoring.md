# Monitoring

MQExtended provides Mosquitto's `$SYS` topics, MQTT broker control API and HTTP API, plus a cluster status endpoint and Prometheus metrics.

## `$SYS` topics

`$SYS/broker/...` carries the same topics, payload formats and retain flags as Mosquitto 2.1.4 (`src/sys_tree.c`), so existing dashboards keep working.

- `sys_interval` sets the period in seconds (default `10`). `0` turns `$SYS` off entirely, including the version and other startup topics. SIGHUP applies a new value.
- `$SYS/broker/version` reports `mosquitto version 2.1.4`, the behaviour MQExtended reproduces. The MQExtended release is in the [cluster endpoint](#cluster-status).
- `$SYS/broker/heap/*` is not published. Mosquitto only publishes it in builds with memory tracking.

In a cluster the tree describes the whole cluster, not the node a subscriber happens to be connected to. The Raft leader publishes each sample through the log: client, subscription and retained counts come from replicated state, message and byte counters are the sum of every node's counters collected over the mesh. A node that dies keeps its last reported totals, so counters never step backwards; current socket counts include only nodes that answered. The latest tree is part of the replicated state, so retained `$SYS` values survive a leader change instead of flapping between nodes.

A backward wall-clock step does not suspend cluster `$SYS` publishing or reduce the uptime in its published samples. The HTTP `/api/v1/systree` endpoint calculates uptime between samples from the local wall clock, so that reading can drop to the last committed sample's value.

## MQTT broker control API

Set `"enable_control_api": true` in the [broker JSON](configuration.md) before starting the broker to expose the read-only endpoint. As in Mosquitto 2.1.4, SIGHUP reloads other settings but does not change whether this endpoint is enabled. In a cluster, configure each node that should accept these requests.

Subscribe to `$CONTROL/broker/v1/response` and publish to `$CONTROL/broker/v1`, for example:

```json
{"commands":[{"command":"listListeners","correlationData":"inventory-1"},{"command":"listPlugins"}]}
```

`listListeners` reports the accepting node's bound listener configuration. `listPlugins` reports registered plugin names and control endpoints, not configuration paths, credentials or plugin options. The `responses` array has one result per processed command and echoes any JSON string `correlationData`.

Grant write access to the request topic only to clients allowed to query the broker. Replies are non-retained QoS 0 publications, visible to every subscriber with read access to the response topic, not just the requester. If an authorized request targets a disabled or unknown endpoint, only the requester gets `{"error": "endpoint not available"}`, without needing a subscription.

## HTTP API

A listener object with `"protocol": "http_api"` serves Mosquitto's HTTP API (`src/http_api.c`). For example, `{"port": 9883, "host": "127.0.0.1", "protocol": "http_api", "listener_allow_anonymous": true}` in `listeners` enables anonymous access on loopback. Any applicable ACL still has to allow the request. The broker also needs an MQTT listener.

| Path | Content |
| --- | --- |
| `/api/v1/version` | Version object, as Mosquitto 2.1.4 |
| `/api/v1/listeners` | The bound listeners, in startup order. SIGHUP publishes their new anonymous-access settings before notifying existing sessions. |
| `/api/v1/systree` | The current `$SYS` tree as one JSON object |
| `/api/v1/mqx/cluster` | MQExtended: cluster status, below |
| `/api/v1/mqx/ready` | MQExtended: `200` if the node is admitting MQTT clients, otherwise `503` |
| `/api/v1/mqx/live` | MQExtended: `200` if the local control loop has run in the last two minutes and the local broker responds to a one-second runtime and Raft check; otherwise `503`. No quorum, leader or serving lease is required. A retired node that still serves the API does not need a running Raft core. |
| `/metrics` | MQExtended: Prometheus text format, below |
| anything else | A file from the listener's `http_dir`, if set |

Access works as in Mosquitto: only `GET`; HTTP Basic credentials are checked against the effective `password_file`. A request without credentials needs anonymous access, controlled by `listener_allow_anonymous` for this listener or the global `allow_anonymous`. If set, `acl_file` must grant `read` on the request path for that user. `certfile` and `keyfile` turn on HTTPS. With no configuration file at all, Mosquitto's local-only mode opens the API on `127.0.0.1:9883`, and so does MQExtended.

The API allows 20 seconds to read request headers and 20 seconds to handle a request. A stalled response write times out after 20 seconds without progress; a download that keeps progressing has no total deadline. For probe settings, see [Kubernetes](../install/kubernetes.md#restart-and-upgrade) and [systemd](../install/migrate-from-mosquitto.md#4-run-mqextended-in-place-of-mosquitto).

## Cluster status

`/api/v1/mqx/cluster` returns this node's view as JSON: the MQExtended version, the applied membership (generation, desired and current members with their role and liveness, retired ids, and the reason for a refused change), `storage_pressure` (member IDs reporting pressure in the applied state), and Raft progress (term, leader, last log, committed and applied indexes). The membership also carries the active [state version](upgrades.md#state-versions) as `state_version` (`0` on a new cluster before its first lease) and each member's last advertised range as `state_versions` (`[oldest, newest]`, or `null` before the member has renewed a lease). A standalone broker answers `{"mode":"standalone", ...}`. Use it to watch a [membership change](cluster.md#changing-membership) or a [rolling upgrade](upgrades.md#rolling-upgrade-of-a-cluster) converge; a removed node keeps serving it.

With [shared PostgreSQL](cluster.md#shared-postgresql-database), `/api/v1/mqx/cluster` reports `mode: "shared_database"`, `node_id`, `connected` (the broker has a live database lease) and `applied_index` (last journal position processed here). `/metrics` exposes `mqx_db_connected`, `mqx_db_apply_index`, `mqx_db_proposal_queue_seconds` and `mqx_db_proposal_duration_seconds` instead of Raft metrics.

## Prometheus metrics

`/metrics` needs the same credentials as the rest of the API. It reports this process's connections, packets, bytes and proposal latency, and gauges of the replicated state (sessions, subscriptions, retained messages, Raft indexes). Scrape every node and aggregate in Prometheus; unlike `$SYS`, these are per-node values.

`mqx_cluster_clock_offset_seconds` is this node's wall clock minus its estimate of [cluster MQTT time](cluster.md#mqtt-expiry-clock). A positive value means the wall clock is ahead. Compare nodes: one large offset points to a different local clock; similar positive offsets can occur after a full-cluster restart. The gauge is absent on standalone brokers and before the first cluster clock is applied.

If MQTT latency rises, compare the histogram buckets over the same interval. `mqx_raft_proposal_queue_seconds` measures how long the first request in each local batch waited for submission. `mqx_raft_proposal_duration_seconds` covers submission through the Raft reply, including quorum work. `mqx_raft_local_apply_wait_seconds` covers the wait after that reply for this node to apply the command. Do not add or subtract percentiles.

Keep scraping every voter through the end of the drain. During a stall, `mqx_raft_wal_pending_appends` counts appends waiting for a durability callback and `mqx_raft_wal_oldest_pending_seconds` shows how long the oldest has waited. If that age grows on a majority while commit indexes stop, check the WAL device. If commits advance but a node's apply index falls behind, check that node's local apply wait. A completed-work histogram cannot show an operation that is still blocked.

On cluster nodes, `mqx_raft_wal_appended_entries_total` and `mqx_raft_wal_sync_batches_total` show how many entries share a WAL sync batch. `mqx_raft_wal_sync_seconds_total` records time spent syncing WAL files. Compare `mqx_raft_wal_sync_max_seconds`, `mqx_raft_wal_write_max_seconds` and `mqx_raft_wal_queue_wait_max_seconds` with proposal latency to separate long filesystem syncs from writes or time spent waiting for the WAL worker. The maxima are for completed work since node startup, not a scrape interval.

`mqx_raft_snapshot_size_bytes` is the size of this node's current `snapshot.mpk`, or 0 before its first snapshot. Alert well before it reaches the smallest `cluster.max_snapshot_size` among the members. `mqx_storage_available_bytes` is the free space on the `cluster.data_dir` volume, and `mqx_storage_reserve_bytes` is the number of bytes the node has preallocated as a reserve. Alert when `mqx_storage_pressure` is 1 on any node (0 means that node is not under pressure). See [storage and state growth](cluster.md#storage-and-state-growth) for what clients see.

`mqx_raft_state_version` is the active state version this node has applied. It rises on every node at the end of a [rolling upgrade](upgrades.md#rolling-upgrade-of-a-cluster); a node that stays behind has not applied the change yet.
