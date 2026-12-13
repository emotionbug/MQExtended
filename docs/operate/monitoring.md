# Monitoring

MQExtended provides Mosquitto's `$SYS` topics, MQTT broker control API and HTTP API, plus a cluster status endpoint and Prometheus metrics.

## `$SYS` topics

`$SYS/broker/...` carries the same topics, payload formats and retain flags as Mosquitto 2.1.4 (`src/sys_tree.c`), so existing dashboards keep working.

- `sys_interval` sets the period in seconds (default `10`). `0` turns `$SYS` off entirely, including the version and other startup topics. SIGHUP applies a new value.
- `$SYS/broker/version` reports `mosquitto version 2.1.4`, the behaviour MQExtended reproduces. The MQExtended release is in the [cluster endpoint](#cluster-status).
- `$SYS/broker/heap/*` is not published. Mosquitto only publishes it in builds with memory tracking.

With shared SQL storage one coordinator publishes the `$SYS` tree for all brokers. It uses the latest available samples. Disconnected brokers stop contributing after their leases expire.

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
| `/api/v1/mqx/live` | Local control-loop health. Use `/api/v1/mqx/ready` to decide whether to send client traffic. |
| `/metrics` | MQExtended: Prometheus text format, below |
| anything else | A file from the listener's `http_dir`, if set |

Access works as in Mosquitto: only `GET`; HTTP Basic credentials are checked against the effective `password_file`. A request without credentials needs anonymous access, controlled by `listener_allow_anonymous` for this listener or the global `allow_anonymous`. If set, `acl_file` must grant `read` on the request path for that user. `certfile` and `keyfile` turn on HTTPS. With no configuration file at all, Mosquitto's local-only mode opens the API on `127.0.0.1:9883`, and so does MQExtended.

The API allows 20 seconds to read request headers and 20 seconds to handle a request. A stalled response write times out after 20 seconds without progress; a download that keeps progressing has no total deadline. For probe settings, see [Kubernetes](../install/kubernetes.md#restart-and-upgrade) and [systemd](../install/migrate-from-mosquitto.md#4-run-mqextended-in-place-of-mosquitto).

## Cluster status

`GET /api/v1/mqx/cluster` returns `mode` and `mqx_version`. In `shared_database` mode it also includes `node_id`, `connected` and `applied_index`, the last journal entry applied by this broker. A node that loses its database session must not receive new traffic.

## Prometheus metrics

Scrape `GET /metrics` on each broker. Track `mqx_connections`, `mqx_sessions`, `mqx_messages_received_total` and `mqx_messages_sent_total`. Do not sum a shared session count across replicas. In database mode alert on `mqx_db_connected` dropping to zero or an unreachable target. Compare `mqx_db_proposal_queue_seconds` with `mqx_db_proposal_duration_seconds` to distinguish time waiting for a batch from time processing it. Monitor the database's commit latency, disk space and backups separately.
