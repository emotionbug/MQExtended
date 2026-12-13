# Monitor a broker

Use readiness to route client traffic and liveness to decide whether a process needs a restart. Test MQTT delivery separately: a successful HTTP check does not publish a message or verify a client's permissions.

## HTTP API

With no explicit listeners the broker adds a local HTTP API at `127.0.0.1:9883`. If you set `listeners`, add `http_api` yourself. The [Linux sample](../../packaging/linux/mqextended.json) has only MQTT. The [Helm chart](../install/kubernetes.md#install-and-check) allows only readiness and liveness on its probe listener.

This example adds local diagnostics to the Linux sample. For an existing installation, append only the `http_api` listener to `listeners`. Keep the existing MQTT authentication and storage settings.

```json
{
  "per_listener_settings": true,
  "listeners": [
    {"port": 1883, "host": "127.0.0.1", "listener_allow_anonymous": true},
    {"port": 9883, "host": "127.0.0.1", "protocol": "http_api", "listener_allow_anonymous": true}
  ]
}
```

Keep anonymous diagnostics on loopback. The HTTP listener needs at least one MQTT or WebSocket listener alongside it. Restart after changing the listener list. A failed HTTP bind does not stop MQTT, so check the port separately.

```sh
curl -fsS http://127.0.0.1:9883/api/v1/mqx/live
curl -fsS http://127.0.0.1:9883/api/v1/mqx/ready
curl -fsS http://127.0.0.1:9883/api/v1/mqx/cluster
curl -fsS http://127.0.0.1:9883/metrics
```

| GET path | What to look for |
| --- | --- |
| `/api/v1/mqx/live` | `200 live` if the local serving loop and broker respond; `503` otherwise. |
| `/api/v1/mqx/ready` | `200 ready` when the broker can admit traffic. `503` on [memory pressure](configuration.md#memory-pressure), a [full journal](configuration.md#limits-and-delivery) or without a current database lease. |
| `/api/v1/mqx/cluster` | [Mode, release and local database status](#cluster-status) |
| `/metrics` | [Prometheus text](#prometheus-metrics) for this broker |
| `/api/v1/version` | Mosquitto compatibility version |
| `/api/v1/listeners` | Bound listeners in startup order and current anonymous-access settings |
| `/api/v1/systree` | Current `$SYS` tree as JSON |

Only `GET` is supported. Other paths can serve files from `http_dir` if configured. Use HTTP Basic authentication with the effective `password_file` over HTTPS (`certfile` and `keyfile`) for remote access. A request without credentials needs anonymous access. If an ACL applies, grant `read` on each required path, including its leading slash.

The API allows 20 seconds to read headers and 20 seconds to handle a request. Response writes time out after 20 seconds without progress. Use a shorter timeout for health probes.

## Cluster status

`mode` is `standalone` or `shared_database`. `mqx_version` is the MQExtended version. In database mode you also get:

| Field | Meaning |
| --- | --- |
| `node_id` | ID of the broker handling this request |
| `connected` | Whether this broker has a current database lease |
| `applied_index` | Last journal position applied **by this broker**, not the background MQTT table update position |

A single SQL-backed broker still reports `shared_database`. Journal positions are not consecutive. Do not subtract two indices to count missing messages. Use the [SQL backlog query](../reference/database.md#inspect-mqtt-data) to count entries pending in the MQTT tables.

## Prometheus metrics

Scrape each broker separately. An unreachable process is also a failure: it may exit before you see a zero-valued gauge.

| Question | Metrics |
| --- | --- |
| Is this broker connected to SQL? | `mqx_db_connected`, `mqx_db_apply_index` |
| Where does a write wait? | Compare `mqx_db_proposal_queue_seconds` (waiting for a batch) with `mqx_db_proposal_duration_seconds` (processing it). Check database lock waits and commit latency separately. |
| How much traffic is moving? | `mqx_connections`, rates of `mqx_messages_received_total`, `mqx_messages_sent_total`, `mqx_bytes_received_total` and `mqx_bytes_sent_total` |
| How much state is held? | `mqx_sessions`, `mqx_subscriptions`, `mqx_shared_subscriptions`, `mqx_retained_messages`. Do not sum shared state across brokers. |
| What counts against the limits? | `mqx_retained_bytes`, `mqx_queued_messages`, `mqx_queued_bytes`. These count payloads, not process RSS or database files. |
| Is cleanup keeping up? | `mqx_sessions_expired_total`, `mqx_retained_expired_total` (periodic sweep), `mqx_db_journal_pruned_total` (rows deleted by this broker). |
| Is a peer behind? | `mqx_db_journal_entries`, `mqx_db_journal_bytes`, `mqx_db_journal_lag_entries` (entries beyond the slowest registered position), `mqx_db_journal_pressure` (1 pauses admission). |
| How much data stays in SQL? | `mqx_db_parked_deliveries` counts offline deliveries without resident bodies. `mqx_db_demand_rows_total` counts deliveries and retained values read on demand, including repeat reads. |

Database metrics are absent in standalone mode. Monitor database storage, backups and commit latency independently. Use [performance tests](performance.md) for end-to-end delivery latency.

## `$SYS` topics

`sys_interval` defaults to 10 seconds. Set it to `0` to disable the entire tree, including startup topics. A reload applies the new value. `$SYS/broker/version` reports `mosquitto version 2.1.4` for compatibility. The broker does not publish `$SYS/broker/heap/*`.

With SQL, the coordinator publishes one tree from the latest available broker samples. Expired members stop contributing. A backward clock step does not stop publication or reduce uptime in published samples. HTTP `/api/v1/systree` estimates uptime between samples using local time and can fall back to the last committed value.

## MQTT broker control API

Set `"enable_control_api": true` in the broker JSON before starting each broker that should accept these requests. Subscribe to `$CONTROL/broker/v1/response`, then publish this JSON to `$CONTROL/broker/v1`:

```json
{"commands":[{"command":"listListeners","correlationData":"inventory-1"},{"command":"listPlugins"}]}
```

`listListeners` reports this node's listeners. `listPlugins` reports plugin names and control endpoints, not options, paths or credentials. The `responses` array echoes string `correlationData` for each processed command.

Restrict both topics. Replies are non-retained QoS 0 messages visible to **all** authorized response subscribers. For an authorized request to an unknown or disabled endpoint, only the requester receives `{"error": "endpoint not available"}`, even without a subscription.
