# Measure MQTT performance

Use `mqx-bench` to check whether subscribers receive messages on time and publishers get acknowledgements. Start at the rate you need. A saturation run answers a different question: how much traffic can the same setup deliver without a rate limit?

## Test a running deployment

Build the load generator with `cargo build --locked --release -p mqx-bench`. It uses plain MQTT 3.1.1 without credentials. Use isolated test listeners or protected tunnels to staging, never an anonymous listener on a public network. Persistent tests leave sessions behind; use disposable state.

This example spreads 200 publisher/subscriber pairs across three broker addresses. The rate is **total publishes per second**, not per client. Use one `--endpoint` for a single broker.

```sh
target/release/mqx-bench load \
    --endpoint 127.0.0.1:11883 --endpoint 127.0.0.1:21883 --endpoint 127.0.0.1:31883 \
    --pattern one-to-one --publishers 200 --subscribers 200 \
    --qos 1 --persistent --payload-bytes 256 --inflight 20 \
    --rate 1000 --seconds 30 --drain-seconds 10 \
    --require-p99-below-ms 50 > persistent.json
```

Adjust the addresses and latency target. For saturation, remove **both** `--rate` and `--require-p99-below-ms`. For clean sessions omit `--persistent`. Use `fan-out` for one publisher and many subscribers, `fan-in` for many publishers and one subscriber, or `shared` for a group that expects one delivery per publish.

## Read the result

| Field | Interpretation |
| --- | --- |
| `published`, `published_per_second` | How many messages the generator actually sent. Compare with the requested rate. |
| `acknowledged` | Completed publisher handshakes for QoS 1 or 2. A subscriber can receive data before the publisher sees its acknowledgement. |
| `delivered_per_second` | Unique deliveries during the load window, excluding drain. One publish can create many deliveries. |
| `expected_deliveries`, `unique_deliveries`, `late_deliveries` | Expected total, received total including drain, and the subset received during drain. |
| `lost`, `duplicates` | Deliveries still missing at the end of drain and repeated deliveries. A deadline miss alone does not prove permanent data loss. |
| `delivery_latency.p99_ns` | End-to-end 99th percentile in **nanoseconds**, based on send timestamps in the payload. Divide by 1,000,000 for milliseconds. |

`--require-p99-below-ms` requires `--rate`. After writing the report, the command fails if p99 is missing or reaches the limit, fewer than 99% of scheduled publishes were sent, a delivery was missing or duplicated, or a publisher handshake was unfinished. `compare` applies this check to every row.

## Compare local builds

Install the [Mosquitto reference and PostgreSQL tools](../contributing/development.md) first. Run as a regular user. `compare` starts Mosquitto, standalone MQExtended and three brokers sharing a disposable local PostgreSQL database.

```sh
cargo build --locked --release -p mqx-server -p mqx-bench
export MOSQUITTO_BUILD_DIR=$HOME/mqx-reference/mosquitto/build
target/release/mqx-bench compare --seconds 30 --rate 100 --json results.json
```

Without `--pattern`, this runs fan-in, fan-out and one-to-one at QoS 0 and 1. To compare a previous binary that accepts the same configuration, run:

```sh
target/release/mqx-bench compare --baseline-bin /path/to/previous/mqextended \
    --pattern one-to-one --publishers 200 --subscribers 200 \
    --qos 1 --persistent --rate 1000 --seconds 30 --drain-seconds 10 \
    --json comparison.json
```

Each build starts on fresh state. `storage` distinguishes `memory`, `autosave` and `shared-postgresql`. With `--persistent`, Mosquitto and standalone MQExtended use autosave. A short run may finish before a save. This comparison does not test upgrades or simulate the network and commit latency of a managed database.

To use the [CI](../../.github/workflows/ci.yml) artifacts, download `mqextended-linux-<full commit SHA>` and `mqx-bench-linux-<full commit SHA>` from `linux-bundle`. In each extracted directory run `sha256sum --check --strict SHA256SUMS`. Restore execute permission on `bin/mqextended` and `mqx-bench` and set `MQEXTENDED_RELEASE_BIN` to the broker's absolute path. See the [persistent workload](../../.github/workflows/persistent-latency.yml) for a repeatable example.

## Locate a bottleneck

- Compare several runs at the same offered rate, then at saturation. Keep the generator, payload, client count, worker count, database, storage and drain interval fixed. Report both throughput and tail latency. A faster CPU-only test does not imply faster durable writes.
- Compare [broker queue and processing time](monitoring.md#prometheus-metrics) with database commit time, lock waits and storage pressure. On PostgreSQL the journal connection reuses query plans and uses LZ4 for large records when supported. Explicit `plan_cache_mode` and `default_toast_compression` settings take precedence. Other sessions keep their settings.
- On Linux, `compare` sums broker process counters only. Measure database CPU, disk and memory separately. Memory per connection includes subscriptions. CPU and `write_bytes` cover load and drain; bytes written do not count syncs. Unavailable counters are `null`.
- In SQL mode, budget for routing indexes, active clients, uncommitted work and bursts of [on-demand reads](../internals/data-model.md#recovery). Test reconnects and a wildcard subscription that matches many retained topics. Standalone keeps the entire working state in memory. Compare `/proc/<pid>/status` (`VmRSS`) and `/proc/<pid>/fd` after identical bursts and drain periods.

## Check reconnects and queued messages

Use `storm` for repeated connection attempts with stable client IDs:

```sh
target/release/mqx-bench storm --endpoint 127.0.0.1:1883 \
    --clients 2000 --persistent --rate 8000 --seconds 60
```

Test offline recovery separately. Disconnect a persistent subscriber, publish numbered messages, then resume the session on another broker. Check Session Present, order and the last acknowledgement. Use your clients' acknowledgement rate. If you enable `set_tcp_nodelay` (`setTcpNoDelay` in Helm), compare drain time and packet overhead under that same workload.
