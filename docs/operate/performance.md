# Performance

Use `mqx-bench` to measure latency and throughput, and qualify persistent traffic on your target deployment. See [request flows](../internals/architecture.md#request-flows) for the broker paths a workload exercises.

## Measuring

`mqx-bench` generates MQTT load and can start the brokers itself, so Mosquitto, standalone MQExtended and a three-node cluster run the same workload:

```sh
cargo build --release -p mqx-server -p mqx-bench
export MOSQUITTO_BUILD_DIR=$HOME/mqx-reference/mosquitto/build
target/release/mqx-bench compare \
    --seconds 30 --rate 100 --json results.json
# Compare a previous binary with this build, using persistent sessions:
target/release/mqx-bench compare --baseline-bin /path/to/previous/mqextended \
    --pattern one-to-one --publishers 200 --subscribers 200 \
    --qos 1 --persistent --rate 1000 --seconds 30 --drain-seconds 10 \
    --require-p99-below-ms 50 --json persistent.json
```

Run `compare` as an unprivileged user with PostgreSQL server tools installed (`pg_config --bindir`). The three brokers use one disposable local PostgreSQL instance. Process counters exclude the database; measure its CPU, storage and memory separately.

`compare --persistent` enables disk persistence with default autosave for both Mosquitto and standalone MQExtended. Clean standalone rows stay in memory. The report's `storage` field distinguishes `memory`, `autosave` and `shared-postgresql`.

With `--baseline-bin`, the report includes Mosquitto once and both MQExtended builds in each mode. On Linux, `resources` sums the broker processes, not the load generator. Missing counters are `null`.

- Memory per connection is the RSS increase from startup to the point where all clients are ready, divided by their count. It includes subscriptions. Use enough clients to outweigh startup noise.
- CPU seconds per million publishes and disk bytes per publish cover the load and drain. Sampling starts after all clients connect and subscribe, and ends before any client disconnects. A fan-out publish counts once regardless of the number of subscribers. Linux `write_bytes` counts storage writes attributed to the processes, not syncs or durable messages. A short autosave run can show zero.
- To check for leaks, keep the same broker running. Sample `/proc/<pid>/status` (`VmRSS`) and `/proc/<pid>/fd` after each identical burst. Compare latency and descriptor counts after the same drain period. For example:

```sh
target/release/mqx-bench storm --endpoint 127.0.0.1:1883 \
    --clients 2000 --persistent --rate 8000 --seconds 60
```

To test a CI release, use the `mqextended-linux-<full commit SHA>` and `mqx-bench-linux-<full commit SHA>` artifacts from the `linux-bundle` job. After extracting each bundle, verify it with `sha256sum --check --strict SHA256SUMS` in its directory and restore the executable bit on `bin/mqextended` and `mqx-bench`, respectively. Set `MQEXTENDED_RELEASE_BIN` to the broker binary's absolute path. For comparable runs, keep the load generator, worker count, storage and Mosquitto binary fixed.

Each payload carries a send timestamp, so latency is end to end (publisher to subscriber). Loss counts expected deliveries still missing after drain; duplicates are counted separately.

Use `--require-p99-below-ms` with a target `--rate` for release qualification. `load` checks the specified endpoints; `compare` checks every row. Both write their report before returning failure if p99 reaches the limit, fewer than 99% of scheduled publishes were sent, any duplicates or losses were observed, or a QoS handshake was still outstanding after drain. Delivery alone does not prove that the publisher received its acknowledgement.

## Choose a workload

- Match the expected client count, payload size, QoS, offered publish rate and fan-out. `one-to-one` tests independent pairs; in fan-out, one publish can produce many deliveries. Count unique deliveries during the load window for throughput, not accepted publishes or deliveries completed during drain. Test at the offered load you need as well as at saturation (`--rate` omitted).
- Exercise both clean and persistent sessions. Measure how commit latency changes when several brokers publish concurrently.
- Qualify offline replay separately from live delivery. Queue numbered messages while a subscriber is offline, resume its session on another voter, and check session-present, order and completion through the last acknowledgement. Use the acknowledgement cadence of your clients. If testing `set_tcp_nodelay true` (`setTcpNoDelay=true` in Helm), check drain latency and packet overhead under that cadence.
- Include peaks in retained data and offline backlog. Size RAM for a copy of the live state on each broker and monitor database growth.

## Qualify the deployment

The [persistent session workflow](../../.github/workflows/persistent-latency.yml) measures one runner with a local database. It does not model a managed service or a network outage. Use `load` against staging brokers with the same database, network and limits as production.

```sh
for rate in 100 1000; do
    target/release/mqx-bench load \
        --endpoint 127.0.0.1:11883 --endpoint 127.0.0.1:21883 --endpoint 127.0.0.1:31883 \
        --pattern one-to-one --publishers 200 --subscribers 200 --qos 1 --persistent \
        --seconds 30 --drain-seconds 10 --rate "$rate" --require-p99-below-ms 50 \
        > "persistent-$rate.json" || exit 1
done
```

The client endpoints speak plain MQTT without credentials; use isolated test listeners or protected tunnels to staging, not an anonymous listener on the production network. Tunnels and the client host contribute to end-to-end latency. Load runs create persistent sessions; use disposable staging state.
