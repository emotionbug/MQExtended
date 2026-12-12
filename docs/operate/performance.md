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

Run the comparison as an unprivileged user. MQTT clients use loopback TCP; the three cluster peers use mutual TLS with fresh credentials. `--state-dir` selects the parent for fresh process directories. To use separate local devices, also pass `--voter-state-dirs /disk1/bench /disk2/bench /disk3/bench` with three existing, writable parents. Each voter keeps its WAL and snapshots in its own private run directory. The report records the three parents, not their physical independence. For separate hosts, run `load` against their endpoints instead.

`compare --persistent` enables disk persistence with default autosave for both Mosquitto and standalone MQExtended. Clean standalone rows stay in memory. The report's `storage` field distinguishes `memory`, `autosave` and `raft-quorum`.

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
- Non-retained QoS 0/1 traffic with only clean-session recipients and no shared-group rotation can take the cluster's mesh fast path. It does not measure durable delivery. Persistent inbox deliveries are committed to a Raft quorum before sending. Standalone autosave does not sync each publish before PUBACK; a crash can lose state since the last save. Do not use standalone reconnect behaviour as a durability benchmark.
- Qualify offline replay separately from live delivery. Queue numbered messages while a subscriber is offline, resume its session on another voter, and check session-present, order and completion through the last acknowledgement. Use the acknowledgement cadence of your clients. If testing `set_tcp_nodelay true` (`setTcpNoDelay=true` in Helm), check drain latency and packet overhead under that cadence.
- Include expected peaks in offline backlog, in-flight delivery and retained data. Measure memory during bursts and backlog drain, not just when idle. For disk, budget for the WAL, current and staged snapshots, and free-space reserve as described in [storage and state growth](cluster.md#storage-and-state-growth).

## Qualify the deployment

Put each voter's data directory on an independent storage device that honours syncs through power loss. WAL sync and peer network latency contribute to quorum commit latency; a shared filesystem can introduce contention, and tmpfs does not provide crash durability. Neither qualifies a production cluster, and a latency gate is not a power-loss test.

The manual [Persistent session latency workflow](../../.github/workflows/persistent-latency.yml) runs a CI release at 100 and 1,000 publishes/s on GitHub-hosted runners, with all three voters sharing one filesystem on each runner. Check `environment.txt` with the JSON report; a passing gate applies to that workload and filesystem, not to separate production voters.

Use `load` against separately provisioned staging voters. Match production storage and peer networking, and use rates and a p99 limit that reflect your SLO. For example, to test 100 and 1,000 publishes/s against a 50 ms p99 target through three protected local tunnels:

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
