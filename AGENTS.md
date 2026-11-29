# AGENTS.md

MQExtended is a clustered MQTT broker in Rust that replaces Mosquitto without changing a single client. Existing libmosquitto clients (MQTT 3.1 / 3.1.1) see Mosquitto 2.1.4 behaviour — including `password_file` and `acl_file` semantics — while the broker runs active-active on three or more nodes behind one load-balanced address and survives the loss of a node with sessions, subscriptions, retained and queued messages intact.

MQExtended takes JSON for its broker configuration; Mosquitto's own binary still takes `mosquitto.conf`. The password and ACL files keep their Mosquitto formats.

## Repository map

- `crates/mqx-topic` — Topic name/filter validation and matching, ported from Mosquitto's `libcommon/topic_common.c`; subscription index
- `crates/mqx-codec` — Sans-IO MQTT 3.1 / 3.1.1 codec with Mosquitto's wire validation; `v5` module for MQTT 5
- `crates/mqx-auth` — `password_file` (`$6$`, `$7$`) and `acl_file` parsing and checks; the contract for third-party auth plugins (`external`)
- `crates/mqx-extauth` — Rust ports of third-party auth plugins (mosquitto-auth-plug, mosquitto-go-auth) and their back-end clients
- `crates/mqx-proxy` — Sans-IO PROXY protocol v1/v2 reader (`enable_proxy_protocol`)
- `crates/mqx-ws` — MQTT-over-WebSocket transport with Mosquitto's built-in handshake rules
- `crates/mqx-iot` — AWS IoT request routing, authorization and deterministic state applied by the broker
- `crates/mqx-broker` — Protocol engine: sessions, QoS flows, retained, will, keepalive, takeover; state through a command-based state machine
- `crates/mqx-cluster` — Generic replicated state machine on openraft: durable log, snapshots, node leases, mesh RPC
- `crates/mqx-server` — The `mqextended` binary: JSON broker configuration, listeners, TLS, wiring
- `crates/mqx-difftest` — Differential test harness running the same scenarios against Mosquitto and `mqextended`
- `scripts/` — Generators for parity tables extracted from Mosquitto's test suite
- `docs/` — System and process knowledge (see below)

## Docs

`docs/` is the source of truth for system-level and process-level knowledge. **"The docs" always means this directory.** At the start of non-trivial work, list `docs/` and skim anything relevant.

| Doc | What's in it |
| --- | --- |
| [docs/product.md](docs/product.md) | What MQExtended is, who it's for, non-goals, milestone direction |
| [docs/architecture.md](docs/architecture.md) | Crate layering, request flows, cluster design, why Raft first |
| [docs/data-model.md](docs/data-model.md) | State tiers, replicated commands, on-disk layout |
| [docs/configuration.md](docs/configuration.md) | JSON broker configuration, settings and examples |
| [docs/cluster.md](docs/cluster.md) | Running a cluster: the `cluster` object, network, bootstrap, what clients see on node failure |
| [docs/migration.md](docs/migration.md) | Moving a running Mosquitto deployment over: config check, version differences, client discovery from logs, cutover |
| [docs/dynamic-security.md](docs/dynamic-security.md) | Built-in dynamic security plugin: enabling it, first start, cluster replication, differences |
| [docs/auth-plugins.md](docs/auth-plugins.md) | Built-in mosquitto-auth-plug and mosquitto-go-auth: enabling them, combinations, client-visible quirks, caches, cluster behaviour, differences |
| [docs/aws-iot-endpoint.md](docs/aws-iot-endpoint.md) | Separate AWS IoT-compatible endpoint configuration, identities and policies |
| [docs/aws-iot-domains.md](docs/aws-iot-domains.md) | Bind SDK domain configurations to dedicated operator-installed TLS listeners |
| [docs/aws-iot-authorizers.md](docs/aws-iot-authorizers.md) | Registering Lambda authorizers and binding them to listeners |
| [docs/aws-iot-ca.md](docs/aws-iot-ca.md) | CA registration, proof of ownership and device enrollment |
| [docs/aws-iot-policies.md](docs/aws-iot-policies.md) | Policy evaluation, supported variables, conditions and diagnostics |
| [docs/aws-iot-events.md](docs/aws-iot-events.md) | Enabling registry and Jobs event topics |
| [docs/aws-iot-lifecycle.md](docs/aws-iot-lifecycle.md) | MQTT connection and subscription lifecycle events |
| [docs/aws-iot-sql.md](docs/aws-iot-sql.md) | Supported rules SQL expressions and evaluation limits |
| [docs/aws-iot-destinations.md](docs/aws-iot-destinations.md) | HTTPS rule destination confirmation, activation and delivery restrictions |
| [docs/aws-iot-provisioning.md](docs/aws-iot-provisioning.md) | Fleet provisioning templates, claim credentials and device enrollment |
| [docs/aws-iot-certificate-provider.md](docs/aws-iot-certificate-provider.md) | Exact Lambda bindings for fleet CSR signing |
| [docs/aws-iot-logging.md](docs/aws-iot-logging.md) | CloudWatch Logs bindings, scoped log levels and delivery behavior |
| [docs/monitoring.md](docs/monitoring.md) | `$SYS` topics, Mosquitto HTTP API, cluster status endpoint, Prometheus metrics |
| [docs/performance.md](docs/performance.md) | Running `mqx-bench`, choosing workloads, and qualifying a deployment |
| [docs/mosquitto-compatibility.md](docs/mosquitto-compatibility.md) | The parity contract: reference version, rule catalogue, deliberate deviations |
| [docs/glossary.md](docs/glossary.md) | Authoritative terminology |
| [docs/coding-standards.md](docs/coding-standards.md) | Rust conventions, parity comments, errors, module shape |
| [docs/testing.md](docs/testing.md) | Test layers, parity tables, differential tests against real Mosquitto |
| [docs/development.md](docs/development.md) | Toolchain, building the Mosquitto 2.1.4 reference, commands |

### Writing docs

- **Integrate, don't append.** Find the doc that owns the subject and rewrite the part that is now wrong.
- **Don't document logic.** Write what the code can't tell you: why it is shaped this way, the gotcha that cost an afternoon, constraints that span crates.
- **One fact, one doc.** Every other mention is a link.
- **One subject per doc.** If the subject doesn't fit in a sentence, split the doc.
- **New doc?** Add a row to the table above and link it from the docs that should send readers there.
- Code-level facts belong in comments next to the code.

### Doc voice

Plain and short. Second person. State the rule, then the reason when the reason isn't obvious. No setup-and-punchline sentences, no importance-asserting clauses, no "robust", "seamless", "simply", "just", no hedging when the answer is "do this".

## Quick start

```sh
cargo test -p <crate>                                   # tests for the crate you changed
cargo clippy -p <crate> --all-targets -- -D warnings
cargo fmt --all --check
MOSQUITTO_BUILD_DIR=$HOME/mqx-reference/mosquitto/build cargo test -p <crate> -- --ignored   # differential tests
```

Build the Mosquitto reference first; see [docs/development.md](docs/development.md#mosquitto-reference-build).

## Critical rules

- **Mosquitto 2.1.4 behaviour is the contract, not the MQTT spec.** When they disagree, match Mosquitto and cite the source (`file.c` + function) in a comment. Read [docs/mosquitto-compatibility.md](docs/mosquitto-compatibility.md) before changing anything a client can observe. The [defaults](docs/mosquitto-compatibility.md#defaults) document deliberate exceptions and whether an operator can override them.
- **Prove parity with Mosquitto's own artefacts.** Prefer test vectors extracted from Mosquitto's test suite, hashes from `mosquitto_passwd`, and differential runs against the real binaries over hand-written expectations.
- **Clients cannot be changed.** A fix that requires a client setting, reconnect logic or protocol version change is not a fix.
- **Upgrades run on state versions.** `mqx_broker::STATE_VERSION` identifies everything a build persists or replicates, and a cluster activates a newer version only when every member supports it ([upgrades](docs/cluster.md#upgrades)). Until the first release the version stays 1: change a format when that is the simplest fix and add no fallback for builds that were never released. After a release, a change to a persisted or replicated format, or to how a committed command applies, needs a new state version, a reader for the previous release's version, and the old behaviour for as long as the active version is older. A build must always restore what it wrote itself, and the Mosquitto `mosquitto.db` import stays.
- **Run scoped checks.** Test the crate you changed; run the workspace suite before a milestone commit, not after every edit.
- **Commit per milestone step**, with the tests for that step passing.
