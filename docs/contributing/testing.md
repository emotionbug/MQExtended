# Testing

Run the smallest check that covers the client or operator behaviour you changed. Start with the [toolchain](development.md#toolchain). Database tests need PostgreSQL tools. Only comparisons with Mosquitto need the separate reference builds.

## Commands

From the repository root, replace `mqx-broker` with the crate you changed:

```sh
cargo test --locked -p mqx-broker
cargo clippy --locked -p mqx-broker --all-targets -- -D warnings
cargo fmt --all --check
```

For a milestone, run `cargo test --locked --workspace` and `cargo clippy --locked --workspace --all-targets -- -D warnings`. The ignored comparisons have additional prerequisites below.

| Change | Additional check |
| --- | --- |
| SQL, failover, leases or broker startup | [Shared database tests](#shared-database-tests) |
| MQTT compatibility | [Differential tests](#differential-tests) and [client SDKs](#client-sdk-interoperability) |
| IoT or encrypted storage | [Local AWS fixtures](#aws-iot-and-storage-encryption) |
| Linux identity or daemon handling | [Root process smoke](#root-process-smoke) on an isolated VM |
| Helm values or rollout | [Kubernetes workflow](../../.github/workflows/kubernetes.yml) and [chart smoke scenario](../../scripts/test-kubernetes.sh) for a disposable kind cluster |
| Throughput or latency | [Performance tests](../operate/performance.md) with release builds |

## Shared database tests

Run as a non-root user. The default fixture uses fresh PostgreSQL instances on private Unix sockets. Install the server binaries in `pg_config --bindir` or set `MOSQUITTO_AUTH_PLUG_POSTGRES` to their directory.

```sh
cargo build --locked -p mqx-server
python3 scripts/test-shared-database.py
```

The script uses `target/debug/mqextended` unless `MQEXTENDED_BIN` points to another build. It checks concurrent ordering, duplicate node IDs, takeover, wills, offline replay, QoS 2, SQL rows and restart. The PostgreSQL fixture also tests manual installation, restricted grants, rollback of a concurrent writer, a broker joining during a table lock, rejection of a missing journal entry before node registration, and database loss.

For MySQL, MariaDB or Oracle use a **fresh, disposable** database or schema. The script writes broker data. Point `MQX_TEST_CONNECTION_FILE` to a [connection file](../operate/cluster.md#configuration) and set `MQX_TEST_ENGINE` to `mysql`, `mariadb` or `oracle`. Example:

```sh
MQX_TEST_ENGINE=mysql MQX_TEST_CONNECTION_FILE=/path/to/test-database.conf \
    python3 scripts/test-shared-database.py
```

The default is `MQX_TEST_SCHEMA_MODE=auto`. To exercise a DML-only login, have a DBA [install the matching schema](../reference/database.md#apply-the-sql-yourself) in a separate fresh database and set `MQX_TEST_SCHEMA_MODE=manual`.

For Oracle, test against **Oracle Database 19c**, the oldest supported server. Use a native build with Oracle Instant Client. The test restores more than one page of filters and retained topics, including a topic and binary payload larger than 4 KB.

```sh
MQX_TEST_ENGINE=oracle MQX_TEST_CONNECTION_FILE=/path/to/oracle-test.conf \
    python3 scripts/test-shared-database.py
```

## Layers

| Layer | Proves | Example |
| --- | --- | --- |
| Parity tables | Our port returns what Mosquitto's own unit tests expect | `crates/mqx-topic/tests/mosquitto_topic_test.rs`, extracted from `test/unit/libcommon/topic_test.c` |
| Tool vectors | We read what Mosquitto tools write | `mosquitto_passwd` hashes in `mqx-auth` tests |
| Unit tests | One parity rule or edge case at its owner | ACL check order, `strtok` quirks |
| Property tests | Invariants over generated input: round trips, no panics, agreement with a reference model | codec encode→decode, topic matcher vs. level-based model |
| Differential tests | The real Mosquitto binary and MQExtended agree on a live scenario | `mosquitto_pub` against the codec; `mqx-difftest` broker scenarios |
| Database fault tests | Brokers fail closed when the DB stops; surviving brokers keep sessions after a node crash | `mqx-difftest` failover cases, `scripts/test-shared-database.py` |
| Process and transport tests | The binary and its sockets enforce operational limits | `mqx-server` tests for systemd watchdog notifications, the inherited file-descriptor limit and TCP keepalive |

Every test names the failure a client would see if it regressed. Do not assert defaults, echoes or wording.

## Parity tables

Extract cases from Mosquitto's test suite instead of retyping them, and say which file they came from at the top of the test. Regenerate from the source file when the reference version changes; never edit a case by hand to make it pass.

## Differential tests

Differential tests need the Mosquitto reference binaries and are `#[ignore]` by default.

| Variable | Points at |
| --- | --- |
| `MOSQUITTO_BUILD_DIR` | Mosquitto 2.1.4 build directory (`src/mosquitto`, `client/mosquitto_{pub,sub}`, `apps/mosquitto_passwd/`) |
| `MOSQUITTO_WS_BUILD_DIR` | A second Mosquitto build with `WITH_WEBSOCKETS=ON`, for `mqx-ws` |
| `MOSQUITTO_HTTP_BUILD_DIR` | A third build with `WITH_HTTP_API=ON`, for `$SYS` and HTTP API scenarios |
| `MOSQUITTO_PLUGIN_BUILD_DIR` | A fourth build with `WITH_PLUGINS=ON`, for dynamic-security scenarios driven by `mosquitto_ctrl` |
| `MQEXTENDED_BIN` | The `mqextended` binary under test; defaults to `target/debug/mqextended` |

```sh
MOSQUITTO_BUILD_DIR=$HOME/mqx-reference/mosquitto/build \
    cargo test --locked -p mqx-codec --test mosquitto_wire -- --ignored
```

A differential test fails when a binary it needs is missing; it must never silently pass. Build the references as described in [development](development.md#mosquitto-reference-build).

Broker behaviour is compared with `mqx-difftest`: each scenario is a script for a raw MQTT client (built on `mqx-codec`, v3 and v5). Test fixtures supply Mosquitto's line-based configuration to the reference binary and equivalent [JSON configuration](../operate/configuration.md) to MQExtended. Parity scenarios run three comparisons:

| Test suffix | Runs the scenario against | Must hold |
| --- | --- | --- |
| `mosquitto_self` | Mosquitto, twice | identical transcripts: the scenario is deterministic |
| `cross_broker` | Mosquitto and standalone `mqextended` | identical transcripts, packet ids, flags and properties included |
| `cross_cluster` | Mosquitto and a three-node `mqextended` cluster, clients placed round-robin | identical transcripts |

Only generated client ids and clock-dependent expiry values are normalized, after checking their format. A scenario that needs a cross-client ordering waits for an acknowledgement instead of relying on timing. Mine new scenarios from Mosquitto's `test/broker/*.py` and cite the file.

For a deliberate difference, assert what each broker sends rather than ignoring the differing packets. The retained-expiry scenario waits for the full one-minute sweep, then checks replay order, `$root/#`, and an exact subscription to `$root` against real Mosquitto and both MQExtended modes.

### External authentication

The `auth_plug` and `go_auth` scenarios run Mosquitto with the real `auth-plug.so` or `go-auth.so` against MQExtended's [ports](../security/auth-plugins.md), backed by real back-end servers. Besides the transcripts, they compare every HTTP and JWT request the back-ends receive, duplicates included, and the PostgreSQL, MariaDB and Redis operation counts: with caching off the plugin asks once per check, so the number of requests is part of the contract. The comparison reads the requests as soon as the script ends. End a scenario on an observable result of every check it starts, such as a delivery, not on silence. The `mqx-extauth` reference tests compare individual back-ends, gRPC included, below the broker. Build the references first ([development](development.md#legacy-mosquitto-auth-plug)).

### Client SDK interoperability

`client_sdks` runs unmodified client libraries against Mosquitto 2.1.4, standalone MQExtended and a three-node MQExtended cluster. In cluster runs the publisher and subscriber connect to different nodes.

| Client | Transport | Scenarios |
| --- | --- | --- |
| [Eclipse Paho Python 2.2.0](https://pypi.org/project/paho-mqtt/2.2.0/) | TCP | MQTT 3.1 retained QoS 2; MQTT 3.1.1 offline delivery after session resume; MQTT 5 request/reply with binary Correlation Data |
| MQTT.js 5.16.1 | TCP and WebSocket | MQTT 3.1.1 QoS 2; MQTT 5 batched subscriptions, No Local, Retain As Published, repeated User Properties and request/reply |

With Python 3.9 or newer and Node.js 24 on `PATH`, run from the repository root:

```sh
python3 -m venv "$HOME/mqx-reference/venv"
. "$HOME/mqx-reference/venv/bin/activate"
python3 -m pip install --require-hashes --only-binary=:all: -r crates/mqx-difftest/tests/clients/requirements.txt
npm ci --prefix crates/mqx-difftest/tests/clients --ignore-scripts --no-audit --no-fund
cargo build --locked -p mqx-server
MOSQUITTO_BUILD_DIR=$HOME/mqx-reference/mosquitto/build MOSQUITTO_WS_BUILD_DIR=$HOME/mqx-reference/mosquitto/build-ws \
  cargo test --locked -p mqx-difftest --test client_sdks -- --ignored
```

These tests cover the listed client paths, not full protocol conformance. See [supported protocols and transports](../reference/mosquitto-compatibility.md#standards-and-release-scope).

## AWS IoT and storage encryption

For the [AWS IoT endpoint](../aws-iot/endpoint.md) and [storage encryption](../operate/storage-encryption.md), run the following in a Python virtual environment after building `mqextended`:

```sh
python3 -m pip install --require-hashes --only-binary=:all: -r scripts/test-iot-sdk-requirements.txt
python3 scripts/test-iot-sdk.py
python3 scripts/test-iot-provisioning-sdk.py
python3 scripts/test-iot-jitr-sdk.py
python3 scripts/test-storage-kms.py
```

The scripts start real brokers with a local TLS CA and test credentials. No AWS account is required. Boto3 signs `iot`, `iot-data` and `iot-jobs-data` requests. Paho uses issued certificates and acknowledges MQTT deliveries. The SDK test reads back writes after a standalone restart and through two surviving brokers in a three-node deployment. The provisioning test exercises trusted-user and static claims, JSON and CBOR, CSR issuance, token replay rejection and restart.

To also read back state with the AWS CLI, set `AWS_CLI` to its absolute executable path before running `test-iot-sdk.py`. CI exercises this path. The child CLI receives temporary credentials and an explicit loopback endpoint, not your shell's AWS profile.

`test-iot-sdk.py` also exercises billing-group membership, resource-scoped grants and restart persistence. The JITR/JITP test distinguishes pending registration from MQTT authorization and checks that a CA-bound template can enroll a new device but cannot claim things outside the provisioning role's allowed prefix. Neither test contacts AWS.

`test-storage-kms.py` uses a loopback HTTPS KMS fixture and checks the broker's outbound SigV4 signatures independently with botocore. It publishes a private MQTT message, checks standalone snapshot bytes, restarts to read the retained payload, and verifies that denied or missing keys and a plaintext downgrade cannot overwrite the store.

## Root process smoke

The Linux `root-process` job runs on a dedicated GitHub-hosted VM after a push to `main`, not on pull requests. It builds as the runner user, then runs only the selected process test and the repository-built `mqextended` as root. It does not run a Mosquitto reference binary as root.

The smoke checks the broker's actual UID and GID, numeric environment overrides, and file permissions before and after the privilege drop. It verifies that unreadable credentials prevent readiness and that the detached daemon redirects its descriptors, serves a Unix socket, and cleans up on shutdown. Files and sockets live in a temporary directory. The private PID namespace contains any detached child even if startup fails before it writes a pid file.

To reproduce on a disposable Linux VM, first build as an unprivileged user. Save the `Executable` path printed by Cargo:

```sh
cargo test --locked -p mqx-server --test process --no-run
```

From a root shell **in that VM**, set `test_bin` to that absolute path and run:

```sh
env -i MQX_ROOT_PROCESS_SMOKE=1 \
  /usr/bin/timeout --kill-after=5s 90s \
  /usr/bin/unshare --fork --pid --mount-proc --kill-child -- \
  "$test_bin" --exact root_only_identity_mapping_and_privilege_drop_order
```

Confirm the harness runs one test. Without `MQX_ROOT_PROCESS_SMOKE`, the root checks do not run. The smoke requires a non-root `nobody` account, UID/GID changes and supplementary groups, and access to the dropped process's `/proc` descriptors. A rootless namespace that maps only UID/GID 0 cannot exercise this. Do not change host policies or accounts to enable it; use the disposable runner instead.
