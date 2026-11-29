# Testing

Test the behaviour a client or operator observes. For MQExtended that almost always means "what Mosquitto 2.1.4 does", so the strongest evidence comes from Mosquitto itself.

## Layers

| Layer | Proves | Example |
| --- | --- | --- |
| Parity tables | Our port returns what Mosquitto's own unit tests expect | `crates/mqx-topic/tests/mosquitto_topic_test.rs`, extracted from `test/unit/libcommon/topic_test.c` |
| Tool vectors | We read what Mosquitto tools write | `mosquitto_passwd` hashes in `mqx-auth` tests |
| Unit tests | One parity rule or edge case at its owner | ACL check order, `strtok` quirks |
| Property tests | Invariants over generated input: round trips, no panics, agreement with a reference model | codec encode→decode, topic matcher vs. level-based model |
| Differential tests | The real Mosquitto binary and MQExtended agree on a live scenario | `mosquitto_pub` against the codec; `mqx-difftest` broker scenarios |
| Cluster fault tests | MQTT guarantees hold when nodes die, restart or lose leadership | `mqx-difftest` failover tests, `mqx-cluster` integration tests |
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
MOSQUITTO_BUILD_DIR=$HOME/mqx-reference/mosquitto/build cargo test -p <crate> -- --ignored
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

Each differential test binary runs at most two live Raft clusters at a time because their WALs share the test disk. Standalone and Mosquitto tests still run in parallel. Protocol comparisons use the production election and lease timers; only tests that measure failure detection shorten the lease. A refused CONNECT, unexpected EOF, or missing packet during a scenario fails the test without a retry.

Failover tests have no Mosquitto counterpart; they assert MQTT's guarantees directly while killing (SIGKILL) and restarting nodes: persistent queues and DUP resends survive, a lost node's wills are published once, retained messages and subscriptions survive, takeover works across nodes, publishing resumes after leader loss.

Use tests without reference binaries for behaviour outside the parity contract. The cluster tests check that local Raft health does not depend on a leader, and `mqx-extauth`'s `backend_liveness` test checks that a connected but silent back-end cannot hang an operation.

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

These tests cover the listed client paths, not full protocol conformance. The [standards and release scope](../reference/mosquitto-compatibility.md#standards-and-release-scope) distinguishes published MQTT specifications from drafts and application profiles.

For the [AWS IoT endpoint](../aws-iot/endpoint.md), run the following in a Python virtual environment after building `mqextended`:

```sh
python3 -m pip install --require-hashes --only-binary=:all: -r scripts/test-iot-sdk-requirements.txt
python3 scripts/test-iot-sdk.py
python3 scripts/test-iot-provisioning-sdk.py
python3 scripts/test-iot-jitr-sdk.py
python3 scripts/test-storage-kms.py
```

The scripts start real brokers with temporary JSON, a local TLS CA and made-up credentials. Boto3 signs `iot`, `iot-data` and `iot-jobs-data` requests. Paho uses issued certificates and acknowledges actual MQTT deliveries. The SDK test reads back writes after a standalone restart and through two surviving members of a three-node cluster. The provisioning test exercises trusted-user and static claims, JSON and CBOR, CSR issuance, token replay rejection and restart. Neither script needs an AWS account.

To also read back state with the AWS CLI, set `AWS_CLI` to its absolute executable path before running `test-iot-sdk.py`. CI exercises this path. The child CLI receives temporary credentials and an explicit loopback endpoint, not your shell's AWS profile.

`test-iot-sdk.py` also exercises billing-group membership, resource-scoped grants and restart persistence. The JITR/JITP test distinguishes pending registration from MQTT authorization and checks that a CA-bound template can enroll a new device but cannot claim things outside the provisioning role's allowed prefix. Neither test contacts AWS.

`test-storage-kms.py` uses a loopback HTTPS KMS fixture and checks the broker's outbound SigV4 signatures independently with botocore. It publishes a private MQTT message, checks standalone and Raft storage bytes, restarts to read the retained payload, and verifies that denied or missing keys and a plaintext downgrade cannot overwrite the store.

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

## Commands

```sh
cargo test -p <crate>                     # while working
cargo test --workspace                    # before a milestone commit
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
```

CI checks formatting, lint and tests against `Cargo.lock`. The differential job builds the Mosquitto references (cached); `linux-bundle` stages and validates a release without installing it. On trusted pushes to `main`, `root-process` runs the privilege/daemon smoke separately. `mqx-bench`'s ignored test needs release builds and runs locally.
