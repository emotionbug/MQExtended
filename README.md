# MQExtended

A clustered MQTT broker in Rust that replaces Mosquitto without changing clients.

[한국어](README.ko.md)

- **Mosquitto 2.1.4 compatibility.** Differential tests compare real MQTT 3.1, 3.1.1 and 5 client exchanges against Mosquitto. MQExtended reads Mosquitto password, ACL, dynamic-security and persistence files. The broker itself takes [JSON configuration](docs/operate/configuration.md) only; translate `mosquitto.conf` before migration.
- **Active-active cluster.** Any client can connect to any node behind one load-balanced address. Sessions, subscriptions, retained messages and persistent queues are replicated with Raft; losing one node of three loses none of them, and the lost node's wills are published once. Nodes can be added, removed and replaced while the cluster serves traffic. [Automatic recovery](docs/operate/cluster.md#automatic-recovery) is enabled by default: after quorum loss a survivor can keep serving, at the cost of losing writes that only reached a discarded branch.
- **MQTT broker features.** TCP, TLS, WebSocket, Unix socket and PROXY protocol listeners; bridges (one owner per bridge in a cluster); persistence; built-in dynamic security with `mosquitto_ctrl`; built-in [mosquitto-auth-plug and mosquitto-go-auth](docs/security/auth-plugins.md) with their file, database, HTTP, JWT, LDAP and gRPC back-ends; `$SYS` topics and the HTTP API; systemd readiness, privilege drop and signals as the `mosquitto` process.
- **AWS workload login (opt-in).** `mqext_kms.so` verifies a short-lived CONNECT token against a pinned public key. IAM controls who may sign with the KMS key; the broker's `acl_file` controls MQTT access. No AWS calls per message. See [KMS-signed CONNECT](docs/security/kms-signed-connect.md).
- **AWS IoT APIs and device sessions (opt-in).** Use [a dedicated endpoint](docs/aws-iot/endpoint.md) for SigV4 REST requests and separate listeners for enrolled MQTT devices. The registry, policies, shadows, Jobs and rules use local broker state; external services require explicit bindings. Ordinary MQTT listeners keep their own authentication.
- **Operations.** Mutual TLS between nodes, separate cluster status and MQTT readiness endpoints, Prometheus metrics, and a [cold restore procedure](docs/operate/backup-and-restore.md#cold-backup-and-restore). [Qualify persistent QoS latency](docs/operate/performance.md#qualify-the-deployment) on the target storage before production cutover.

## Quick start

Build a Linux bundle into a fresh directory. This does not install or start a service. The sample listens on `127.0.0.1:1883` only, and any local process can connect without credentials.

```sh
work=$(mktemp -d)
bundle="$work/bundle"
./scripts/stage-linux.sh "$bundle"
(cd "$bundle" && sha256sum --check --strict SHA256SUMS)
"$bundle/bin/mqextended" --test-config -c "$bundle/etc/mqextended.json"
```

To run the staged broker on a spare port as your own user or install a standalone systemd service, follow [Install on Linux](docs/install/linux.md). For a cluster on EKS, [install with Helm](docs/install/kubernetes.md). If you already run a broker, [migrate from Mosquitto](docs/install/migrate-from-mosquitto.md) or [upgrade MQExtended](docs/operate/upgrades.md).

## Documentation

The [documentation index](docs/README.md) links to installation and operations guides, configuration, compatibility references and contributor docs.

## Build and test

```sh
cargo test --workspace
```

Differential and failover tests need Mosquitto reference builds and are `#[ignore]`d by default; see [differential tests](docs/contributing/testing.md#differential-tests). CI runs both.
